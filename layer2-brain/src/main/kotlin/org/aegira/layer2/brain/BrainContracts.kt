package org.aegira.layer2.brain

import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Binder
import android.os.IBinder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.ActionStep
import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.DesiredToggleState
import org.aegira.core.model.MessageRecipientType
import org.aegira.core.model.MessagingCommandParser
import org.aegira.core.model.MessagingIntentParseResult
import org.aegira.core.model.NavOp
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.NormalizedBox
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.PlannerSource
import org.aegira.core.security.InputSanitizer
import org.aegira.core.security.RedLinePolicy
import org.aegira.core.security.Sha256Verifier
import java.io.File
import java.io.FileOutputStream

/**
 * Pluggable offline planner contract.
 * Swap Gemma 4 E2B for FunctionGemma 270M or Qwen3 1.7B without touching Layer 1 or Layer 3.
 */
interface LocalPlannerEngine {
    val source: PlannerSource
    suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan>
    suspend fun decideNextNavStep(
        goal: String,
        packageName: String,
        compactScreen: String,
        stepIndex: Int
    ): Result<NavStepDecision>
    suspend fun suggestAnchorBox(
        screenshotFile: File,
        targetRole: AnchorRole
    ): Result<NormalizedBox>
    fun wipeAndUnload()
}

/**
 * Phone-only system prompts kept ultra-compact to minimize prefill latency on mobile chips.
 * ZERO mention of internet, web, URLs, browsers, or cloud.
 */
object AegiraSystemPrompt {
    const val PLANNER_PROMPT = """Offline phone planner. No memory. Return ONLY compact JSON:
{"summary":"short","confidence":0.95,"steps":[{"index":0,"type":"ALLOWED_ACTION","label":"short","desiredState":"ON|OFF|TOGGLE|null","targetQuery":"contact or app name or SELF or null","recipientType":"SELF_REQUESTER|NAMED_CONTACT|null","messageBody":"text or null"}]}
Rules: Understand broken English, shortcuts (pls,trn,flsh,lgt,mob,loc,whr,batt), typos, emojis. Use ONLY actions in allowed. IMPORTANT: If cmd says "call me", "call back", "ring me", or "call myself", use CALL_CONTACT with targetQuery matching "from". If cmd says "message me X", "message myself X", "send X to me", use SEND_MESSAGE with recipientType="SELF_REQUESTER", targetQuery="SELF", messageBody="X" (NEVER use SEARCH_CONTACT for SELF). If cmd says "message <name> X", use SEND_MESSAGE with recipientType="NAMED_CONTACT", targetQuery="<name>", messageBody="X". "send me your location" means the phone owner's real GPS location via SHARE_LOCATION_TO_REQUESTER. If recipient/body missing or ambiguous or unsafe/disallowed, emit 1 step "ABORT". Max 8 steps."""

    const val NAV_STEP_PROMPT = """Offline phone navigator. Pick ONE next action for the goal from the numbered screen items.
Return ONLY JSON: {"op":"TAP|TYPE|SCROLL_DOWN|SCROLL_UP|BACK|DONE|ABORT","id":2,"text":"only for TYPE","why":"short if ABORT"}
Never tap banking/UPI/password/installer screens."""

    fun screenshotPrompt(role: AnchorRole): String = """
Look at this phone screenshot and locate the single control for: ${role.name}.
Return ONLY valid JSON:
{"xPct": 0.5, "yPct": 0.5, "wPct": 0.18, "hPct": 0.09, "confidence": 0.85, "suggestedLabel": "short label"}
Coordinates are normalized center (0.0 to 1.0) and box width/height (0.02 to 0.9).
If not clearly visible, set confidence to 0.0.
""".trimIndent()
}

@Serializable
internal data class RawPlanDto(
    val summary: String = "",
    val confidence: Float = 0f,
    val steps: List<RawStepDto> = emptyList()
)

@Serializable
internal data class RawStepDto(
    val index: Int = 0,
    val type: String = "",
    val label: String = "",
    val desiredState: String? = null,
    val anchorRole: String? = null,
    val expectedPackage: String? = null,
    val targetQuery: String? = null,
    val verificationHint: String? = null,
    val recipientType: String? = null,
    val messageBody: String? = null
)

/**
 * Strict closed-vocabulary JSON validator.
 * Rejects malformed JSON, unknown actions, actions outside the contact's allowlist,
 * excessive steps, low-confidence plans, and any deviation from deterministic messaging intent.
 */
object PlanJsonParser {
    private val json = Json { ignoreUnknownKeys = false; isLenient = false }
    private val lenientJson = Json { ignoreUnknownKeys = true }
    private const val MIN_CONFIDENCE = 0.55f
    private val prohibitedAnchorKeywords = Regex(
        "\\b(pin|passcode|password|unlock|keypad|lock\\s*screen|pattern)\\b",
        RegexOption.IGNORE_CASE
    )

    fun parseAndValidate(
        rawModelText: String,
        envelope: CommandEnvelope,
        source: PlannerSource
    ): Result<ActionPlan> {
        val messagingIntent = MessagingCommandParser.parse(
            sanitizedCommand = envelope.sanitizedCommand,
            trustedContactNames = envelope.trustedContactNames
        )
        if (messagingIntent is MessagingIntentParseResult.Invalid) {
            return Result.failure(PlanValidationException(messagingIntent.error))
        }

        val extracted = extractJsonObject(rawModelText)
            ?: return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))

        val dto = runCatching { json.decodeFromString<RawPlanDto>(extracted) }
            .getOrElse { return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed())) }

        if (dto.steps.isEmpty() || dto.steps.size > ActionPlan.MAX_STEPS) {
            return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        }
        if (!dto.confidence.isFinite() || dto.confidence > 1.0f) {
            return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        }
        if (dto.confidence < MIN_CONFIDENCE) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.hallucinationAbort(
                        "The AI was not confident enough (${(dto.confidence * 100).toInt()}%) to touch your screen safely."
                    )
                )
            )
        }

        val steps = dto.steps.mapIndexed { idx, s ->
            val actionType = runCatching { ActionType.valueOf(s.type.trim().uppercase()) }
                .getOrElse { return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed())) }

            if (actionType !in envelope.allowedActions) {
                return Result.failure(
                    PlanValidationException(
                        AegiraErrors.safetyBlocked("AI proposed disallowed action ${actionType.name}.")
                    )
                )
            }

            val rawDesired = s.desiredState?.trim()
            val toggle = if (!rawDesired.isNullOrEmpty() && !rawDesired.equals("null", true)) {
                runCatching { DesiredToggleState.valueOf(rawDesired.uppercase()) }
                    .getOrElse { return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed())) }
            } else null

            val rawAnchor = s.anchorRole?.trim()
            val role = if (!rawAnchor.isNullOrEmpty() && !rawAnchor.equals("null", true)) {
                runCatching { AnchorRole.valueOf(rawAnchor.uppercase()) }
                    .getOrElse { return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed())) }
            } else null

            if (role == AnchorRole.LOCK_PAD_CONTAINER) {
                return Result.failure(
                    PlanValidationException(AegiraErrors.safetyBlocked("Lock keypad anchor access is prohibited."))
                )
            }

            val anchorConsistencyErr = validateStepAnchorConsistency(actionType, role, envelope.availableAnchorRoles)
            if (anchorConsistencyErr != null) {
                return Result.failure(PlanValidationException(anchorConsistencyErr))
            }

            val cleanPkg = s.expectedPackage?.trim()?.takeIf { it.isNotEmpty() && !it.equals("null", true) }
            if (cleanPkg != null && RedLinePolicy.isPackageBlocked(cleanPkg)) {
                return Result.failure(
                    PlanValidationException(AegiraErrors.safetyBlocked("Blocked package target ($cleanPkg) is prohibited."))
                )
            }

            val cleanQuery = s.targetQuery?.trim()
                ?.takeIf { it.isNotEmpty() && !it.equals("null", true) }
                ?.let {
                    InputSanitizer.sanitize(
                        it,
                        maxLength = if (actionType == ActionType.SEND_MESSAGE) 120 else 60
                    )
                }
                ?.takeIf { it.isNotEmpty() }
            if (cleanQuery != null && RedLinePolicy.findBlockedPhraseInCommand(cleanQuery) != null) {
                return Result.failure(
                    PlanValidationException(AegiraErrors.safetyBlocked("AI proposed blocked command target text."))
                )
            }

            val cleanLabel = InputSanitizer.sanitize(s.label, maxLength = 60).ifEmpty { actionType.name }
            if (RedLinePolicy.findBlockedPhraseInCommand(cleanLabel) != null) {
                return Result.failure(
                    PlanValidationException(AegiraErrors.safetyBlocked("AI proposed blocked step label."))
                )
            }

            val parsedRecipientType: MessageRecipientType?
            val cleanBody: String?
            val normalizedTargetQuery: String?
            if (actionType == ActionType.SEND_MESSAGE) {
                if (s.targetQuery != null && InputSanitizer.containsProhibitedRawChars(s.targetQuery)) {
                    return Result.failure(
                        PlanValidationException(AegiraErrors.safetyBlocked("AI proposed malformed recipient target."))
                    )
                }
                val rawRec = s.recipientType?.trim()?.uppercase()
                parsedRecipientType = when (rawRec) {
                    "SELF_REQUESTER" -> MessageRecipientType.SELF_REQUESTER
                    "NAMED_CONTACT" -> MessageRecipientType.NAMED_CONTACT
                    else -> return Result.failure(
                        PlanValidationException(
                            AegiraErrors.safetyBlocked("SEND_MESSAGE requires an explicit valid recipientType.")
                        )
                    )
                }
                val allowLiteralNull = (messagingIntent as? MessagingIntentParseResult.Valid)
                    ?.intent?.messageBody?.trim()?.equals("null", ignoreCase = true) == true
                val trimmedBody = s.messageBody?.trim()
                    ?.takeIf { it.isNotEmpty() && (allowLiteralNull || !it.equals("null", true)) }
                    ?: return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
                if (trimmedBody.length > MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH ||
                    InputSanitizer.containsProhibitedRawChars(trimmedBody)
                ) {
                    return Result.failure(
                        PlanValidationException(AegiraErrors.safetyBlocked("AI proposed malformed or oversized message text."))
                    )
                }
                if (RedLinePolicy.findBlockedPhraseInCommand(trimmedBody) != null ||
                    trimmedBody.contains("[PIN_REDACTED]", ignoreCase = true)
                ) {
                    return Result.failure(
                        PlanValidationException(AegiraErrors.safetyBlocked("AI proposed blocked message text."))
                    )
                }
                cleanBody = trimmedBody

                normalizedTargetQuery = when (parsedRecipientType) {
                    MessageRecipientType.SELF_REQUESTER -> {
                        if (cleanQuery == null || !cleanQuery.equals("SELF", ignoreCase = true)) {
                            return Result.failure(
                                PlanValidationException(
                                    AegiraErrors.safetyBlocked("SELF_REQUESTER SEND_MESSAGE must explicitly target SELF.")
                                )
                            )
                        }
                        "SELF"
                    }
                    MessageRecipientType.NAMED_CONTACT -> {
                        cleanQuery?.takeIf {
                            !it.equals("SELF", true) && !it.equals("REQUESTER", true)
                        } ?: return Result.failure(
                            PlanValidationException(
                                AegiraErrors.safetyBlocked("NAMED_CONTACT SEND_MESSAGE requires a named recipient target.")
                            )
                        )
                    }
                }
            } else {
                parsedRecipientType = null
                cleanBody = null
                normalizedTargetQuery = cleanQuery
            }

            val cleanHint = s.verificationHint?.let { InputSanitizer.sanitize(it, maxLength = 80) }
                ?.takeIf { it.isNotEmpty() }
            if (cleanHint != null && RedLinePolicy.findBlockedPhraseInCommand(cleanHint) != null) {
                return Result.failure(
                    PlanValidationException(AegiraErrors.safetyBlocked("AI proposed blocked verification hint text."))
                )
            }

            ActionStep(
                index = idx,
                type = actionType,
                label = cleanLabel,
                desiredState = toggle,
                anchorRole = role,
                expectedPackage = cleanPkg,
                targetQuery = normalizedTargetQuery,
                verificationHint = cleanHint,
                recipientType = parsedRecipientType,
                messageBody = cleanBody
            )
        }

        val intentBindingError = MessagingCommandParser.validatePlanSteps(steps, messagingIntent)
        if (intentBindingError != null) {
            return Result.failure(PlanValidationException(intentBindingError))
        }

        val policyError = PermissionPolicy.validatePlanSteps(
            steps = steps,
            allowedActions = envelope.allowedActions,
            isDeviceLocked = envelope.isPhoneCurrentlyLocked
        )
        if (policyError != null) {
            return Result.failure(PlanValidationException(policyError))
        }

        val cleanSummary = InputSanitizer.sanitize(dto.summary, maxLength = 80).ifEmpty { "Planned action" }
        if (RedLinePolicy.findBlockedPhraseInCommand(cleanSummary) != null) {
            return Result.failure(
                PlanValidationException(AegiraErrors.safetyBlocked("AI proposed blocked plan summary."))
            )
        }
        return Result.success(
            ActionPlan(
                requestId = envelope.requestId,
                summary = cleanSummary,
                steps = steps,
                plannedBy = source,
                confidence = dto.confidence
            )
        )
    }

    private fun validateStepAnchorConsistency(
        actionType: ActionType,
        anchorRole: AnchorRole?,
        availableAnchors: Set<AnchorRole>
    ): AegiraError? {
        if (actionType == ActionType.TAP_ANCHOR && anchorRole == null) {
            return AegiraErrors.safetyBlocked("TAP_ANCHOR requires a specific non-ambiguous anchorRole.")
        }
        if (actionType == ActionType.TAP_ANCHOR &&
            anchorRole != AnchorRole.MOBILE_DATA_TILE &&
            anchorRole != AnchorRole.QUICK_SETTINGS_HANDLE
        ) {
            return AegiraErrors.safetyBlocked("TAP_ANCHOR cannot use anchorRole ${anchorRole?.name}.")
        }
        if (anchorRole != null) {
            val validForAction = when (actionType) {
                ActionType.TOGGLE_FLASHLIGHT -> anchorRole == AnchorRole.FLASHLIGHT_TILE
                ActionType.TOGGLE_MOBILE_DATA -> anchorRole == AnchorRole.MOBILE_DATA_TILE
                ActionType.OPEN_QUICK_SETTINGS -> anchorRole == AnchorRole.QUICK_SETTINGS_HANDLE
                ActionType.TAP_ANCHOR -> anchorRole == AnchorRole.MOBILE_DATA_TILE || anchorRole == AnchorRole.QUICK_SETTINGS_HANDLE
                ActionType.VERIFY_STATE -> anchorRole != AnchorRole.LOCK_PAD_CONTAINER
                else -> false
            }
            if (!validForAction) {
                return AegiraErrors.safetyBlocked("Anchor ${anchorRole.name} is inconsistent with step ${actionType.name}.")
            }
            if (actionType == ActionType.TAP_ANCHOR && availableAnchors.isNotEmpty() && anchorRole !in availableAnchors) {
                return AegiraErrors.safetyBlocked("Anchor ${anchorRole.name} is missing or stale relative to validated screen anchors.")
            }
        }
        return null
    }

    fun parseNavDecision(rawModelText: String): Result<NavStepDecision> {
        val extracted = extractJsonObject(rawModelText)
            ?: return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        val decision = runCatching {
            json.decodeFromString<NavStepDecision>(extracted)
        }.getOrElse {
            return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        }
        val cleanText = decision.text?.let { InputSanitizer.sanitize(it, maxLength = 120) }
        val cleanWhy = decision.why?.let { InputSanitizer.sanitize(it, maxLength = 80) }
        val decId = decision.id
        when (decision.op) {
            NavOp.TAP -> if (decId == null || decId <= 0) {
                return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
            }
            NavOp.TYPE -> {
                if (decId == null || decId <= 0 || cleanText.isNullOrEmpty()) {
                    return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
                }
                if (RedLinePolicy.findBlockedPhraseInCommand(cleanText) != null) {
                    return Result.failure(
                        PlanValidationException(AegiraErrors.safetyBlocked("Navigation input blocked by security policy."))
                    )
                }
            }
            NavOp.SCROLL_DOWN, NavOp.SCROLL_UP, NavOp.BACK, NavOp.DONE, NavOp.ABORT -> Unit
        }
        return Result.success(decision.copy(text = cleanText, why = cleanWhy))
    }

    fun parseAnchorBox(rawModelText: String, targetRole: AnchorRole? = null): Result<NormalizedBox> {
        if (targetRole == AnchorRole.LOCK_PAD_CONTAINER) {
            return Result.failure(
                PlanValidationException(AegiraErrors.safetyBlocked("Lock keypad anchor mapping is permanently prohibited."))
            )
        }
        val extracted = extractJsonObject(rawModelText)
            ?: return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        val box = runCatching {
            lenientJson.decodeFromString<NormalizedBox>(extracted)
        }.getOrElse { return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed())) }

        if (!box.xPct.isFinite() || !box.yPct.isFinite() ||
            !box.wPct.isFinite() || !box.hPct.isFinite() || !box.confidence.isFinite()
        ) {
            return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        }
        if (box.xPct !in 0.01f..0.99f || box.yPct !in 0.01f..0.99f ||
            box.wPct !in 0.01f..0.95f || box.hPct !in 0.01f..0.95f
        ) {
            return Result.failure(
                PlanValidationException(AegiraErrors.safetyBlocked("Suggested screen anchor bounds are invalid or out of screen range."))
            )
        }
        val left = box.xPct - (box.wPct / 2f)
        val right = box.xPct + (box.wPct / 2f)
        val top = box.yPct - (box.hPct / 2f)
        val bottom = box.yPct + (box.hPct / 2f)
        if (left < -0.02f || right > 1.02f || top < -0.02f || bottom > 1.02f) {
            return Result.failure(
                PlanValidationException(AegiraErrors.safetyBlocked("Suggested anchor box extends outside screen boundaries."))
            )
        }
        if (box.confidence !in MIN_CONFIDENCE..1.0f) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.hallucinationAbort("Suggested anchor confidence is missing or too low.")
                )
            )
        }
        val cleanLabel = InputSanitizer.sanitize(box.suggestedLabel, maxLength = 40)
        if (RedLinePolicy.findBlockedPhraseInCommand(cleanLabel) != null ||
            prohibitedAnchorKeywords.containsMatchIn(cleanLabel)
        ) {
            return Result.failure(
                PlanValidationException(AegiraErrors.safetyBlocked("Suggested anchor label references prohibited UI."))
            )
        }
        return Result.success(box.copy(suggestedLabel = cleanLabel))
    }

    private fun extractJsonObject(text: String): String? {
        val start = text.indexOf('{')
        val end = text.lastIndexOf('}')
        if (start < 0 || end <= start) return null
        return text.substring(start, end + 1)
    }
}

class PlanValidationException(val aegiraError: AegiraError) : Exception(aegiraError.line1)

/**
 * Deterministic safe planner used before the user imports the Gemma 4 E2B (.litertlm) file,
 * and for dry-run safety verification tests.
 */
class DeterministicMockPlanner : LocalPlannerEngine {
    override val source: PlannerSource = PlannerSource.DETERMINISTIC_MOCK

    override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
        val rawLower = envelope.sanitizedCommand.lowercase()
        val steps = mutableListOf<ActionStep>()

        fun addStep(
            type: ActionType,
            label: String,
            desired: DesiredToggleState? = null,
            role: AnchorRole? = null,
            pkg: String? = null,
            query: String? = null,
            recipientType: MessageRecipientType? = null,
            messageBody: String? = null
        ) {
            if (type in envelope.allowedActions) {
                steps += ActionStep(
                    index = steps.size,
                    type = type,
                    label = label,
                    desiredState = desired,
                    anchorRole = role,
                    expectedPackage = pkg,
                    targetQuery = query,
                    recipientType = recipientType,
                    messageBody = messageBody
                )
            }
        }

        // First check explicit sender-relative or named outbound messaging intent cleanly.
        val msgParse = MessagingCommandParser.parse(
            sanitizedCommand = envelope.sanitizedCommand,
            trustedContactNames = envelope.trustedContactNames
        )
        when (msgParse) {
            is MessagingIntentParseResult.Invalid -> {
                return Result.failure(PlanValidationException(msgParse.error))
            }
            is MessagingIntentParseResult.Valid -> {
                val msgIntent = msgParse.intent
                if (ActionType.SEND_MESSAGE !in envelope.allowedActions) {
                    return Result.failure(
                        PlanValidationException(
                            AegiraErrors.safetyBlocked("Sending messages is not authorized for this contact.")
                        )
                    )
                }
                if (msgIntent.messageBody.length > MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH) {
                    return Result.failure(
                        PlanValidationException(
                            AegiraErrors.safetyBlocked("Message body exceeds maximum allowed length (${MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH} characters).")
                        )
                    )
                }
                val bodyBlocked = RedLinePolicy.findBlockedPhraseInCommand(msgIntent.messageBody)
                if (bodyBlocked != null || msgIntent.messageBody.contains("[PIN_REDACTED]", ignoreCase = true)) {
                    return Result.failure(
                        PlanValidationException(
                            AegiraErrors.safetyBlocked("Message text requested blocked or redacted sensitive content.")
                        )
                    )
                }
                val stepLabel = if (msgIntent.recipientType == MessageRecipientType.SELF_REQUESTER) {
                    "Send message to requester (SELF)"
                } else {
                    "Send message to ${msgIntent.targetQuery}"
                }
                addStep(
                    type = ActionType.SEND_MESSAGE,
                    label = stepLabel,
                    query = msgIntent.targetQuery,
                    recipientType = msgIntent.recipientType,
                    messageBody = msgIntent.messageBody
                )
                val bindingErr = MessagingCommandParser.validatePlanSteps(steps, msgParse)
                if (bindingErr != null) {
                    return Result.failure(PlanValidationException(bindingErr))
                }
                val policyErr = PermissionPolicy.validatePlanSteps(
                    steps = steps,
                    allowedActions = envelope.allowedActions,
                    isDeviceLocked = envelope.isPhoneCurrentlyLocked
                )
                if (policyErr != null) {
                    return Result.failure(PlanValidationException(policyErr))
                }
                return Result.success(
                    ActionPlan(
                        requestId = envelope.requestId,
                        summary = stepLabel.take(80),
                        steps = steps,
                        plannedBy = source,
                        confidence = 0.99f
                    )
                )
            }
            MessagingIntentParseResult.NotMessaging -> Unit
        }

        // Intent normalization for broken English, shortcuts, typos, and emojis
        val asksOff = Regex("\\b(off|of|disable|stop|close|shut|bandh|band)\\b|❌|🚫").containsMatchIn(rawLower) &&
            !Regex("\\b(turn\\s+on|switch\\s+on|enable|on\\s+pls)\\b").containsMatchIn(rawLower)
        val asksOn = Regex("\\b(on|enable|start|open|chalu|trn\\s*on)\\b").containsMatchIn(rawLower)
        val desired = when {
            asksOff -> DesiredToggleState.OFF
            asksOn -> DesiredToggleState.ON
            else -> DesiredToggleState.TOGGLE
        }

        val wantsFlashlight = Regex(
            "\\b(flash\\s*light|flsh\\s*lgt|flsh|flash|torch|trch|lgt|light|lite)\\b|🔦|💡"
        ).containsMatchIn(rawLower)
        val wantsMobileData = Regex(
            "\\b(mobile\\s*data|mob\\s*data|mob\\s*dat|cellular|4g|5g|net|data|dat)\\b|📶|🌐"
        ).containsMatchIn(rawLower)
        val wantsLocation = Regex(
            "\\b(location|loc|gps|where|whr|wher|map|place|r\\s*u)\\b|📍|🗺"
        ).containsMatchIn(rawLower)
        val wantsStatus = Regex(
            "\\b(status|stat|battery|batt|bat|charge|chrg|ok|okay|safe|check|chk)\\b|🔋|✅|❤"
        ).containsMatchIn(rawLower)
        val callMatch = Regex("\\b(?:call|dial|ring|search\\s+contact|find\\s+contact)\\s+(?:to\\s+)?([a-z0-9][a-z0-9\\s]{0,30})").find(rawLower)
        val openAppMatch = Regex("\\bopen\\s+([a-z0-9][a-z0-9\\s]{0,24})").find(rawLower)
        val wantsCall = callMatch != null || wantsCallIntent(rawLower)

        val wantsSearchOnly = rawLower.contains("search") || rawLower.contains("find")
        val callAuthorized = if (wantsSearchOnly) {
            ActionType.SEARCH_CONTACT in envelope.allowedActions
        } else {
            ActionType.CALL_CONTACT in envelope.allowedActions
        }

        if (wantsFlashlight && ActionType.TOGGLE_FLASHLIGHT !in envelope.allowedActions) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("Flashlight control is not authorized for this contact.")
                )
            )
        }
        if (wantsMobileData && ActionType.TOGGLE_MOBILE_DATA !in envelope.allowedActions) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("Mobile data control is not authorized for this contact.")
                )
            )
        }
        if (wantsLocation && ActionType.SHARE_LOCATION_TO_REQUESTER !in envelope.allowedActions) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("Location sharing is not authorized for this contact.")
                )
            )
        }
        if (wantsCall && !callAuthorized) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("Contact search/calling is not authorized for this contact.")
                )
            )
        }
        if (openAppMatch != null && !wantsFlashlight && !wantsMobileData && !wantsCall &&
            ActionType.OPEN_APP !in envelope.allowedActions
        ) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("Opening applications is not authorized for this contact.")
                )
            )
        }

        if (wantsFlashlight) {
            val label = when (desired) {
                DesiredToggleState.ON -> "Turn flashlight ON"
                DesiredToggleState.OFF -> "Turn flashlight OFF"
                DesiredToggleState.TOGGLE -> "Toggle flashlight"
            }
            addStep(ActionType.TOGGLE_FLASHLIGHT, label, desired = desired)
        }

        if (wantsMobileData) {
            addStep(
                ActionType.OPEN_QUICK_SETTINGS,
                "Open Quick Settings panel",
                role = AnchorRole.QUICK_SETTINGS_HANDLE,
                pkg = "com.android.systemui"
            )
            addStep(
                ActionType.TOGGLE_MOBILE_DATA,
                when (desired) {
                    DesiredToggleState.ON -> "Tap Mobile Data ON"
                    DesiredToggleState.OFF -> "Tap Mobile Data OFF"
                    DesiredToggleState.TOGGLE -> "Tap Mobile Data tile"
                },
                desired = desired,
                role = AnchorRole.MOBILE_DATA_TILE,
                pkg = "com.android.systemui"
            )
        }

        if (callMatch != null) {
            val rawTarget = callMatch.groupValues[1].trim()
                .replace(Regex("\\b(pls|please|now|on|phone|back)\\b"), "")
                .trim()
            val isSelfPronoun = rawTarget.isEmpty() ||
                rawTarget.lowercase() in setOf("me", "myself", "us", "here", "this number", "back")
            val targetName = if (isSelfPronoun && envelope.requesterName.isNotBlank()) {
                envelope.requesterName
            } else {
                rawTarget.ifEmpty { envelope.requesterName.ifBlank { "contact" } }
            }
            addStep(
                type = if (wantsSearchOnly) ActionType.SEARCH_CONTACT else ActionType.CALL_CONTACT,
                label = if (wantsSearchOnly) "Find contact $targetName" else "Locate & call $targetName",
                query = targetName
            )
        } else if (openAppMatch != null && !wantsFlashlight && !wantsMobileData) {
            val appName = openAppMatch.groupValues[1].trim().take(24)
            addStep(ActionType.OPEN_APP, "Open $appName", query = appName)
        }

        if (wantsStatus && ActionType.GET_STATUS_SNAPSHOT in envelope.allowedActions) {
            addStep(ActionType.GET_STATUS_SNAPSHOT, "Collect phone status snapshot")
        }
        if (wantsLocation) {
            addStep(ActionType.SHARE_LOCATION_TO_REQUESTER, "Collect live location")
        } else if (steps.isEmpty()) {
            if (Regex("^(?:send|reply)\\b", RegexOption.IGNORE_CASE).containsMatchIn(rawLower)) {
                return Result.failure(
                    PlanValidationException(
                        AegiraErrors.safetyBlocked("Unsupported or ambiguous messaging phrasing; specify an explicit recipient and message.")
                    )
                )
            }
            addStep(ActionType.GET_STATUS_SNAPSHOT, "Collect phone status snapshot")
        }

        if (steps.isEmpty()) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("No allowed actions matched this request.")
                )
            )
        }

        val finalSteps = steps.take(ActionPlan.MAX_STEPS)
        val policyError = PermissionPolicy.validatePlanSteps(
            steps = finalSteps,
            allowedActions = envelope.allowedActions,
            isDeviceLocked = envelope.isPhoneCurrentlyLocked
        )
        if (policyError != null) {
            return Result.failure(PlanValidationException(policyError))
        }

        return Result.success(
            ActionPlan(
                requestId = envelope.requestId,
                summary = finalSteps.joinToString(" · ") { it.label }.take(80),
                steps = finalSteps,
                plannedBy = source,
                confidence = 0.99f
            )
        )
    }

    private fun wantsCallIntent(rawLower: String): Boolean =
        Regex("\\b(call|calls|calling|dial|ring)\\b|📞").containsMatchIn(rawLower)

    override suspend fun decideNextNavStep(
        goal: String,
        packageName: String,
        compactScreen: String,
        stepIndex: Int
    ): Result<NavStepDecision> {
        if (stepIndex >= 10) {
            return Result.success(NavStepDecision(op = NavOp.ABORT, why = "Reached max safe navigation steps."))
        }
        val lines = compactScreen.lines()
        val goalLower = goal.lowercase()
        val matchingLine = lines.firstOrNull { line ->
            val lower = line.lowercase()
            goalLower.split(Regex("\\s+")).any { token -> token.length >= 3 && lower.contains(token) }
        }
        if (matchingLine != null) {
            val id = Regex("\\[(\\d+)]").find(matchingLine)?.groupValues?.get(1)?.toIntOrNull()
            if (id != null) {
                return Result.success(NavStepDecision(op = NavOp.TAP, id = id))
            }
        }
        return Result.success(NavStepDecision(op = NavOp.DONE))
    }

    override suspend fun suggestAnchorBox(
        screenshotFile: File,
        targetRole: AnchorRole
    ): Result<NormalizedBox> {
        val box = when (targetRole) {
            AnchorRole.MOBILE_DATA_TILE -> NormalizedBox(0.28f, 0.28f, 0.24f, 0.11f, 0.50f, "Mobile Data")
            AnchorRole.FLASHLIGHT_TILE -> NormalizedBox(0.72f, 0.28f, 0.24f, 0.11f, 0.50f, "Flashlight")
            AnchorRole.QUICK_SETTINGS_HANDLE -> NormalizedBox(0.50f, 0.04f, 0.30f, 0.04f, 0.60f, "Top Handle")
            AnchorRole.CONFIRM_DIALOG_BUTTON -> NormalizedBox(0.70f, 0.56f, 0.24f, 0.07f, 0.50f, "Confirm")
            AnchorRole.LOCK_PAD_CONTAINER -> return Result.failure(
                PlanValidationException(AegiraErrors.safetyBlocked("Lock keypad anchor mapping is permanently prohibited."))
            )
        }
        return Result.success(box)
    }

    override fun wipeAndUnload() {
        // Stateless; nothing to wipe.
    }
}

/**
 * Offline Storage Access Framework model importer & SHA-256 integrity store.
 * Because AEGIRA has ZERO INTERNET permission, Gemma 4 E2B (.litertlm) is imported from local storage.
 */
data class ImportedModelMeta(
    val fileName: String,
    val absolutePath: String,
    val sha256Hex: String,
    val sizeBytes: Long,
    val verifiedAtEpochMs: Long
)

class OfflineModelStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("aegira_model_meta", Context.MODE_PRIVATE)
    private val modelsDir = File(context.filesDir, "offline_models").apply { mkdirs() }

    fun getImportedModel(): ImportedModelMeta? {
        val path = prefs.getString("path", null) ?: return null
        val file = File(path)
        if (!file.exists()) return null
        return ImportedModelMeta(
            fileName = prefs.getString("name", file.name) ?: file.name,
            absolutePath = path,
            sha256Hex = prefs.getString("sha256", "") ?: "",
            sizeBytes = file.length(),
            verifiedAtEpochMs = prefs.getLong("verifiedAt", 0L)
        )
    }

    suspend fun importFromUri(
        uri: Uri,
        displayName: String,
        expectedSha256Hex: String? = null
    ): Result<ImportedModelMeta> = withContext(Dispatchers.IO) {
        val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "gemma4_e2b.litertlm" }
        val target = File(modelsDir, safeName)
        val temp = File(modelsDir, "$safeName.importing")
        try {
            val input = context.contentResolver.openInputStream(uri)
                ?: return@withContext Result.failure(IllegalArgumentException("Could not open selected file"))
            input.use { src ->
                FileOutputStream(temp).use { dst ->
                    src.copyTo(dst, bufferSize = 128 * 1024)
                }
            }
            val actualHash = temp.inputStream().use { Sha256Verifier.hashStream(it) }
            if (!expectedSha256Hex.isNullOrBlank() && !Sha256Verifier.constantTimeEquals(actualHash, expectedSha256Hex.trim())) {
                temp.delete()
                return@withContext Result.failure(PlanValidationException(AegiraErrors.modelIntegrityFailed()))
            }
            if (target.exists()) target.delete()
            temp.renameTo(target)

            val meta = ImportedModelMeta(
                fileName = safeName,
                absolutePath = target.absolutePath,
                sha256Hex = actualHash,
                sizeBytes = target.length(),
                verifiedAtEpochMs = System.currentTimeMillis()
            )
            prefs.edit()
                .putString("path", meta.absolutePath)
                .putString("name", meta.fileName)
                .putString("sha256", meta.sha256Hex)
                .putLong("verifiedAt", meta.verifiedAtEpochMs)
                .apply()
            Result.success(meta)
        } catch (t: Throwable) {
            temp.delete()
            Result.failure(t)
        }
    }

    fun removeModel() {
        getImportedModel()?.let { File(it.absolutePath).delete() }
        prefs.edit().clear().apply()
    }
}

/**
 * Air-gapped local service running in dedicated process `:aegira_brain`.
 * Strictly zero network permission, zero conversation history, and lazy load/unload lifecycle.
 */
class AegiraBrainService : Service() {
    inner class LocalBrainBinder : Binder() {
        fun getService(): AegiraBrainService = this@AegiraBrainService
    }

    private val binder = LocalBrainBinder()
    private val modelStore by lazy { OfflineModelStore(applicationContext) }
    private val mockPlanner = DeterministicMockPlanner()

    override fun onBind(intent: Intent?): IBinder = binder

    suspend fun planOnceAndWipe(
        envelope: CommandEnvelope,
        preferMockIfNoModel: Boolean
    ): Result<ActionPlan> {
        val imported = modelStore.getImportedModel()
        val engine: LocalPlannerEngine = when {
            imported != null -> LiteRtLmPlannerEngine(imported.absolutePath)
            preferMockIfNoModel -> mockPlanner
            else -> return Result.failure(PlanValidationException(AegiraErrors.modelNotLoaded()))
        }
        return try {
            engine.plan(envelope)
        } finally {
            // Amnesiac AI guarantee: wipe session and unload model from RAM after EVERY single call.
            engine.wipeAndUnload()
        }
    }

    suspend fun suggestAnchorOnceAndWipe(
        screenshotFile: File,
        role: AnchorRole
    ): Result<NormalizedBox> {
        val imported = modelStore.getImportedModel()
        val engine: LocalPlannerEngine = if (imported != null) {
            LiteRtLmPlannerEngine(imported.absolutePath)
        } else {
            mockPlanner
        }
        return try {
            engine.suggestAnchorBox(screenshotFile, role)
        } finally {
            engine.wipeAndUnload()
        }
    }
}

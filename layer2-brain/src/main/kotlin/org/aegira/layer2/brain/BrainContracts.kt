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
import org.aegira.core.model.NavOp
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.NormalizedBox
import org.aegira.core.model.PlannerSource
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
{"summary":"short","confidence":0.95,"steps":[{"index":0,"type":"ALLOWED_ACTION","label":"short","desiredState":"ON|OFF|TOGGLE|null","targetQuery":"contact or app name or null"}]}
Rules: Understand broken English, shortcuts (pls,trn,flsh,lgt,mob,loc,whr,batt), typos, emojis. Use ONLY actions in allowed. Respect scope note by intent (empty=all allowed). IMPORTANT: If cmd says "call me", "call back", "ring me", or "call myself", targetQuery MUST be the value of "from" (the sender's own name, NEVER the literal word "me"). "send me your location" means the phone owner's real GPS location via SHARE_LOCATION_TO_REQUESTER. For calling/finding a person, use CALL_CONTACT or SEARCH_CONTACT with targetQuery. For opening an app, use OPEN_APP with targetQuery. If unsafe/disallowed/unclear, emit 1 step "ABORT". If pin=true and locked=true and REQUEST_EMERGENCY_UNLOCK allowed, put it first. Max 8 steps."""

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
    val verificationHint: String? = null
)

/**
 * Strict closed-vocabulary JSON validator.
 * Rejects malformed JSON, unknown actions, actions outside the contact's allowlist,
 * excessive steps, or low-confidence plans.
 */
object PlanJsonParser {
    private val json = Json { ignoreUnknownKeys = false; isLenient = false }
    private val lenientJson = Json { ignoreUnknownKeys = true }
    private const val MIN_CONFIDENCE = 0.55f

    fun parseAndValidate(
        rawModelText: String,
        envelope: CommandEnvelope,
        source: PlannerSource
    ): Result<ActionPlan> {
        val extracted = extractJsonObject(rawModelText)
            ?: return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))

        val dto = runCatching { json.decodeFromString<RawPlanDto>(extracted) }
            .getOrElse { return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed())) }

        if (dto.steps.isEmpty() || dto.steps.size > ActionPlan.MAX_STEPS) {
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

            val toggle = s.desiredState?.takeIf { it.isNotBlank() && !it.equals("null", true) }?.let {
                runCatching { DesiredToggleState.valueOf(it.trim().uppercase()) }.getOrNull()
            }
            val role = s.anchorRole?.takeIf { it.isNotBlank() && !it.equals("null", true) }?.let {
                runCatching { AnchorRole.valueOf(it.trim().uppercase()) }.getOrNull()
            }

            ActionStep(
                index = idx,
                type = actionType,
                label = s.label.trim().take(60).ifEmpty { actionType.name },
                desiredState = toggle,
                anchorRole = role,
                expectedPackage = s.expectedPackage?.trim()?.takeIf { it.isNotEmpty() && !it.equals("null", true) },
                targetQuery = s.targetQuery?.trim()?.takeIf { it.isNotEmpty() && !it.equals("null", true) }?.take(60),
                verificationHint = s.verificationHint?.trim()?.take(80)
            )
        }

        return Result.success(
            ActionPlan(
                requestId = envelope.requestId,
                summary = dto.summary.trim().take(80).ifEmpty { "Planned action" },
                steps = steps,
                plannedBy = source,
                confidence = dto.confidence
            )
        )
    }

    fun parseNavDecision(rawModelText: String): Result<NavStepDecision> {
        val extracted = extractJsonObject(rawModelText)
            ?: return Result.failure(PlanValidationException(AegiraErrors.modelParseFailed()))
        return runCatching {
            lenientJson.decodeFromString<NavStepDecision>(extracted)
        }.recoverCatching {
            throw PlanValidationException(AegiraErrors.modelParseFailed())
        }
    }

    fun parseAnchorBox(rawModelText: String): Result<NormalizedBox> {
        val extracted = extractJsonObject(rawModelText)
            ?: return Result.failure(IllegalArgumentException("No box JSON returned"))
        val box = runCatching {
            lenientJson.decodeFromString<NormalizedBox>(extracted)
        }.getOrElse { return Result.failure(it) }

        val clamped = box.copy(
            xPct = box.xPct.coerceIn(0.05f, 0.95f),
            yPct = box.yPct.coerceIn(0.05f, 0.95f),
            wPct = box.wPct.coerceIn(0.04f, 0.9f),
            hPct = box.hPct.coerceIn(0.03f, 0.9f),
            confidence = box.confidence.coerceIn(0f, 1f)
        )
        return Result.success(clamped)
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
            query: String? = null
        ) {
            if (type in envelope.allowedActions) {
                steps += ActionStep(
                    index = steps.size,
                    type = type,
                    label = label,
                    desiredState = desired,
                    anchorRole = role,
                    expectedPackage = pkg,
                    targetQuery = query
                )
            }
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

        if (envelope.hasEphemeralUnlockToken && envelope.isPhoneCurrentlyLocked) {
            addStep(ActionType.REQUEST_EMERGENCY_UNLOCK, "Attempt one-time emergency unlock")
        }

        // Intent-based scope filtering from the Trusted Person's plain-text note
        // (Empty note = allowed to request any enabled safe skill!)
        val scopeNote = envelope.contactScopeNote.trim().lowercase()
        val scopeDenied = mutableSetOf<ActionType>()
        if (scopeNote.isNotEmpty()) {
            val isAllowOnlyPhrase = Regex("\\b(only|just|can\\s+ask|can\\s+make|can\\s+use|is\\s+fine|allowed)\\b").containsMatchIn(scopeNote) &&
                !Regex("\\b(cannot|can't|cant|don't|dont|do\\s+not|never|no|except|without|block)\\b").containsMatchIn(scopeNote)

            val mentionsFlash = Regex("\\b(flash\\s*light|flash|torch|light|lgt)\\b").containsMatchIn(scopeNote)
            val mentionsData = Regex("\\b(mobile\\s*data|data|internet|net|4g|5g)\\b").containsMatchIn(scopeNote)
            val mentionsLoc = Regex("\\b(location|loc|gps|where|map)\\b").containsMatchIn(scopeNote)
            val mentionsStatus = Regex("\\b(status|battery|batt|check)\\b").containsMatchIn(scopeNote)
            val mentionsCalls = Regex("\\b(call|calls|calling|phone\\s*call|dial|ring)\\b").containsMatchIn(scopeNote)

            if (isAllowOnlyPhrase) {
                if (!mentionsFlash) scopeDenied += ActionType.TOGGLE_FLASHLIGHT
                if (!mentionsData) {
                    scopeDenied += ActionType.TOGGLE_MOBILE_DATA
                    scopeDenied += ActionType.OPEN_QUICK_SETTINGS
                }
                if (!mentionsLoc) scopeDenied += ActionType.SHARE_LOCATION_TO_REQUESTER
                if (!mentionsStatus) scopeDenied += ActionType.GET_STATUS_SNAPSHOT
                if (!mentionsCalls) {
                    scopeDenied += ActionType.CALL_CONTACT
                    scopeDenied += ActionType.SEARCH_CONTACT
                }
            } else {
                // Deny phrasing ("cannot turn on data", "no flashlight", "do not share location", "no calls")
                if (mentionsFlash) scopeDenied += ActionType.TOGGLE_FLASHLIGHT
                if (mentionsData) {
                    scopeDenied += ActionType.TOGGLE_MOBILE_DATA
                    scopeDenied += ActionType.OPEN_QUICK_SETTINGS
                }
                if (mentionsLoc) scopeDenied += ActionType.SHARE_LOCATION_TO_REQUESTER
                if (mentionsStatus) scopeDenied += ActionType.GET_STATUS_SNAPSHOT
                if (mentionsCalls) {
                    scopeDenied += ActionType.CALL_CONTACT
                    scopeDenied += ActionType.SEARCH_CONTACT
                }
            }
        }

        if (wantsCall && ActionType.CALL_CONTACT in scopeDenied) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("This person's note does not allow call requests.")
                )
            )
        }

        if (wantsFlashlight && ActionType.TOGGLE_FLASHLIGHT in scopeDenied) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("This person's note does not allow flashlight requests.")
                )
            )
        }
        if (wantsMobileData && ActionType.TOGGLE_MOBILE_DATA in scopeDenied) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("This person's note does not allow mobile data requests.")
                )
            )
        }
        if (wantsLocation && ActionType.SHARE_LOCATION_TO_REQUESTER in scopeDenied) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("This person's note does not allow location requests.")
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
            val isSearchOnly = rawLower.contains("search") || rawLower.contains("find")
            addStep(
                type = if (isSearchOnly) ActionType.SEARCH_CONTACT else ActionType.CALL_CONTACT,
                label = if (isSearchOnly) "Find contact $targetName" else "Locate & call $targetName",
                query = targetName
            )
        } else if (openAppMatch != null && !wantsFlashlight && !wantsMobileData) {
            val appName = openAppMatch.groupValues[1].trim().take(24)
            addStep(ActionType.OPEN_APP, "Open $appName", query = appName)
        }

        if (wantsLocation) {
            addStep(ActionType.SHARE_LOCATION_TO_REQUESTER, "Collect status and live location")
        } else if (wantsStatus || steps.isEmpty()) {
            addStep(ActionType.GET_STATUS_SNAPSHOT, "Collect phone status snapshot")
        }

        if (steps.isEmpty()) {
            return Result.failure(
                PlanValidationException(
                    AegiraErrors.safetyBlocked("No allowed actions matched this request.")
                )
            )
        }

        return Result.success(
            ActionPlan(
                requestId = envelope.requestId,
                summary = steps.joinToString(" · ") { it.label }.take(80),
                steps = steps.take(ActionPlan.MAX_STEPS),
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
            AnchorRole.LOCK_PAD_CONTAINER -> NormalizedBox(0.50f, 0.72f, 0.80f, 0.34f, 0.50f, "Keypad")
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

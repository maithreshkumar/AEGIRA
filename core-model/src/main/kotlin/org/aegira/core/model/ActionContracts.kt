package org.aegira.core.model

import kotlinx.serialization.Serializable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shared thread-safe Emergency STOP and revocation epoch registry.
 * Lives in `:core-model` so events sample an immutable [stopEpoch] synchronously at ingress/creation
 * without circular dependencies across Layer 1, Layer 2, Layer 3, and `:app`.
 *
 * Security invariants:
 * - [stopEpoch] is strictly monotonic and never decremented or reset.
 * - An active Emergency STOP latch ([emergencyStopRequested]) CANNOT be cleared by incoming external
 *   notifications; only explicit owner reset ([resumeAfterEmergencyStopByOwner] / test harness reset)
 *   clears the latch, while pre-STOP queued events remain rejected via epoch mismatch.
 */
object EmergencyStopRegistry {
    private val stateLock = Any()

    val emergencyStopRequested = AtomicBoolean(false)
    val revocationStopRequested = AtomicBoolean(false)

    private var stopEpoch: Long = 0L
    private var revocationEpoch: Long = 0L

    @Volatile
    var onStopEpochAdvanced: ((Long) -> Unit)? = null

    @Volatile
    var onOverlayHideRequested: (() -> Unit)? = null

    @Volatile
    var onEmergencyStopCallback: (() -> Unit)? = null

    fun currentStopEpoch(): Long = synchronized(stateLock) { stopEpoch }

    fun currentRevocationEpoch(): Long = synchronized(stateLock) { revocationEpoch }

    fun isStopOrRevoked(): Boolean =
        emergencyStopRequested.get() || revocationStopRequested.get()

    fun requestEmergencyStop(invokeCallback: Boolean = true): Long {
        val newEpoch = synchronized(stateLock) {
            emergencyStopRequested.set(true)
            stopEpoch += 1L
            stopEpoch
        }
        onStopEpochAdvanced?.invoke(newEpoch)
        onOverlayHideRequested?.invoke()
        if (invokeCallback) {
            onEmergencyStopCallback?.invoke()
        }
        return newEpoch
    }

    fun requestRevocationStop(): Long {
        val newEpoch = synchronized(stateLock) {
            revocationStopRequested.set(true)
            revocationEpoch += 1L
            revocationEpoch
        }
        onOverlayHideRequested?.invoke()
        return newEpoch
    }

    /**
     * Atomically verifies that NO emergency stop occurred since [expectedStopEpoch], that NO active
     * emergency stop latch is latched, and that NO newer revocation occurred since
     * [expectedRevocationEpoch]; only then clears a prior completed revocation latch.
     */
    fun clearPriorRevocationIfEpochMatches(
        expectedStopEpoch: Long,
        expectedRevocationEpoch: Long? = null
    ): Boolean =
        synchronized(stateLock) {
            if (expectedStopEpoch < 0L || stopEpoch != expectedStopEpoch) return@synchronized false
            if (emergencyStopRequested.get()) return@synchronized false
            if (expectedRevocationEpoch != null && revocationEpoch != expectedRevocationEpoch) {
                return@synchronized false
            }
            revocationStopRequested.set(false)
            true
        }

    /**
     * Explicit owner-initiated resume after an Emergency STOP in the local app UI.
     * Clears the latches AND advances [stopEpoch] monotonically so events created either
     * BEFORE or DURING the STOP window remain permanently rejected.
     */
    fun resumeAfterEmergencyStopByOwner(): Long {
        val newEpoch = synchronized(stateLock) {
            emergencyStopRequested.set(false)
            revocationStopRequested.set(false)
            stopEpoch += 1L
            stopEpoch
        }
        onStopEpochAdvanced?.invoke(newEpoch)
        return newEpoch
    }

    /**
     * Test/harness reset only (preserves monotonic [stopEpoch]).
     */
    fun clearEmergencyStop() {
        synchronized(stateLock) {
            emergencyStopRequested.set(false)
            revocationStopRequested.set(false)
        }
    }
}

/**
 * Closed vocabulary of actions AEGIRA is ever allowed to plan or execute.
 * There are intentionally NO internet, browser, URL, shell, device-unlock,
 * banking, or app-uninstall actions in this enum.
 */
@Serializable
enum class ActionType {
    TOGGLE_FLASHLIGHT,
    TOGGLE_MOBILE_DATA,
    GET_STATUS_SNAPSHOT,
    SHARE_LOCATION_TO_REQUESTER,
    OPEN_QUICK_SETTINGS,
    OPEN_APP,
    SEARCH_CONTACT,
    CALL_CONTACT,
    SEND_MESSAGE,
    NAVIGATE_PHONE,
    TAP_ANCHOR,
    VERIFY_STATE,
    ABORT
}

@Serializable
enum class MessageRecipientType {
    SELF_REQUESTER,
    NAMED_CONTACT
}

data class AuthorizedMessagingIntent(
    val recipientType: MessageRecipientType,
    val targetQuery: String,
    val messageBody: String
)

sealed class MessagingIntentParseResult {
    data object NotMessaging : MessagingIntentParseResult()
    data class Valid(val intent: AuthorizedMessagingIntent) : MessagingIntentParseResult()
    data class Invalid(val error: AegiraError) : MessagingIntentParseResult()
}

/**
 * Authoritative deterministic messaging intent parser & plan binder shared across
 * `:core-model`, `:layer2-brain` (`PlanJsonParser` + `DeterministicMockPlanner`), and `:app`.
 *
 * Security invariant: AI-generated messaging steps must strictly match the authenticated original
 * command's recipient type, recipient target (no fuzzy matching), exact trimmed message body,
 * and single-action boundary (no unrequested messaging or injected side effects).
 */
object MessagingCommandParser {
    private val selfMessagePrefixRegex = Regex(
        "^(?:message|msg|text|sms|reply(?:\\s+to)?|send(?:\\s+a)?\\s+message(?:\\s+to)?)\\s+(?:me|myself)(?:\\s+(?:saying|that)\\s+|\\s*[:,-]\\s*|\\s+)?(.*)$",
        RegexOption.IGNORE_CASE
    )
    private val sendToMeRegex = Regex(
        "^send\\s+(?:(?:the|a)\\s+message\\s+)?(.+?)\\s+to\\s+(?:me|myself)\\b\\s*$",
        RegexOption.IGNORE_CASE
    )
    private val messageVerbPrefixRegex = Regex(
        "^(?:message|msg|text|sms|send(?:\\s+a)?\\s+message(?:\\s+to)?)\\s*(.*)$",
        RegexOption.IGNORE_CASE
    )
    private val namedMessageTailRegex = Regex(
        "^(?:my\\s+)?([a-z0-9][a-z0-9._'-]{0,29})(?:(?:\\s+(?:saying|that)\\s+|\\s*[:,-]\\s*|\\s+)(.*))?$",
        RegexOption.IGNORE_CASE
    )
    private val statusOrLocationWordRegex = Regex(
        "^(?:your\\s+|live\\s+|current\\s+|phone\\s+|device\\s+)?(?:location|gps|status|battery(?:\\s+level)?|coordinates|where\\s+(?:are\\s+you|u\\s+at))$",
        RegexOption.IGNORE_CASE
    )
    private val ambiguousPronounSet = setOf(
        "someone", "anybody", "anyone", "everybody", "everyone", "them", "him", "her", "they",
        "friend", "contact", "person", "people", "somebody", "requester", "self"
    )
    private val ambiguousConnectorPrefix = Regex("^(?:or|and)\\b", RegexOption.IGNORE_CASE)

    fun isSelfRelativeMessageCommand(command: String): Boolean {
        val parsed = parse(command)
        return parsed is MessagingIntentParseResult.Valid &&
            parsed.intent.recipientType == MessageRecipientType.SELF_REQUESTER
    }

    fun parse(sanitizedCommand: String): MessagingIntentParseResult {
        val trimmed = sanitizedCommand.trim()
        if (trimmed.isEmpty()) return MessagingIntentParseResult.NotMessaging

        val selfMatch = selfMessagePrefixRegex.matchEntire(trimmed)
        if (selfMatch != null) {
            val rawBody = selfMatch.groupValues[1].trim()
                .removePrefix(":")
                .removePrefix("-")
                .trim()
            if (ambiguousConnectorPrefix.containsMatchIn(rawBody)) {
                return MessagingIntentParseResult.Invalid(
                    AegiraErrors.hallucinationAbort("Recipient after 'me' is ambiguous; refusing to guess.")
                )
            }
            if (statusOrLocationWordRegex.matches(rawBody)) {
                return MessagingIntentParseResult.NotMessaging
            }
            if (rawBody.isEmpty()) {
                return MessagingIntentParseResult.Invalid(
                    AegiraErrors.hallucinationAbort("Message text was missing after recipient 'me'.")
                )
            }
            if (rawBody.contains("[PIN_REDACTED]", ignoreCase = true)) {
                return MessagingIntentParseResult.Invalid(
                    AegiraErrors.safetyBlocked("Redacted credential placeholders cannot be sent externally.")
                )
            }
            return MessagingIntentParseResult.Valid(
                AuthorizedMessagingIntent(
                    recipientType = MessageRecipientType.SELF_REQUESTER,
                    targetQuery = "SELF",
                    messageBody = rawBody
                )
            )
        }

        val toMeMatch = sendToMeRegex.matchEntire(trimmed)
        if (toMeMatch != null) {
            val rawBody = toMeMatch.groupValues[1].trim()
            if (statusOrLocationWordRegex.matches(rawBody)) {
                return MessagingIntentParseResult.NotMessaging
            }
            if (rawBody.isEmpty() || rawBody.matches(Regex("^(?:(?:a|the)\\s+)?message$", RegexOption.IGNORE_CASE))) {
                return MessagingIntentParseResult.Invalid(
                    AegiraErrors.hallucinationAbort("Message text was missing.")
                )
            }
            if (rawBody.contains("[PIN_REDACTED]", ignoreCase = true)) {
                return MessagingIntentParseResult.Invalid(
                    AegiraErrors.safetyBlocked("Redacted credential placeholders cannot be sent externally.")
                )
            }
            return MessagingIntentParseResult.Valid(
                AuthorizedMessagingIntent(
                    recipientType = MessageRecipientType.SELF_REQUESTER,
                    targetQuery = "SELF",
                    messageBody = rawBody
                )
            )
        }

        val msgMatch = messageVerbPrefixRegex.matchEntire(trimmed) ?: return MessagingIntentParseResult.NotMessaging
        val afterVerb = msgMatch.groupValues[1].trim()
        if (afterVerb.isEmpty()) {
            return MessagingIntentParseResult.Invalid(
                AegiraErrors.hallucinationAbort("Message recipient and content were missing.")
            )
        }
        val namedMatch = namedMessageTailRegex.matchEntire(afterVerb)
            ?: return MessagingIntentParseResult.Invalid(
                AegiraErrors.hallucinationAbort("Message recipient was ambiguous or unsupported.")
            )
        val rawRecipient = namedMatch.groupValues[1].trim()
        val rawBody = namedMatch.groupValues.getOrNull(2)?.trim().orEmpty()
            .removePrefix(":")
            .removePrefix("-")
            .trim()
        val lowerRecipient = rawRecipient.lowercase()
        if (lowerRecipient in ambiguousPronounSet || ambiguousConnectorPrefix.containsMatchIn(rawBody)) {
            return MessagingIntentParseResult.Invalid(
                AegiraErrors.hallucinationAbort("Recipient \"$rawRecipient\" is ambiguous; refusing to guess.")
            )
        }
        if (rawBody.isEmpty()) {
            return MessagingIntentParseResult.Invalid(
                AegiraErrors.hallucinationAbort("Message text was missing for \"$rawRecipient\".")
            )
        }
        if (rawBody.contains("[PIN_REDACTED]", ignoreCase = true)) {
            return MessagingIntentParseResult.Invalid(
                AegiraErrors.safetyBlocked("Redacted credential placeholders cannot be sent externally.")
            )
        }
        return MessagingIntentParseResult.Valid(
            AuthorizedMessagingIntent(
                recipientType = MessageRecipientType.NAMED_CONTACT,
                targetQuery = rawRecipient,
                messageBody = rawBody
            )
        )
    }

    fun validatePlanAgainstCommand(
        sanitizedCommand: String,
        steps: List<ActionStep>
    ): AegiraError? = validatePlanSteps(steps, parse(sanitizedCommand))

    fun validatePlanSteps(
        steps: List<ActionStep>,
        parseResult: MessagingIntentParseResult
    ): AegiraError? {
        return when (parseResult) {
            is MessagingIntentParseResult.Invalid -> parseResult.error
            MessagingIntentParseResult.NotMessaging -> {
                if (steps.any { it.type == ActionType.SEND_MESSAGE }) {
                    AegiraErrors.safetyBlocked("AI proposed SEND_MESSAGE for a command without messaging intent.")
                } else {
                    null
                }
            }
            is MessagingIntentParseResult.Valid -> {
                val expected = parseResult.intent
                if (steps.size != 1) {
                    return AegiraErrors.safetyBlocked("Messaging commands may execute only the single authorized SEND_MESSAGE step.")
                }
                val step = steps.single()
                if (step.type != ActionType.SEND_MESSAGE) {
                    return AegiraErrors.safetyBlocked("AI substituted ${step.type.name} instead of the requested SEND_MESSAGE action.")
                }
                if (step.recipientType != expected.recipientType) {
                    return AegiraErrors.safetyBlocked("AI changed message recipient type from ${expected.recipientType} to ${step.recipientType}.")
                }
                val actualTarget = step.targetQuery?.trim().orEmpty()
                when (expected.recipientType) {
                    MessageRecipientType.SELF_REQUESTER -> {
                        if (!actualTarget.equals("SELF", ignoreCase = true)) {
                            return AegiraErrors.safetyBlocked("SELF_REQUESTER message target must remain SELF.")
                        }
                    }
                    MessageRecipientType.NAMED_CONTACT -> {
                        if (actualTarget.isEmpty() || !actualTarget.equals(expected.targetQuery.trim(), ignoreCase = true)) {
                            return AegiraErrors.safetyBlocked("AI substituted message recipient \"$actualTarget\" for \"${expected.targetQuery}\".")
                        }
                    }
                }
                val actualBody = step.messageBody?.trim().orEmpty()
                val expectedBody = expected.messageBody.trim()
                if (actualBody.isEmpty()) {
                    return AegiraErrors.safetyBlocked("SEND_MESSAGE requires a non-empty messageBody.")
                }
                if (actualBody.contains("[PIN_REDACTED]", ignoreCase = true)) {
                    return AegiraErrors.safetyBlocked("Redacted credential placeholders cannot be sent externally.")
                }
                if (actualBody != expectedBody) {
                    return AegiraErrors.safetyBlocked("AI altered the requested message body.")
                }
                null
            }
        }
    }
}

/**
 * Granular per-contact authorization capabilities.
 * Every capability defaults to DENIED for newly created or migrated contacts.
 */
@Serializable
enum class ContactCapability {
    READ_PHONE_STATUS,
    SHARE_LOCATION,
    TOGGLE_FLASHLIGHT,
    TOGGLE_MOBILE_DATA,
    OPEN_APPLICATIONS,
    NAVIGATE_APPLICATIONS,
    SEARCH_CONTACTS,
    INITIATE_CALLS,
    SEND_MESSAGES,
    EMERGENCY_ACCESS
}

@Serializable
data class EffectiveAuthorization(
    val effectiveCapabilities: Set<ContactCapability>,
    val allowedActions: Set<ActionType>,
    val isDeviceLocked: Boolean,
    val emergencyAccessAuthorized: Boolean,
    val automatedReplyAuthorized: Boolean = false,
    val smsFallbackAuthorized: Boolean = false
)

@Serializable
enum class ReplyTransport {
    NONE,
    ORIGINATING_REMOTE_INPUT,
    CARRIER_SMS
}

/**
 * Single authoritative capability-derivation and step-validation contract shared by
 * Layer 1 (Gate), Layer 2 (Planner/Parser), and Layer 3 (Executor).
 */
object PermissionPolicy {
    val LOCK_SAFE_CAPABILITIES: Set<ContactCapability> = setOf(
        ContactCapability.TOGGLE_FLASHLIGHT,
        ContactCapability.READ_PHONE_STATUS,
        ContactCapability.SHARE_LOCATION,
        ContactCapability.SEND_MESSAGES
    )

    val LOCK_SAFE_ACTIONS: Set<ActionType> = setOf(
        ActionType.TOGGLE_FLASHLIGHT,
        ActionType.GET_STATUS_SNAPSHOT,
        ActionType.SHARE_LOCATION_TO_REQUESTER,
        ActionType.SEND_MESSAGE,
        ActionType.VERIFY_STATE,
        ActionType.ABORT
    )

    fun primaryActionsFor(capability: ContactCapability): Set<ActionType> = when (capability) {
        ContactCapability.READ_PHONE_STATUS -> setOf(ActionType.GET_STATUS_SNAPSHOT)
        ContactCapability.SHARE_LOCATION -> setOf(ActionType.SHARE_LOCATION_TO_REQUESTER)
        ContactCapability.TOGGLE_FLASHLIGHT -> setOf(ActionType.TOGGLE_FLASHLIGHT)
        ContactCapability.TOGGLE_MOBILE_DATA -> setOf(ActionType.TOGGLE_MOBILE_DATA)
        ContactCapability.OPEN_APPLICATIONS -> setOf(ActionType.OPEN_APP)
        ContactCapability.NAVIGATE_APPLICATIONS -> setOf(ActionType.NAVIGATE_PHONE)
        ContactCapability.SEARCH_CONTACTS -> setOf(ActionType.SEARCH_CONTACT)
        ContactCapability.INITIATE_CALLS -> setOf(ActionType.CALL_CONTACT)
        ContactCapability.SEND_MESSAGES -> setOf(ActionType.SEND_MESSAGE)
        ContactCapability.EMERGENCY_ACCESS -> emptySet()
    }

    fun requiredCapabilityForPrimary(action: ActionType): ContactCapability? = when (action) {
        ActionType.GET_STATUS_SNAPSHOT -> ContactCapability.READ_PHONE_STATUS
        ActionType.SHARE_LOCATION_TO_REQUESTER -> ContactCapability.SHARE_LOCATION
        ActionType.TOGGLE_FLASHLIGHT -> ContactCapability.TOGGLE_FLASHLIGHT
        ActionType.TOGGLE_MOBILE_DATA -> ContactCapability.TOGGLE_MOBILE_DATA
        ActionType.OPEN_APP -> ContactCapability.OPEN_APPLICATIONS
        ActionType.NAVIGATE_PHONE -> ContactCapability.NAVIGATE_APPLICATIONS
        ActionType.SEARCH_CONTACT -> ContactCapability.SEARCH_CONTACTS
        ActionType.CALL_CONTACT -> ContactCapability.INITIATE_CALLS
        ActionType.SEND_MESSAGE -> ContactCapability.SEND_MESSAGES
        ActionType.OPEN_QUICK_SETTINGS,
        ActionType.TAP_ANCHOR,
        ActionType.VERIFY_STATE,
        ActionType.ABORT -> null
    }

    fun isHelperAction(action: ActionType): Boolean =
        action == ActionType.OPEN_QUICK_SETTINGS ||
            action == ActionType.TAP_ANCHOR ||
            action == ActionType.VERIFY_STATE

    fun authorize(
        contactCapabilities: Set<ContactCapability>,
        globalCapabilities: Set<ContactCapability>,
        isDeviceLocked: Boolean,
        contactEnabled: Boolean = true,
        emergencyCodeWordVerified: Boolean = false,
        contactAllowSmsFallback: Boolean = false
    ): EffectiveAuthorization {
        if (!contactEnabled) {
            return EffectiveAuthorization(
                effectiveCapabilities = emptySet(),
                allowedActions = setOf(ActionType.ABORT),
                isDeviceLocked = isDeviceLocked,
                emergencyAccessAuthorized = false,
                automatedReplyAuthorized = false,
                smsFallbackAuthorized = false
            )
        }

        val intersected = contactCapabilities.intersect(globalCapabilities)
        val emergencyGranted = ContactCapability.EMERGENCY_ACCESS in intersected
        val emergencyAuthorized = emergencyGranted && emergencyCodeWordVerified

        val executableCapabilities = if (isDeviceLocked) {
            if (emergencyAuthorized) intersected.intersect(LOCK_SAFE_CAPABILITIES) else emptySet()
        } else {
            intersected - ContactCapability.EMERGENCY_ACCESS
        }

        val allowedActions = buildSet {
            executableCapabilities.forEach { cap -> addAll(primaryActionsFor(cap)) }
            if (ContactCapability.TOGGLE_MOBILE_DATA in executableCapabilities) {
                add(ActionType.OPEN_QUICK_SETTINGS)
                add(ActionType.TAP_ANCHOR)
            }
            if (executableCapabilities.any { primaryActionsFor(it).isNotEmpty() }) {
                add(ActionType.VERIFY_STATE)
            }
            add(ActionType.ABORT)
        }

        val automatedReplyAuthorized = ContactCapability.SEND_MESSAGES in executableCapabilities
        val smsFallbackAuthorized = automatedReplyAuthorized && contactAllowSmsFallback

        return EffectiveAuthorization(
            effectiveCapabilities = executableCapabilities,
            allowedActions = allowedActions,
            isDeviceLocked = isDeviceLocked,
            emergencyAccessAuthorized = emergencyAuthorized,
            automatedReplyAuthorized = automatedReplyAuthorized,
            smsFallbackAuthorized = smsFallbackAuthorized
        )
    }

    /**
     * Resolves the sole authorized reply channel for automated task/failure replies.
     * Automated replies strictly require SEND_MESSAGES + global messaging authorization,
     * prefer originating RemoteInput, and require explicit per-contact allowSmsFallback opt-in
     * for EVERY CARRIER_SMS fallback (including NOTIFICATION_SMS without working RemoteInput).
     */
    fun resolveReplyTransport(
        sourceType: TriggerSourceType,
        hasOriginatingRemoteInput: Boolean,
        authorization: EffectiveAuthorization
    ): ReplyTransport {
        if (!authorization.automatedReplyAuthorized) return ReplyTransport.NONE
        if (sourceType == TriggerSourceType.DRY_RUN_TEST) return ReplyTransport.NONE
        return when {
            hasOriginatingRemoteInput -> ReplyTransport.ORIGINATING_REMOTE_INPUT
            authorization.smsFallbackAuthorized -> ReplyTransport.CARRIER_SMS
            else -> ReplyTransport.NONE
        }
    }

    fun canFallbackToCarrierSms(
        sourceType: TriggerSourceType,
        authorization: EffectiveAuthorization
    ): Boolean {
        if (!authorization.automatedReplyAuthorized) return false
        if (sourceType == TriggerSourceType.DRY_RUN_TEST) return false
        return authorization.smsFallbackAuthorized
    }

    fun validateStep(
        step: ActionStep,
        precedingPrimaryAction: ActionType?,
        allowedActions: Set<ActionType>,
        isDeviceLocked: Boolean = false
    ): AegiraError? {
        if (step.type == ActionType.ABORT) return null
        if (isDeviceLocked && step.type !in LOCK_SAFE_ACTIONS) {
            return AegiraErrors.phoneLockedTouchBlocked()
        }
        if (step.type !in allowedActions) {
            return AegiraErrors.safetyBlocked("Action ${step.type.name} is not authorized.")
        }

        return when (step.type) {
            ActionType.OPEN_QUICK_SETTINGS, ActionType.TAP_ANCHOR -> {
                if (ActionType.TOGGLE_MOBILE_DATA !in allowedActions) {
                    AegiraErrors.safetyBlocked("Helper action ${step.type.name} requires TOGGLE_MOBILE_DATA permission.")
                } else if (step.anchorRole == AnchorRole.LOCK_PAD_CONTAINER || step.anchorRole == AnchorRole.FLASHLIGHT_TILE) {
                    AegiraErrors.safetyBlocked("Helper action ${step.type.name} cannot target ${step.anchorRole.name}.")
                } else null
            }

            ActionType.SEND_MESSAGE -> {
                val rType = step.recipientType
                if (rType == null) {
                    AegiraErrors.safetyBlocked("SEND_MESSAGE requires an explicit recipientType.")
                } else if (step.messageBody.isNullOrBlank()) {
                    AegiraErrors.safetyBlocked("SEND_MESSAGE requires a non-empty messageBody.")
                } else if (step.messageBody.contains("[PIN_REDACTED]", ignoreCase = true)) {
                    AegiraErrors.safetyBlocked("Redacted credential placeholders cannot be sent externally.")
                } else if (rType == MessageRecipientType.SELF_REQUESTER &&
                    step.targetQuery != null &&
                    !step.targetQuery.equals("SELF", ignoreCase = true)
                ) {
                    AegiraErrors.safetyBlocked("SELF_REQUESTER message cannot specify another recipient target.")
                } else if (rType == MessageRecipientType.NAMED_CONTACT &&
                    (step.targetQuery.isNullOrBlank() || step.targetQuery.trim().equals("SELF", ignoreCase = true))
                ) {
                    AegiraErrors.safetyBlocked("NAMED_CONTACT message requires a named trusted contact.")
                } else null
            }

            ActionType.VERIFY_STATE -> validateVerifyStateStep(step, precedingPrimaryAction, allowedActions, isDeviceLocked)
            else -> null
        }
    }

    private fun validateVerifyStateStep(
        step: ActionStep,
        precedingPrimaryAction: ActionType?,
        allowedActions: Set<ActionType>,
        isDeviceLocked: Boolean
    ): AegiraError? {
        val targetAction: ActionType? = when (step.anchorRole) {
            AnchorRole.MOBILE_DATA_TILE, AnchorRole.QUICK_SETTINGS_HANDLE -> ActionType.TOGGLE_MOBILE_DATA
            AnchorRole.FLASHLIGHT_TILE -> ActionType.TOGGLE_FLASHLIGHT
            AnchorRole.LOCK_PAD_CONTAINER -> return AegiraErrors.safetyBlocked("Lock keypad verification is prohibited.")
            AnchorRole.CONFIRM_DIALOG_BUTTON, null -> precedingPrimaryAction
        }

        if (targetAction == null || requiredCapabilityForPrimary(targetAction) == null) {
            return AegiraErrors.safetyBlocked("VERIFY_STATE requires an authorized parent operation.")
        }
        if (targetAction !in allowedActions) {
            return AegiraErrors.safetyBlocked("VERIFY_STATE requires authorized parent action ${targetAction.name}.")
        }
        if (isDeviceLocked && targetAction !in LOCK_SAFE_ACTIONS) {
            return AegiraErrors.phoneLockedTouchBlocked()
        }
        return null
    }

    fun nextVerifiableParent(stepType: ActionType, currentParent: ActionType?): ActionType? = when {
        requiredCapabilityForPrimary(stepType) != null -> stepType
        stepType == ActionType.TAP_ANCHOR -> ActionType.TOGGLE_MOBILE_DATA
        else -> currentParent
    }

    fun validatePlanSteps(
        steps: List<ActionStep>,
        allowedActions: Set<ActionType>,
        isDeviceLocked: Boolean = false
    ): AegiraError? {
        var lastPrimaryAction: ActionType? = null
        for (step in steps) {
            val err = validateStep(step, lastPrimaryAction, allowedActions, isDeviceLocked)
            if (err != null) return err
            lastPrimaryAction = nextVerifiableParent(step.type, lastPrimaryAction)
        }
        return null
    }
}

@Serializable
enum class DesiredToggleState {
    ON,
    OFF,
    TOGGLE
}

@Serializable
enum class AnchorRole {
    MOBILE_DATA_TILE,
    QUICK_SETTINGS_HANDLE,
    FLASHLIGHT_TILE,
    CONFIRM_DIALOG_BUTTON,
    LOCK_PAD_CONTAINER
}

@Serializable
data class ActionStep(
    val index: Int,
    val type: ActionType,
    val label: String,
    val desiredState: DesiredToggleState? = null,
    val anchorRole: AnchorRole? = null,
    val expectedPackage: String? = null,
    val targetQuery: String? = null,
    val verificationHint: String? = null,
    val recipientType: MessageRecipientType? = null,
    val messageBody: String? = null
)

@Serializable
data class ActionPlan(
    val requestId: String,
    val summary: String,
    val steps: List<ActionStep>,
    val plannedBy: PlannerSource,
    val confidence: Float
) {
    init {
        require(steps.size <= MAX_STEPS) { "Action plan exceeds max allowed steps ($MAX_STEPS)" }
    }

    companion object {
        const val MAX_STEPS = 8
    }
}

@Serializable
enum class PlannerSource {
    GEMMA_4_E2B_LITERTLM,
    DETERMINISTIC_MOCK
}

/**
 * Strict 2-line error representation required across every AEGIRA layer:
 * - line1: What happened (short, calm plain English)
 * - line2: Why it happened (root cause)
 */
@Serializable
data class AegiraError(
    val code: AegiraErrorCode,
    val line1: String,
    val line2: String
)

@Serializable
enum class AegiraErrorCode {
    USER_ACTIVE_SKIPPED,
    UNTRUSTED_SENDER,
    MISSING_WAKE_PHRASE,
    INVALID_CODE_WORD,
    REPLAY_OR_RATE_LIMITED,
    SAFETY_POLICY_BLOCKED,
    HALLUCINATION_ABORT,
    TARGET_NOT_FOUND,
    POST_CONDITION_FAILED,
    PHONE_LOCKED_BLOCKED,
    UNLOCK_DISABLED,
    UNLOCK_OS_RESTRICTED,
    MODEL_NOT_LOADED,
    MODEL_INTEGRITY_FAILED,
    MODEL_PARSE_FAILED,
    USER_EMERGENCY_STOP,
    PERMISSION_MISSING,
    INTERNAL_ERROR
}

object AegiraErrors {
    fun userActiveSkipped() = AegiraError(
        code = AegiraErrorCode.USER_ACTIVE_SKIPPED,
        line1 = "Skipped: No action taken.",
        line2 = "Cause: You were actively using your phone when the message arrived."
    )

    fun safetyBlocked(reason: String) = AegiraError(
        code = AegiraErrorCode.SAFETY_POLICY_BLOCKED,
        line1 = "Blocked: Request ignored for your safety.",
        line2 = "Cause: $reason"
    )

    fun targetNotFound(target: String) = AegiraError(
        code = AegiraErrorCode.TARGET_NOT_FOUND,
        line1 = "Stopped: Could not find $target.",
        line2 = "Cause: This screen looked different than expected, so AEGIRA stopped safely."
    )

    fun postConditionFailed(stepLabel: String) = AegiraError(
        code = AegiraErrorCode.POST_CONDITION_FAILED,
        line1 = "Stopped: Could not confirm \"$stepLabel\".",
        line2 = "Cause: The screen state did not change after the tap, so AEGIRA halted."
    )

    fun unlockOsRestricted() = AegiraError(
        code = AegiraErrorCode.UNLOCK_OS_RESTRICTED,
        line1 = "Blocked: AEGIRA cannot unlock your phone.",
        line2 = "Cause: Programmatic PIN entry and lock-screen bypass are permanently disabled."
    )

    fun unlockDisabled() = AegiraError(
        code = AegiraErrorCode.UNLOCK_DISABLED,
        line1 = "Skipped: Locked-device emergency access is off.",
        line2 = "Cause: Enable Emergency Access in Skills and for this person to run safe locked tasks."
    )

    fun safeFailureReplyText(error: AegiraError): String = "AEGIRA: ${error.line1}"

    fun modelNotLoaded() = AegiraError(
        code = AegiraErrorCode.MODEL_NOT_LOADED,
        line1 = "Stopped: Offline AI brain is not loaded.",
        line2 = "Cause: Import a verified Gemma 4 E2B model file in Skills → Offline Brain."
    )

    fun modelIntegrityFailed() = AegiraError(
        code = AegiraErrorCode.MODEL_INTEGRITY_FAILED,
        line1 = "Stopped: Model file failed safety check.",
        line2 = "Cause: The file checksum did not match the expected value."
    )

    fun modelParseFailed() = AegiraError(
        code = AegiraErrorCode.MODEL_PARSE_FAILED,
        line1 = "Stopped: AI plan was not safe to run.",
        line2 = "Cause: The model produced an invalid or unknown step, so AEGIRA halted."
    )

    fun userEmergencyStop() = AegiraError(
        code = AegiraErrorCode.USER_EMERGENCY_STOP,
        line1 = "Stopped: You tapped Emergency STOP.",
        line2 = "Cause: All touches were cancelled and temporary memory was cleared."
    )

    fun phoneLockedTouchBlocked() = AegiraError(
        code = AegiraErrorCode.PHONE_LOCKED_BLOCKED,
        line1 = "Stopped: Action requires an unlocked phone.",
        line2 = "Cause: Only explicitly authorized locked-device emergency actions can run while locked."
    )

    fun permissionMissing(permissionLabel: String) = AegiraError(
        code = AegiraErrorCode.PERMISSION_MISSING,
        line1 = "Paused: $permissionLabel is not turned on.",
        line2 = "Cause: AEGIRA needs this permission on your phone to complete the task."
    )

    fun contactNotFound(query: String) = AegiraError(
        code = AegiraErrorCode.TARGET_NOT_FOUND,
        line1 = "Stopped: Could not find contact \"$query\".",
        line2 = "Cause: No matching contact appeared in the Phone app search results."
    )

    fun hallucinationAbort(detail: String) = AegiraError(
        code = AegiraErrorCode.HALLUCINATION_ABORT,
        line1 = "Stopped: Screen did not match the plan.",
        line2 = "Cause: $detail"
    )
}

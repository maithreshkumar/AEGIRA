package org.aegira.core.model

import kotlinx.serialization.Serializable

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
    NAVIGATE_PHONE,
    TAP_ANCHOR,
    VERIFY_STATE,
    ABORT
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
        ContactCapability.SEND_MESSAGES -> emptySet()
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
    val verificationHint: String? = null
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

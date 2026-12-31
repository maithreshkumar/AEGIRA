package org.aegira.core.model

import kotlinx.serialization.Serializable

/**
 * Closed vocabulary of actions AEGIRA is ever allowed to plan or execute.
 * There are intentionally NO internet, browser, URL, shell, SMS-arbitrary-recipient,
 * banking, or app-uninstall actions in this enum.
 */
@Serializable
enum class ActionType {
    TOGGLE_FLASHLIGHT,
    TOGGLE_MOBILE_DATA,
    GET_STATUS_SNAPSHOT,
    SHARE_LOCATION_TO_REQUESTER,
    REQUEST_EMERGENCY_UNLOCK,
    OPEN_QUICK_SETTINGS,
    OPEN_APP,
    SEARCH_CONTACT,
    CALL_CONTACT,
    NAVIGATE_PHONE,
    TAP_ANCHOR,
    VERIFY_STATE,
    ABORT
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
    UNLOCK_COOLDOWN,
    UNLOCK_OS_RESTRICTED,
    UNLOCK_FAILED,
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
        line1 = "Stopped: Android blocked tapping the lock screen.",
        line2 = "Cause: Your phone's security screen restricts automated PIN taps; status was still sent."
    )

    fun unlockDisabled() = AegiraError(
        code = AegiraErrorCode.UNLOCK_DISABLED,
        line1 = "Skipped: Emergency unlock is turned off.",
        line2 = "Cause: You have not allowed unlock for this person; status was still sent."
    )

    fun unlockCooldown(minutesLeft: Long) = AegiraError(
        code = AegiraErrorCode.UNLOCK_COOLDOWN,
        line1 = "Blocked: Emergency unlock is paused.",
        line2 = "Cause: A recent attempt already ran; wait $minutesLeft min to protect your phone."
    )

    fun unlockFailed() = AegiraError(
        code = AegiraErrorCode.UNLOCK_FAILED,
        line1 = "Stopped: The phone did not unlock.",
        line2 = "Cause: The one-time code was cleared from memory immediately for your safety."
    )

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
        line1 = "Stopped: Cannot tap screen while locked.",
        line2 = "Cause: Unlock the phone or enable opt-in Emergency Unlock; status was still sent."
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

package org.aegira.layer3.executor

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Bundle
import android.util.DisplayMetrics
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.ActionStep
import org.aegira.core.model.ActionType
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.DesiredToggleState
import org.aegira.core.model.EffectiveAuthorization
import org.aegira.core.model.IconAnchor
import org.aegira.core.model.MessageRecipientType
import org.aegira.core.model.MessagingCommandParser
import org.aegira.core.model.NavOp
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.PhoneStatusSnapshot
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.InputSanitizer
import org.aegira.core.security.RedLinePolicy
import org.aegira.layer1.gate.PresenceMonitor
import org.aegira.layer1.gate.StatusSnapshotCollector
import java.util.UUID

sealed class ExecutionResult {
    data class Success(
        val stepsCompleted: Int,
        val totalSteps: Int,
        val statusSnapshot: PhoneStatusSnapshot?
    ) : ExecutionResult()

    data class Stopped(
        val stepsCompleted: Int,
        val totalSteps: Int,
        val error: AegiraError,
        val statusSnapshot: PhoneStatusSnapshot?
    ) : ExecutionResult()
}

/**
 * Abstraction over Accessibility UI & app-launch operations so Layer 3 security checks
 * (pre-side-effect authorization, zero BACK on revocation, grounded VERIFY_STATE) can be
 * tested deterministically in JVM/Robolectric alongside real AccessibilityService execution.
 */
interface AccessibilityActionDriver {
    fun currentPackageName(): String?
    fun showHud(text: String)
    fun showTouchRipple(x: Float, y: Float, label: String)
    fun hideOverlays()
    fun performGlobalAction(globalActionId: Int): Boolean
    suspend fun performVisibleTap(x: Float, y: Float, stepLabel: String): Boolean
    suspend fun performVisibleSwipe(startX: Float, startY: Float, endX: Float, endY: Float, durationMs: Long, stepLabel: String): Boolean
    fun findMatchingTileNode(keywords: List<String>): FoundUiNode?
    fun findMatchingUiNode(keywords: List<String>): FoundUiNode?
    fun findContactResultNode(query: String): FoundUiNode?
    fun setEditableText(text: String): Boolean
    fun serializeCompactScreen(): CompactScreenSnapshot?
    fun setNavNodeText(rect: Rect, text: String): Boolean
    fun startActivityIntent(intent: Intent): Boolean
}

private class ServiceAccessibilityDriver(
    private val context: Context,
    private val service: AegiraAccessibilityService
) : AccessibilityActionDriver {
    override fun currentPackageName(): String? = service.rootInActiveWindow?.packageName?.toString()
    override fun showHud(text: String) = service.overlayController.showHud(text)
    override fun showTouchRipple(x: Float, y: Float, label: String) = service.overlayController.showTouchRipple(x, y, label)
    override fun hideOverlays() = service.overlayController.hideAll()
    override fun performGlobalAction(globalActionId: Int): Boolean = service.performGlobalAction(globalActionId)
    override suspend fun performVisibleTap(x: Float, y: Float, stepLabel: String): Boolean =
        service.performVisibleTap(x, y, stepLabel)
    override suspend fun performVisibleSwipe(startX: Float, startY: Float, endX: Float, endY: Float, durationMs: Long, stepLabel: String): Boolean =
        service.performVisibleSwipe(startX, startY, endX, endY, durationMs, stepLabel)
    override fun findMatchingTileNode(keywords: List<String>): FoundUiNode? =
        NodeTreeInspector.findMatchingNode(service.rootInActiveWindow, keywords)
    override fun findMatchingUiNode(keywords: List<String>): FoundUiNode? =
        NodeTreeInspector.findMatchingNode(service.rootInActiveWindow, keywords)
    override fun findContactResultNode(query: String): FoundUiNode? =
        searchContactResultInTree(service.rootInActiveWindow, query)
    override fun setEditableText(text: String): Boolean {
        val inputNode = CompactScreenSerializer.findEditableNode(service.rootInActiveWindow) ?: return false
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        }
        return inputNode.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }
    override fun serializeCompactScreen(): CompactScreenSnapshot? {
        val root = service.rootInActiveWindow ?: return null
        return CompactScreenSerializer.serialize(root)
    }
    override fun setNavNodeText(rect: Rect, text: String): Boolean {
        val input = CompactScreenSerializer.findEditableNode(service.rootInActiveWindow) ?: return false
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        }
        return input.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }
    override fun startActivityIntent(intent: Intent): Boolean =
        runCatching { context.startActivity(intent); true }.getOrDefault(false)
}

private fun searchContactResultInTree(root: AccessibilityNodeInfo?, query: String): FoundUiNode? {
    root ?: return null
    val q = query.trim().lowercase()
    val qTokens = q.split(Regex("\\s+")).filter { it.length >= 2 }
    val ignoredPhrases = listOf(
        "search", "no results", "no contacts", "not found", "create new",
        "add to", "send sms", "call history", "contacts"
    )
    val queue = ArrayDeque<AccessibilityNodeInfo>()
    queue.add(root)
    var visited = 0
    while (queue.isNotEmpty() && visited < 450) {
        val n = queue.removeFirst()
        visited++
        if (!n.isEditable) {
            val text = n.text?.toString()?.trim().orEmpty()
            val lower = text.lowercase()
            val looksLikeResult = lower.isNotEmpty() &&
                lower != q &&
                ignoredPhrases.none { lower.contains(it) } &&
                (lower.contains(q) || qTokens.all { lower.contains(it) })
            if (looksLikeResult) {
                val r = Rect()
                n.getBoundsInScreen(r)
                if (r.width() > 0 && r.height() > 0 && r.top > 180) {
                    return FoundUiNode(text, "", "", r, null, n.packageName?.toString().orEmpty())
                }
            }
        }
        for (i in 0 until n.childCount) {
            n.getChild(i)?.let { queue.add(it) }
        }
    }
    return null
}

/**
 * Layer 3 Grounded Action Executor & Anti-Hallucination Watchdog.
 * - Re-evaluates live vault authorization and policy revision immediately before EVERY step
 *   and immediately before EVERY OS/UI side effect (taps, swipes, text entry, calls, app launch, torch, verify).
 * - Never triggers GLOBAL_ACTION_BACK or fallback state changes after permission revocation or cancellation.
 * - Note on OS boundary: once a Binder/system call (dispatchGesture, startActivity, setTorchMode)
 *   has been handed to Android OS, that single dispatched operation completes atomically in the OS.
 */
class GroundedActionExecutor(
    private val context: Context,
    private val vault: AegiraVaultRepository,
    private val statusCollector: StatusSnapshotCollector,
    private val torchController: TorchController,
    private val isLockedProvider: () -> Boolean = { PresenceMonitor.isCurrentlyLocked(context) },
    private val mobileDataStateProvider: (() -> Boolean?)? = null,
    private val driverProvider: (() -> AccessibilityActionDriver?)? = null
) {
    private data class StepExecutionTracker(
        var lastPrimaryStep: ActionStep? = null,
        var lastPrimaryAction: ActionType? = null,
        var lastPrimaryVerified: Boolean = false,
        var lastPrimaryObservedBefore: Boolean? = null,
        var lastLaunchedPackage: String? = null,
        var latestSnapshot: PhoneStatusSnapshot? = null,
        var planStartMs: Long = System.currentTimeMillis()
    )

    suspend fun executePlan(
        plan: ActionPlan,
        sourceType: TriggerSourceType,
        contactId: String,
        contactLabel: String,
        initialAllowedActions: Set<ActionType>,
        emergencyCodeWordVerified: Boolean = false,
        expectedCodeWordHash: String? = null,
        expectedPolicyRevision: Long? = null,
        expectedStopEpoch: Long? = null,
        liveAuthorizer: (suspend (Boolean) -> EffectiveAuthorization?)? = null,
        navStepDecider: (suspend (goal: String, pkg: String, compactScreen: String, stepIdx: Int) -> Result<NavStepDecision>)? = null,
        outboundMessageSender: (suspend (ActionStep) -> AegiraError?)? = null
    ): ExecutionResult {
        val stopEpochMismatch = expectedStopEpoch != null && AegiraAccessibilityBridge.currentStopEpoch() != expectedStopEpoch
        if (AegiraAccessibilityBridge.isStopOrRevoked() || stopEpochMismatch || !currentCoroutineContext().isActive) {
            val err = if (AegiraAccessibilityBridge.emergencyStopRequested.get() || stopEpochMismatch) {
                AegiraErrors.userEmergencyStop()
            } else {
                AegiraErrors.safetyBlocked("Authorization was revoked or task was cancelled.")
            }
            val outcome = if (err.code == AegiraErrorCode.SAFETY_POLICY_BLOCKED) {
                ActivityOutcome.BLOCKED_SAFETY
            } else {
                ActivityOutcome.STOPPED_ERROR
            }
            logOutcome(sourceType, contactLabel, plan, 0, outcome, err)
            return ExecutionResult.Stopped(0, plan.steps.size, err, null)
        }
        val startedLocked: Boolean = isLockedProvider()

        val initialValidationError = PermissionPolicy.validatePlanSteps(
            steps = plan.steps,
            allowedActions = initialAllowedActions,
            isDeviceLocked = startedLocked
        )
        if (initialValidationError != null) {
            val outcome = if (initialValidationError.code == AegiraErrorCode.SAFETY_POLICY_BLOCKED) {
                ActivityOutcome.BLOCKED_SAFETY
            } else {
                ActivityOutcome.STOPPED_ERROR
            }
            logOutcome(sourceType, contactLabel, plan, 0, outcome, initialValidationError)
            return ExecutionResult.Stopped(0, plan.steps.size, initialValidationError, null)
        }

        val resolveLiveAuth: suspend (Boolean) -> EffectiveAuthorization? = liveAuthorizer ?: { locked ->
            vault.resolveLiveAuthorization(
                contactId = contactId,
                isDeviceLocked = locked,
                emergencyCodeWordVerified = emergencyCodeWordVerified,
                expectedCodeWordHash = expectedCodeWordHash,
                enforceCodeWordSnapshot = true,
                expectedPolicyRevision = expectedPolicyRevision
            )?.authorization
        }

        val anchors = vault.getAllAnchors()
        var completed = 0
        val tracker = StepExecutionTracker(planStartMs = System.currentTimeMillis())
        val driver: AccessibilityActionDriver? = driverProvider?.invoke()
            ?: AegiraAccessibilityBridge.serviceInstance?.let { ServiceAccessibilityDriver(context, it) }

        val startingPackage: String? = driver?.currentPackageName()
        var didNavigateAway = false
        var revokedOrCancelled = false

        suspend fun checkStepLiveAuth(stepToCheck: ActionStep, expectedAction: ActionType = stepToCheck.type): AegiraError? {
            val stopAdvanced = expectedStopEpoch != null && AegiraAccessibilityBridge.currentStopEpoch() != expectedStopEpoch
            if (AegiraAccessibilityBridge.isStopOrRevoked() || stopAdvanced || !currentCoroutineContext().isActive) {
                revokedOrCancelled = true
                return if (AegiraAccessibilityBridge.emergencyStopRequested.get() || stopAdvanced) {
                    AegiraErrors.userEmergencyStop()
                } else {
                    AegiraErrors.safetyBlocked("Authorization was revoked or task was cancelled.")
                }
            }
            val currentlyLocked = isLockedProvider()
            val liveAuth = resolveLiveAuth(currentlyLocked)
            if (liveAuth == null) {
                revokedOrCancelled = true
                return AegiraErrors.safetyBlocked("Authorization was revoked for this contact.")
            }
            val stepAuthErr = PermissionPolicy.validateStep(
                step = stepToCheck,
                precedingPrimaryAction = tracker.lastPrimaryAction,
                allowedActions = liveAuth.allowedActions,
                isDeviceLocked = currentlyLocked
            )
            if (stepAuthErr != null) {
                revokedOrCancelled = true
                return stepAuthErr
            }
            if (expectedAction != stepToCheck.type) {
                if (expectedAction !in liveAuth.allowedActions) {
                    revokedOrCancelled = true
                    return AegiraErrors.safetyBlocked("Permission for ${expectedAction.name} was revoked.")
                }
                if (currentlyLocked && expectedAction !in PermissionPolicy.LOCK_SAFE_ACTIONS) {
                    revokedOrCancelled = true
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
            }
            val currentPkg = driver?.currentPackageName()
            if (currentPkg != null && RedLinePolicy.isPackageBlocked(currentPkg)) {
                revokedOrCancelled = true
                return AegiraErrors.safetyBlocked("A sensitive app ($currentPkg) was open on screen.")
            }
            return null
        }

        try {
            driver?.showHud("Starting: ${plan.summary}")

            for (step in plan.steps) {
                val preStepErr = checkStepLiveAuth(step)
                if (preStepErr != null) {
                    val outcome = if (preStepErr.code == AegiraErrorCode.SAFETY_POLICY_BLOCKED) {
                        ActivityOutcome.BLOCKED_SAFETY
                    } else {
                        ActivityOutcome.STOPPED_ERROR
                    }
                    logOutcome(sourceType, contactLabel, plan, completed, outcome, preStepErr)
                    return ExecutionResult.Stopped(completed, plan.steps.size, preStepErr, tracker.latestSnapshot)
                }

                if (step.type == ActionType.OPEN_QUICK_SETTINGS ||
                    step.type == ActionType.TOGGLE_MOBILE_DATA ||
                    step.type == ActionType.TOGGLE_FLASHLIGHT ||
                    step.type == ActionType.OPEN_APP ||
                    step.type == ActionType.SEARCH_CONTACT ||
                    step.type == ActionType.CALL_CONTACT ||
                    step.type == ActionType.NAVIGATE_PHONE ||
                    step.type == ActionType.TAP_ANCHOR
                ) {
                    didNavigateAway = true
                }

                driver?.showHud("Step ${completed + 1}/${plan.steps.size} · ${step.label}")

                val stepError = runSingleStep(
                    step = step,
                    driver = driver,
                    anchors = anchors,
                    isDryRun = (sourceType == TriggerSourceType.DRY_RUN_TEST),
                    tracker = tracker,
                    liveAuthCheck = { action -> checkStepLiveAuth(step, action) },
                    navStepDecider = navStepDecider,
                    outboundMessageSender = outboundMessageSender
                )
                if (stepError != null) {
                    if (stepError.code == AegiraErrorCode.SAFETY_POLICY_BLOCKED ||
                        stepError.code == AegiraErrorCode.USER_EMERGENCY_STOP ||
                        stepError.code == AegiraErrorCode.PHONE_LOCKED_BLOCKED ||
                        AegiraAccessibilityBridge.isStopOrRevoked()
                    ) {
                        revokedOrCancelled = true
                    }
                    if (PermissionPolicy.requiredCapabilityForPrimary(step.type) != null ||
                        step.type == ActionType.TAP_ANCHOR
                    ) {
                        tracker.lastPrimaryVerified = false
                    }
                    val outcome = if (stepError.code == AegiraErrorCode.SAFETY_POLICY_BLOCKED) {
                        ActivityOutcome.BLOCKED_SAFETY
                    } else {
                        ActivityOutcome.STOPPED_ERROR
                    }
                    logOutcome(sourceType, contactLabel, plan, completed, outcome, stepError)
                    return ExecutionResult.Stopped(completed, plan.steps.size, stepError, tracker.latestSnapshot)
                }

                val nextParent = PermissionPolicy.nextVerifiableParent(step.type, tracker.lastPrimaryAction)
                if (PermissionPolicy.requiredCapabilityForPrimary(step.type) != null ||
                    step.type == ActionType.TAP_ANCHOR
                ) {
                    tracker.lastPrimaryStep = step
                    tracker.lastPrimaryAction = nextParent
                    tracker.lastPrimaryVerified = true
                }
                completed++
            }

            logOutcome(sourceType, contactLabel, plan, completed, ActivityOutcome.SUCCEEDED, null)
            return ExecutionResult.Success(completed, plan.steps.size, tracker.latestSnapshot)
        } catch (ce: CancellationException) {
            revokedOrCancelled = true
            throw ce
        } finally {
            // Never trigger GLOBAL_ACTION_BACK or fallback state changes after revocation,
            // emergency stop, or coroutine cancellation.
            val suppressReturnNav = AegiraAccessibilityBridge.isStopOrRevoked() ||
                revokedOrCancelled ||
                !currentCoroutineContext().isActive
            if (didNavigateAway && !startedLocked && driver != null && !suppressReturnNav) {
                runCatching { returnSafelyToOrigin(driver, startingPackage) }
            }
            if (!suppressReturnNav) {
                runCatching { delay(450L) }
            }
            driver?.hideOverlays()
        }
    }

    private suspend fun returnSafelyToOrigin(
        driver: AccessibilityActionDriver,
        startingPackage: String?
    ) {
        if (startingPackage == null) {
            closeShadeWithoutReversing(driver)
            return
        }
        repeat(5) {
            if (AegiraAccessibilityBridge.isStopOrRevoked() || !currentCoroutineContext().isActive) return
            val currentPkg = driver.currentPackageName()
            if (currentPkg == null || currentPkg == startingPackage) return
            if (RedLinePolicy.isPackageBlocked(currentPkg)) return
            driver.showHud("Returning safely to previous screen")
            driver.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
            delay(380L)
        }
    }

    private suspend fun runSingleStep(
        step: ActionStep,
        driver: AccessibilityActionDriver?,
        anchors: List<IconAnchor>,
        isDryRun: Boolean,
        tracker: StepExecutionTracker,
        liveAuthCheck: suspend (ActionType) -> AegiraError?,
        navStepDecider: (suspend (goal: String, pkg: String, compactScreen: String, stepIdx: Int) -> Result<NavStepDecision>)?,
        outboundMessageSender: (suspend (ActionStep) -> AegiraError?)?
    ): AegiraError? {
        return when (step.type) {
            ActionType.ABORT -> AegiraErrors.safetyBlocked("The request could not be completed safely.")

            ActionType.TOGGLE_FLASHLIGHT -> {
                val isLocked = isLockedProvider()
                if (!isLocked && driver != null) {
                    return toggleQuickSettingsTileVisibly(
                        driver = driver,
                        anchors = anchors,
                        tileName = "Flashlight",
                        keywords = listOf("flashlight", "torch", "flash"),
                        anchorRole = AnchorRole.FLASHLIGHT_TILE,
                        desiredState = step.desiredState ?: DesiredToggleState.TOGGLE,
                        tracker = tracker,
                        liveAuthCheck = { liveAuthCheck(ActionType.TOGGLE_FLASHLIGHT) },
                        readRealHardwareState = { torchController.readTorchState() },
                        fallbackDirectToggle = { desired ->
                            when (desired) {
                                DesiredToggleState.ON -> torchController.setTorch(true)
                                DesiredToggleState.OFF -> torchController.setTorch(false)
                                DesiredToggleState.TOGGLE -> torchController.toggle()
                            }
                        }
                    )
                }
                liveAuthCheck(ActionType.TOGGLE_FLASHLIGHT)?.let { return it }
                tracker.lastPrimaryObservedBefore = torchController.readTorchState()
                val ok = when (step.desiredState) {
                    DesiredToggleState.ON -> torchController.setTorch(true)
                    DesiredToggleState.OFF -> torchController.setTorch(false)
                    DesiredToggleState.TOGGLE, null -> torchController.toggle()
                }
                if (ok) null else AegiraError(
                    code = AegiraErrorCode.POST_CONDITION_FAILED,
                    line1 = "Stopped: Could not control the flashlight.",
                    line2 = "Cause: No rear camera flash was available, or another app is using it."
                )
            }

            ActionType.GET_STATUS_SNAPSHOT -> {
                liveAuthCheck(ActionType.GET_STATUS_SNAPSHOT)?.let { return it }
                val fresh = statusCollector.capture(includeStatus = true, includeLocation = false)
                val prev = tracker.latestSnapshot
                tracker.latestSnapshot = if (prev != null) {
                    fresh.copy(
                        latitude = prev.latitude,
                        longitude = prev.longitude,
                        locationAccuracyMeters = prev.locationAccuracyMeters
                    )
                } else fresh
                null
            }

            ActionType.SHARE_LOCATION_TO_REQUESTER -> {
                liveAuthCheck(ActionType.SHARE_LOCATION_TO_REQUESTER)?.let { return it }
                val freshLoc = statusCollector.capture(includeStatus = false, includeLocation = true)
                val prev = tracker.latestSnapshot
                tracker.latestSnapshot = if (prev != null) {
                    prev.copy(
                        latitude = freshLoc.latitude,
                        longitude = freshLoc.longitude,
                        locationAccuracyMeters = freshLoc.locationAccuracyMeters,
                        capturedAtEpochMs = freshLoc.capturedAtEpochMs
                    )
                } else freshLoc
                null
            }

            ActionType.OPEN_QUICK_SETTINGS -> {
                if (isLockedProvider()) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = driver ?: return AegiraErrors.permissionMissing("Accessibility Service")
                openQuickSettingsWithVisibleSwipes(acc) { liveAuthCheck(ActionType.OPEN_QUICK_SETTINGS) }
            }

            ActionType.TOGGLE_MOBILE_DATA, ActionType.TAP_ANCHOR -> {
                if (isLockedProvider()) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = driver ?: return AegiraErrors.permissionMissing("Accessibility Service")
                toggleQuickSettingsTileVisibly(
                    driver = acc,
                    anchors = anchors,
                    tileName = "Mobile Data",
                    keywords = listOf("data network", "mobile data", "cellular data", "mobile network", "internet"),
                    anchorRole = step.anchorRole ?: AnchorRole.MOBILE_DATA_TILE,
                    desiredState = step.desiredState ?: DesiredToggleState.TOGGLE,
                    tracker = tracker,
                    liveAuthCheck = { liveAuthCheck(step.type) },
                    readRealHardwareState = { currentMobileDataState() },
                    fallbackDirectToggle = null
                )
            }

            ActionType.OPEN_APP -> {
                if (isLockedProvider()) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                openAllowedAppByName(
                    nameRaw = step.targetQuery ?: step.label,
                    driver = driver,
                    tracker = tracker,
                    liveAuthCheck = { liveAuthCheck(ActionType.OPEN_APP) }
                )
            }

            ActionType.SEARCH_CONTACT, ActionType.CALL_CONTACT -> {
                if (isLockedProvider()) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = driver ?: return AegiraErrors.permissionMissing("Accessibility Service")
                val query = step.targetQuery?.trim().orEmpty().ifEmpty {
                    return AegiraErrors.contactNotFound("unknown")
                }
                searchAndOptionallyCallContactVisibly(
                    driver = acc,
                    query = query,
                    shouldDial = (step.type == ActionType.CALL_CONTACT && !isDryRun),
                    liveAuthCheck = { liveAuthCheck(step.type) }
                )
            }

            ActionType.SEND_MESSAGE -> {
                liveAuthCheck(ActionType.SEND_MESSAGE)?.let { return it }
                val recipientType = step.recipientType
                    ?: return AegiraErrors.safetyBlocked("SEND_MESSAGE requires recipientType.")
                val body = step.messageBody?.trim()?.takeIf { it.isNotEmpty() }
                    ?: return AegiraErrors.safetyBlocked("SEND_MESSAGE requires a non-empty messageBody.")
                if (body.length > MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH) {
                    return AegiraErrors.safetyBlocked(
                        "Message body exceeds maximum allowed length (${MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH} characters)."
                    )
                }
                if (InputSanitizer.containsProhibitedRawChars(body) ||
                    RedLinePolicy.findBlockedPhraseInCommand(body) != null ||
                    body.contains("[PIN_REDACTED]", ignoreCase = true)
                ) {
                    return AegiraErrors.safetyBlocked("Message body contains unsafe or blocked content.")
                }
                if (recipientType == MessageRecipientType.SELF_REQUESTER &&
                    step.targetQuery != null &&
                    !step.targetQuery.equals("SELF", ignoreCase = true)
                ) {
                    return AegiraErrors.safetyBlocked("SELF_REQUESTER message cannot target another contact.")
                }
                val sender = outboundMessageSender
                    ?: return AegiraErrors.safetyBlocked("No authorized message sender configured.")
                sender(step.copy(messageBody = body))
            }

            ActionType.NAVIGATE_PHONE -> {
                if (isLockedProvider()) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = driver ?: return AegiraErrors.permissionMissing("Accessibility Service")
                val decider = navStepDecider ?: return AegiraErrors.modelNotLoaded()
                runBoundedNavigationLoop(
                    driver = acc,
                    goal = step.targetQuery ?: step.label,
                    liveAuthCheck = { liveAuthCheck(ActionType.NAVIGATE_PHONE) },
                    decider = decider
                )
            }

            ActionType.VERIFY_STATE -> {
                verifyGroundedState(
                    step = step,
                    driver = driver,
                    tracker = tracker,
                    liveAuthCheck = liveAuthCheck
                )
            }
        }
    }

    /**
     * Grounded state verification bound strictly to [StepExecutionTracker.lastPrimaryAction].
     * Never fabricates success when evidence is absent, contradictory, stale, or revoked.
     */
    private suspend fun verifyGroundedState(
        step: ActionStep,
        driver: AccessibilityActionDriver?,
        tracker: StepExecutionTracker,
        liveAuthCheck: suspend (ActionType) -> AegiraError?
    ): AegiraError? {
        liveAuthCheck(ActionType.VERIFY_STATE)?.let { return it }

        val parentStep = tracker.lastPrimaryStep
        val parentAction = tracker.lastPrimaryAction
        if (parentStep == null || parentAction == null || !tracker.lastPrimaryVerified) {
            return AegiraErrors.safetyBlocked("VERIFY_STATE has no verified active parent operation.")
        }

        val targetAction: ActionType? = when (step.anchorRole) {
            AnchorRole.MOBILE_DATA_TILE, AnchorRole.QUICK_SETTINGS_HANDLE -> ActionType.TOGGLE_MOBILE_DATA
            AnchorRole.FLASHLIGHT_TILE -> ActionType.TOGGLE_FLASHLIGHT
            AnchorRole.LOCK_PAD_CONTAINER -> return AegiraErrors.safetyBlocked("Lock keypad verification is prohibited.")
            AnchorRole.CONFIRM_DIALOG_BUTTON, null -> parentAction
        }
        if (targetAction == null || targetAction != parentAction) {
            return AegiraErrors.safetyBlocked("VERIFY_STATE target does not match its authorized parent operation.")
        }

        // Verify live parent authorization again before reading system/UI verification evidence.
        liveAuthCheck(targetAction)?.let { return it }

        return when (targetAction) {
            ActionType.TOGGLE_MOBILE_DATA -> {
                val hwState = currentMobileDataState()
                val tileState = driver?.findMatchingTileNode(
                    listOf("data network", "mobile data", "cellular data", "mobile network", "internet")
                )?.isCheckedState
                val observed = hwState ?: tileState
                    ?: return AegiraErrors.postConditionFailed(step.label)
                when (parentStep.desiredState) {
                    DesiredToggleState.ON -> if (observed == true) null else AegiraErrors.postConditionFailed(step.label)
                    DesiredToggleState.OFF -> if (observed == false) null else AegiraErrors.postConditionFailed(step.label)
                    DesiredToggleState.TOGGLE, null -> {
                        val before = tracker.lastPrimaryObservedBefore
                        if (before != null && observed != before) null else AegiraErrors.postConditionFailed(step.label)
                    }
                }
            }

            ActionType.TOGGLE_FLASHLIGHT -> {
                val tileState = driver?.findMatchingTileNode(listOf("flashlight", "torch", "flash"))?.isCheckedState
                val hwState = torchController.readTorchState()
                val observed = tileState ?: hwState
                    ?: return AegiraErrors.postConditionFailed(step.label)
                when (parentStep.desiredState) {
                    DesiredToggleState.ON -> if (observed == true) null else AegiraErrors.postConditionFailed(step.label)
                    DesiredToggleState.OFF -> if (observed == false) null else AegiraErrors.postConditionFailed(step.label)
                    DesiredToggleState.TOGGLE, null -> {
                        val before = tracker.lastPrimaryObservedBefore
                        if (before != null && observed != before) null else AegiraErrors.postConditionFailed(step.label)
                    }
                }
            }

            ActionType.GET_STATUS_SNAPSHOT, ActionType.SHARE_LOCATION_TO_REQUESTER -> {
                val snap = tracker.latestSnapshot
                if (snap != null && snap.capturedAtEpochMs >= tracker.planStartMs) {
                    null
                } else {
                    AegiraErrors.postConditionFailed(step.label)
                }
            }

            ActionType.OPEN_APP -> {
                val pkg = driver?.currentPackageName()?.takeIf { it.isNotBlank() }
                    ?: return AegiraErrors.postConditionFailed(step.label)
                if (RedLinePolicy.isPackageBlocked(pkg)) {
                    return AegiraErrors.safetyBlocked("Sensitive app ($pkg) appeared during verification.")
                }
                val expected = parentStep.expectedPackage ?: tracker.lastLaunchedPackage
                if (expected != null && pkg != expected) {
                    AegiraErrors.postConditionFailed(step.label)
                } else {
                    null
                }
            }

            ActionType.SEARCH_CONTACT -> {
                val pkg = driver?.currentPackageName()?.takeIf { it.isNotBlank() }
                    ?: return AegiraErrors.postConditionFailed(step.label)
                if (RedLinePolicy.isPackageBlocked(pkg)) {
                    return AegiraErrors.safetyBlocked("Sensitive app ($pkg) appeared during verification.")
                }
                val q = parentStep.targetQuery.orEmpty()
                if (q.isNotBlank() && driver.findContactResultNode(q) != null) {
                    null
                } else {
                    AegiraErrors.postConditionFailed(step.label)
                }
            }

            ActionType.CALL_CONTACT, ActionType.NAVIGATE_PHONE -> {
                val pkg = driver?.currentPackageName()?.takeIf { it.isNotBlank() }
                    ?: return AegiraErrors.postConditionFailed(step.label)
                if (RedLinePolicy.isPackageBlocked(pkg)) {
                    return AegiraErrors.safetyBlocked("Sensitive app ($pkg) appeared during verification.")
                }
                null
            }

            ActionType.SEND_MESSAGE -> null

            ActionType.OPEN_QUICK_SETTINGS,
            ActionType.TAP_ANCHOR,
            ActionType.VERIFY_STATE,
            ActionType.ABORT -> AegiraErrors.safetyBlocked("Invalid VERIFY_STATE target operation.")
        }
    }

    private suspend fun openAllowedAppByName(
        nameRaw: String,
        driver: AccessibilityActionDriver?,
        tracker: StepExecutionTracker,
        liveAuthCheck: suspend () -> AegiraError?
    ): AegiraError? {
        val name = nameRaw.trim().lowercase()
        val intent: Intent? = when {
            name.contains("phone") || name.contains("dialer") || name.contains("call") ->
                Intent(Intent.ACTION_DIAL).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            name.contains("message") || name.contains("sms") ->
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_MESSAGING).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            name.contains("setting") ->
                Intent(android.provider.Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            else -> {
                val pm = context.packageManager
                val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                val match = pm.queryIntentActivities(launcherIntent, 0).firstOrNull { ri ->
                    ri.loadLabel(pm).toString().lowercase().contains(name)
                }
                val pkg = match?.activityInfo?.packageName
                if (pkg != null && RedLinePolicy.isPackageBlocked(pkg)) {
                    return AegiraErrors.safetyBlocked("Opening sensitive app ($pkg) is permanently blocked.")
                }
                pkg?.let { pm.getLaunchIntentForPackage(it)?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
            }
        }
        if (intent == null) return AegiraErrors.targetNotFound("the app \"$nameRaw\"")
        val resolvedPkg = intent.resolveActivity(context.packageManager)?.packageName ?: intent.`package`
        if (resolvedPkg != null && RedLinePolicy.isPackageBlocked(resolvedPkg)) {
            return AegiraErrors.safetyBlocked("Opening sensitive app ($resolvedPkg) is permanently blocked.")
        }

        // Re-verify live authorization immediately before startActivity side effect.
        liveAuthCheck()?.let { return it }

        val launched = if (driver != null) {
            driver.startActivityIntent(intent)
        } else {
            runCatching { context.startActivity(intent); true }.getOrDefault(false)
        }
        if (!launched) return AegiraErrors.targetNotFound("the app \"$nameRaw\"")
        tracker.lastLaunchedPackage = resolvedPkg
        delay(900L)
        return null
    }

    private suspend fun searchAndOptionallyCallContactVisibly(
        driver: AccessibilityActionDriver,
        query: String,
        shouldDial: Boolean,
        liveAuthCheck: suspend () -> AegiraError?
    ): AegiraError? {
        liveAuthCheck()?.let { return it }
        driver.showHud("Opening Phone app")
        val openErr = openAllowedAppByName(
            nameRaw = "phone",
            driver = driver,
            tracker = StepExecutionTracker(),
            liveAuthCheck = liveAuthCheck
        )
        if (openErr != null) return openErr
        delay(800L)

        liveAuthCheck()?.let { return it }
        driver.findMatchingUiNode(listOf("contacts", "contact"))?.let { tab ->
            liveAuthCheck()?.let { return it }
            driver.performVisibleTap(tab.bounds.exactCenterX(), tab.bounds.exactCenterY(), "Opening Contacts tab")
            delay(700L)
        }

        liveAuthCheck()?.let { return it }
        val searchTrigger = driver.findMatchingUiNode(listOf("search contacts", "search", "find"))
        if (searchTrigger != null) {
            liveAuthCheck()?.let { return it }
            driver.performVisibleTap(searchTrigger.bounds.exactCenterX(), searchTrigger.bounds.exactCenterY(), "Searching \"$query\"")
            delay(500L)
        }

        liveAuthCheck()?.let { return it }
        if (!driver.setEditableText(query)) {
            return AegiraErrors.targetNotFound("the Contacts search box")
        }
        delay(950L)

        liveAuthCheck()?.let { return it }
        val matchNode = driver.findContactResultNode(query)
            ?: return AegiraErrors.contactNotFound(query)

        driver.showTouchRipple(
            matchNode.bounds.exactCenterX(),
            matchNode.bounds.exactCenterY(),
            if (shouldDial) "Found \"$query\" · Opening" else "Found \"$query\" (trial stopped before dialing)"
        )
        delay(950L)

        if (!shouldDial) {
            return null
        }

        // Re-verify live authorization immediately before opening contact & pressing Call.
        liveAuthCheck()?.let { return it }
        driver.performVisibleTap(matchNode.bounds.exactCenterX(), matchNode.bounds.exactCenterY(), "Opening \"$query\"")
        delay(800L)

        liveAuthCheck()?.let { return it }
        val callBtn = driver.findMatchingUiNode(listOf("call", "dial", "phone"))
            ?: return AegiraErrors.targetNotFound("the Call button for \"$query\"")

        liveAuthCheck()?.let { return it }
        val dialTapped = driver.performVisibleTap(callBtn.bounds.exactCenterX(), callBtn.bounds.exactCenterY(), "Calling \"$query\"")
        if (!dialTapped) return AegiraErrors.postConditionFailed("Calling \"$query\"")
        delay(500L)
        return null
    }

    private suspend fun runBoundedNavigationLoop(
        driver: AccessibilityActionDriver,
        goal: String,
        liveAuthCheck: suspend () -> AegiraError?,
        decider: suspend (goal: String, pkg: String, compactScreen: String, stepIdx: Int) -> Result<NavStepDecision>
    ): AegiraError? {
        val dm = context.resources.displayMetrics
        for (stepIdx in 0 until 10) {
            liveAuthCheck()?.let { return it }
            val pkg = driver.currentPackageName().orEmpty()
            if (pkg.isEmpty()) return AegiraErrors.hallucinationAbort("No active screen window found.")
            if (RedLinePolicy.isPackageBlocked(pkg)) {
                return AegiraErrors.safetyBlocked("Sensitive app ($pkg) is permanently blocked.")
            }

            val snapshot = driver.serializeCompactScreen()
                ?: return AegiraErrors.hallucinationAbort("No active screen window found.")
            driver.showHud("Navigating ${stepIdx + 1}/10 · Reading screen")
            val decision = decider(goal, pkg, snapshot.compactText, stepIdx).getOrElse { err ->
                return AegiraErrors.hallucinationAbort(err.message?.take(80) ?: "AI could not pick the next step.")
            }

            // Re-verify live authorization AFTER planner response and immediately BEFORE OS UI action.
            liveAuthCheck()?.let { return it }

            when (decision.op) {
                NavOp.DONE -> return null
                NavOp.ABORT -> return AegiraErrors.hallucinationAbort(decision.why ?: "AI stopped safely.")
                NavOp.BACK -> {
                    driver.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
                    delay(500L)
                }
                NavOp.SCROLL_DOWN -> {
                    driver.performVisibleSwipe(dm.widthPixels * 0.5f, dm.heightPixels * 0.78f, dm.widthPixels * 0.5f, dm.heightPixels * 0.25f, 340L, "Scrolling down")
                    delay(650L)
                }
                NavOp.SCROLL_UP -> {
                    driver.performVisibleSwipe(dm.widthPixels * 0.5f, dm.heightPixels * 0.28f, dm.widthPixels * 0.5f, dm.heightPixels * 0.78f, 340L, "Scrolling up")
                    delay(650L)
                }
                NavOp.TAP -> {
                    val rect = decision.id?.let { snapshot.indexedBounds[it] }
                        ?: return AegiraErrors.hallucinationAbort("AI picked a screen item that does not exist.")
                    liveAuthCheck()?.let { return it }
                    driver.performVisibleTap(rect.exactCenterX(), rect.exactCenterY(), "Tapping #${decision.id}")
                    delay(750L)
                }
                NavOp.TYPE -> {
                    val rect = decision.id?.let { snapshot.indexedBounds[it] }
                        ?: return AegiraErrors.hallucinationAbort("AI picked a text box that does not exist.")
                    liveAuthCheck()?.let { return it }
                    driver.performVisibleTap(rect.exactCenterX(), rect.exactCenterY(), "Typing into #${decision.id}")
                    delay(400L)
                    liveAuthCheck()?.let { return it }
                    if (!driver.setNavNodeText(rect, decision.text.orEmpty())) {
                        return AegiraErrors.targetNotFound("the text box")
                    }
                    delay(650L)
                }
            }
        }
        return AegiraErrors.hallucinationAbort("Reached max 10 navigation steps without finishing.")
    }

    private suspend fun openQuickSettingsWithVisibleSwipes(
        driver: AccessibilityActionDriver,
        liveAuthCheck: suspend () -> AegiraError?
    ): AegiraError? {
        val dm: DisplayMetrics = context.resources.displayMetrics
        val cx = dm.widthPixels * 0.5f

        liveAuthCheck()?.let { return it }
        val swipe1 = driver.performVisibleSwipe(
            startX = cx,
            startY = dm.heightPixels * 0.02f,
            endX = cx,
            endY = dm.heightPixels * 0.55f,
            durationMs = 340L,
            stepLabel = "1/4 · Swiping down notifications"
        )
        if (!swipe1) {
            liveAuthCheck()?.let { return it }
            driver.performGlobalAction(AccessibilityService.GLOBAL_ACTION_NOTIFICATIONS)
        }
        delay(650L)

        liveAuthCheck()?.let { return it }
        val swipe2 = driver.performVisibleSwipe(
            startX = cx,
            startY = dm.heightPixels * 0.25f,
            endX = cx,
            endY = dm.heightPixels * 0.78f,
            durationMs = 360L,
            stepLabel = "2/4 · Expanding Quick Settings"
        )
        if (!swipe2) {
            liveAuthCheck()?.let { return it }
            driver.performGlobalAction(AccessibilityService.GLOBAL_ACTION_QUICK_SETTINGS)
        }
        delay(700L)
        return null
    }

    private suspend fun toggleQuickSettingsTileVisibly(
        driver: AccessibilityActionDriver,
        anchors: List<IconAnchor>,
        tileName: String,
        keywords: List<String>,
        anchorRole: AnchorRole,
        desiredState: DesiredToggleState,
        tracker: StepExecutionTracker,
        liveAuthCheck: suspend () -> AegiraError?,
        readRealHardwareState: () -> Boolean?,
        fallbackDirectToggle: ((DesiredToggleState) -> Boolean)?
    ): AegiraError? {
        val dm: DisplayMetrics = context.resources.displayMetrics

        liveAuthCheck()?.let { return it }
        val realBefore = readRealHardwareState()

        var node = driver.findMatchingTileNode(keywords)
        if (node == null) {
            val openErr = openQuickSettingsWithVisibleSwipes(driver, liveAuthCheck)
            if (openErr != null) return openErr
            node = driver.findMatchingTileNode(keywords)
        }

        val targetX: Float
        val targetY: Float
        val beforeState: Boolean? = realBefore ?: node?.isCheckedState
        tracker.lastPrimaryObservedBefore = beforeState

        val alreadyDesired = (desiredState == DesiredToggleState.ON && beforeState == true) ||
            (desiredState == DesiredToggleState.OFF && beforeState == false)

        if (!alreadyDesired) {
            if (node != null) {
                targetX = node.bounds.exactCenterX()
                targetY = node.bounds.exactCenterY()
            } else {
                val anchor = anchors.firstOrNull { it.role == anchorRole }
                if (anchor != null) {
                    targetX = anchor.xPct * dm.widthPixels
                    targetY = anchor.yPct * dm.heightPixels
                } else {
                    // Must NEVER close shade via BACK or run fallback hardware toggle if revoked/cancelled.
                    liveAuthCheck()?.let { return it }
                    closeShadeWithoutReversing(driver)
                    liveAuthCheck()?.let { return it }
                    if (fallbackDirectToggle != null && fallbackDirectToggle(desiredState)) {
                        return null
                    }
                    return AegiraErrors.targetNotFound("the $tileName button")
                }
            }

            if (targetX !in 1f..(dm.widthPixels - 1f) || targetY !in 1f..(dm.heightPixels - 1f)) {
                liveAuthCheck()?.let { return it }
                closeShadeWithoutReversing(driver)
                return AegiraErrors.hallucinationAbort("Computed touch location was outside the screen.")
            }

            // Re-verify live authorization immediately before tapping Quick Settings tile.
            liveAuthCheck()?.let { return it }
            val tapped = driver.performVisibleTap(targetX, targetY, "3/4 · Tapping $tileName")
            if (!tapped) {
                liveAuthCheck()?.let { return it }
                closeShadeWithoutReversing(driver)
                return AegiraErrors.postConditionFailed("Tap $tileName")
            }
            delay(850L)

            val realAfter = readRealHardwareState()
            val afterState = realAfter ?: driver.findMatchingTileNode(keywords)?.isCheckedState
            if (desiredState == DesiredToggleState.ON && afterState == false) {
                return AegiraErrors.postConditionFailed("Turn $tileName ON")
            }
            if (desiredState == DesiredToggleState.OFF && afterState == true) {
                return AegiraErrors.postConditionFailed("Turn $tileName OFF")
            }
            if (beforeState != null && afterState != null && desiredState == DesiredToggleState.TOGGLE && beforeState == afterState) {
                return AegiraErrors.postConditionFailed("Tap $tileName")
            }
        } else {
            driver.showHud("3/4 · $tileName is already ${if (beforeState == true) "ON" else "OFF"}")
            delay(500L)
        }

        return null
    }

    private fun currentMobileDataState(): Boolean? =
        mobileDataStateProvider?.invoke() ?: readMobileDataEnabled(context)

    private suspend fun closeShadeWithoutReversing(driver: AccessibilityActionDriver) {
        if (AegiraAccessibilityBridge.isStopOrRevoked() || !currentCoroutineContext().isActive) return
        val pkg = driver.currentPackageName()
        if (pkg != null && pkg.contains("systemui")) {
            driver.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
            delay(400L)
        }
        if (AegiraAccessibilityBridge.isStopOrRevoked() || !currentCoroutineContext().isActive) return
        val pkgAfter = driver.currentPackageName()
        if (pkgAfter != null && pkgAfter.contains("systemui")) {
            driver.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
            delay(350L)
        }
    }

    private suspend fun logOutcome(
        sourceType: TriggerSourceType,
        contactLabel: String,
        plan: ActionPlan,
        completed: Int,
        outcome: ActivityOutcome,
        error: AegiraError?
    ) {
        vault.logActivity(
            ActivityEntry(
                id = UUID.randomUUID().toString(),
                timestampEpochMs = System.currentTimeMillis(),
                sourceType = sourceType,
                contactLabel = contactLabel,
                planSummary = plan.summary,
                stepsCompleted = completed,
                totalSteps = plan.steps.size,
                outcome = outcome,
                error = error
            )
        )
    }

    companion object {
        private fun readMobileDataEnabled(context: Context): Boolean? {
            return runCatching {
                val cr = context.contentResolver
                val main = android.provider.Settings.Global.getInt(cr, "mobile_data", -1)
                when (main) {
                    1 -> true
                    0 -> false
                    else -> null
                }
            }.getOrNull()
        }
    }
}

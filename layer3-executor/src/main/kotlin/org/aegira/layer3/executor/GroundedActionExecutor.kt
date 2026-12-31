package org.aegira.layer3.executor

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.util.DisplayMetrics
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.delay
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.ActionStep
import org.aegira.core.model.ActionType
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.DesiredToggleState
import org.aegira.core.model.IconAnchor
import org.aegira.core.model.NavOp
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.PhoneStatusSnapshot
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.EphemeralPin
import org.aegira.core.security.RedLinePolicy
import org.aegira.core.security.ReplayAndRateLimiter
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
 * Opt-in, best-effort, zero-knowledge Emergency Unlock controller.
 * - Off by default.
 * - Max 1 attempt per cooldown window.
 * - Receives volatile EphemeralPin CharArray directly from Layer 1 (AI NEVER sees it).
 * - Immediately wipes CharArray to '\0' inside finally{} whether it succeeds, fails, or is OS-blocked.
 */
class EmergencyUnlockController(
    private val context: Context,
    private val rateLimiter: ReplayAndRateLimiter
) {
    suspend fun attemptOnce(
        pin: EphemeralPin?,
        enabledForContactAndGlobally: Boolean
    ): AegiraError? {
        if (!enabledForContactAndGlobally) {
            pin?.close()
            return AegiraErrors.unlockDisabled()
        }
        if (pin == null) return AegiraErrors.unlockFailed()

        val cooldownMin = rateLimiter.remainingUnlockCooldownMinutes()
        if (cooldownMin > 0L) {
            pin.close()
            return AegiraErrors.unlockCooldown(cooldownMin)
        }

        val service = AegiraAccessibilityBridge.serviceInstance
        if (service == null) {
            pin.close()
            return AegiraErrors.permissionMissing("Accessibility Service")
        }

        rateLimiter.recordUnlockAttempt()

        return pin.useCharsSuspend { digits ->
            // Wake screen swipe-up attempt first
            val dm = context.resources.displayMetrics
            service.performVisibleSwipe(
                startX = dm.widthPixels * 0.5f,
                startY = dm.heightPixels * 0.85f,
                endX = dm.widthPixels * 0.5f,
                endY = dm.heightPixels * 0.25f,
                durationMs = 280L,
                stepLabel = "Emergency Unlock · Checking screen"
            )
            delay(450L)

            val root = service.rootInActiveWindow
                ?: return@useCharsSuspend AegiraErrors.unlockOsRestricted()

            // Try tapping each digit node on the keypad if Android/OEM exposes them.
            // On hardened Android 10-16 builds, OS hides or protects these nodes and we abort safely!
            for (ch in digits) {
                if (AegiraAccessibilityBridge.emergencyStopRequested.get()) {
                    return@useCharsSuspend AegiraErrors.userEmergencyStop()
                }
                if (!ch.isDigit()) return@useCharsSuspend AegiraErrors.unlockOsRestricted()
                val digitNode = NodeTreeInspector.findMatchingNode(service.rootInActiveWindow, listOf(ch.toString()))
                    ?: return@useCharsSuspend AegiraErrors.unlockOsRestricted()
                val ok = service.performVisibleTap(
                    digitNode.bounds.exactCenterX(),
                    digitNode.bounds.exactCenterY(),
                    "Emergency Unlock · Tapping key"
                )
                if (!ok) return@useCharsSuspend AegiraErrors.unlockOsRestricted()
                delay(180L)
            }

            // Optional enter/OK button if present
            NodeTreeInspector.findMatchingNode(
                service.rootInActiveWindow,
                listOf("ok", "enter", "done", "confirm")
            )?.let { enterNode ->
                service.performVisibleTap(
                    enterNode.bounds.exactCenterX(),
                    enterNode.bounds.exactCenterY(),
                    "Emergency Unlock · Confirming"
                )
            }
            delay(600L)

            if (PresenceMonitor.isCurrentlyLocked(context)) {
                AegiraErrors.unlockFailed()
            } else {
                null
            }
        }
    }
}

/**
 * Layer 3 Grounded Action Executor & Anti-Hallucination Watchdog.
 * Runs Pre-Condition Check -> Visible Touch -> Settle -> Post-Condition Check on every step.
 * Any drift, blocked package, missing icon, or STOP tap halts the ENTIRE process immediately.
 */
class GroundedActionExecutor(
    private val context: Context,
    private val vault: AegiraVaultRepository,
    private val statusCollector: StatusSnapshotCollector,
    private val torchController: TorchController,
    private val unlockController: EmergencyUnlockController
) {
    suspend fun executePlan(
        plan: ActionPlan,
        sourceType: TriggerSourceType,
        contactLabel: String,
        ephemeralPin: EphemeralPin?,
        unlockAllowed: Boolean,
        navStepDecider: (suspend (goal: String, pkg: String, compactScreen: String, stepIdx: Int) -> Result<NavStepDecision>)? = null
    ): ExecutionResult {
        AegiraAccessibilityBridge.clearEmergencyStop()
        val anchors = vault.getAllAnchors()
        var completed = 0
        var latestSnapshot: PhoneStatusSnapshot? = null
        val service = AegiraAccessibilityBridge.serviceInstance

        // PHASE 1 (UNIVERSAL FOR ALL ACTIONS): Know exactly where AEGIRA started before touching anything.
        val startingPackage: String? = service?.rootInActiveWindow?.packageName?.toString()
        val startedLocked: Boolean = PresenceMonitor.isCurrentlyLocked(context)
        var didNavigateAway = false

        try {
            service?.overlayController?.showHud("Starting: ${plan.summary}")

            for (step in plan.steps) {
                if (AegiraAccessibilityBridge.emergencyStopRequested.get()) {
                    val err = AegiraErrors.userEmergencyStop()
                    logOutcome(sourceType, contactLabel, plan, completed, ActivityOutcome.STOPPED_ERROR, err)
                    return ExecutionResult.Stopped(completed, plan.steps.size, err, latestSnapshot)
                }

                // Red-Line Denylist check on currently active package before EVERY step
                val currentPkg = service?.rootInActiveWindow?.packageName?.toString()
                if (currentPkg != null && RedLinePolicy.isPackageBlocked(currentPkg)) {
                    val err = AegiraErrors.safetyBlocked("A sensitive app ($currentPkg) was open on screen.")
                    logOutcome(sourceType, contactLabel, plan, completed, ActivityOutcome.BLOCKED_SAFETY, err)
                    return ExecutionResult.Stopped(completed, plan.steps.size, err, latestSnapshot)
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

                // PHASE 2 (UNIVERSAL): Execute step visibly with pre/post verification.
                service?.overlayController?.showHud("Step ${completed + 1}/${plan.steps.size} · ${step.label}")

                val stepError = runSingleStep(
                    step = step,
                    service = service,
                    anchors = anchors,
                    ephemeralPin = ephemeralPin,
                    unlockAllowed = unlockAllowed,
                    isDryRun = (sourceType == TriggerSourceType.DRY_RUN_TEST),
                    navStepDecider = navStepDecider
                ) { snap ->
                    latestSnapshot = snap
                }
                if (stepError != null) {
                    val outcome = if (stepError.code == org.aegira.core.model.AegiraErrorCode.SAFETY_POLICY_BLOCKED) {
                        ActivityOutcome.BLOCKED_SAFETY
                    } else {
                        ActivityOutcome.STOPPED_ERROR
                    }
                    logOutcome(sourceType, contactLabel, plan, completed, outcome, stepError)
                    return ExecutionResult.Stopped(completed, plan.steps.size, stepError, latestSnapshot)
                }
                completed++
            }

            logOutcome(sourceType, contactLabel, plan, completed, ActivityOutcome.SUCCEEDED, null)
            return ExecutionResult.Success(completed, plan.steps.size, latestSnapshot)
        } finally {
            // PHASE 3 (UNIVERSAL FOR ALL ACTIONS): Always navigate back safely to starting screen
            // using bounded BACK presses (NEVER re-tapping any action control / never reversing work!).
            val wasStopped = AegiraAccessibilityBridge.emergencyStopRequested.get()
            if (didNavigateAway && !startedLocked && service != null && !wasStopped) {
                runCatching { returnSafelyToOrigin(service, startingPackage) }
            }
            // Always guarantee transient PIN memory is zeroed and overlay disappears immediately.
            ephemeralPin?.close()
            if (!wasStopped) {
                runCatching { delay(450L) }
            }
            service?.overlayController?.hideAll()
        }
    }

    /**
     * Universal safe return helper:
     * Steps back cleanly (at most 5 BACK actions to clear dialer search + keyboard + tabs)
     * until the starting package is back on screen, never touching any action control
     * and never entering a blocked package.
     */
    private suspend fun returnSafelyToOrigin(
        acc: AegiraAccessibilityService,
        startingPackage: String?
    ) {
        if (startingPackage == null) {
            closeShadeWithoutReversing(acc)
            return
        }
        repeat(5) {
            val currentPkg = acc.rootInActiveWindow?.packageName?.toString()
            if (currentPkg == null || currentPkg == startingPackage) return
            if (RedLinePolicy.isPackageBlocked(currentPkg)) return
            acc.overlayController.showHud("Returning safely to previous screen")
            acc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
            delay(380L)
        }
    }

    private suspend fun runSingleStep(
        step: ActionStep,
        service: AegiraAccessibilityService?,
        anchors: List<IconAnchor>,
        ephemeralPin: EphemeralPin?,
        unlockAllowed: Boolean,
        isDryRun: Boolean,
        navStepDecider: (suspend (goal: String, pkg: String, compactScreen: String, stepIdx: Int) -> Result<NavStepDecision>)?,
        onSnapshot: (PhoneStatusSnapshot) -> Unit
    ): AegiraError? {
        return when (step.type) {
            ActionType.ABORT -> AegiraErrors.safetyBlocked("The request could not be completed safely.")

            ActionType.TOGGLE_FLASHLIGHT -> {
                val acc = service
                val isLocked = PresenceMonitor.isCurrentlyLocked(context)
                // If unlocked and Accessibility is active, emulate the FULL visible touch flow:
                // 1) Swipe down notifications -> 2) Swipe down again for Quick Settings tiles ->
                // 3) Tap Flashlight tile ONLY if not already in desired state (visible copper ripple) ->
                // 4) Close shade cleanly (GLOBAL_ACTION_BACK) back to starting screen — NEVER reversing the toggle!
                if (!isLocked && acc != null) {
                    return toggleQuickSettingsTileVisibly(
                        acc = acc,
                        anchors = anchors,
                        tileName = "Flashlight",
                        keywords = listOf("flashlight", "torch", "flash"),
                        anchorRole = AnchorRole.FLASHLIGHT_TILE,
                        desiredState = step.desiredState ?: DesiredToggleState.TOGGLE,
                        readRealHardwareState = { null },
                        fallbackDirectToggle = { desired ->
                            when (desired) {
                                DesiredToggleState.ON -> torchController.setTorch(true)
                                DesiredToggleState.OFF -> torchController.setTorch(false)
                                DesiredToggleState.TOGGLE -> torchController.toggle()
                            }
                        }
                    )
                }
                // Locked / no-accessibility emergency path: direct CameraManager API works behind lock screen.
                val ok = when (step.desiredState) {
                    DesiredToggleState.ON -> torchController.setTorch(true)
                    DesiredToggleState.OFF -> torchController.setTorch(false)
                    DesiredToggleState.TOGGLE, null -> torchController.toggle()
                }
                if (ok) null else AegiraError(
                    code = org.aegira.core.model.AegiraErrorCode.POST_CONDITION_FAILED,
                    line1 = "Stopped: Could not control the flashlight.",
                    line2 = "Cause: No rear camera flash was available, or another app is using it."
                )
            }

            ActionType.GET_STATUS_SNAPSHOT -> {
                onSnapshot(statusCollector.capture(includeLocation = false))
                null
            }

            ActionType.SHARE_LOCATION_TO_REQUESTER -> {
                onSnapshot(statusCollector.capture(includeLocation = true))
                null
            }

            ActionType.REQUEST_EMERGENCY_UNLOCK -> {
                unlockController.attemptOnce(ephemeralPin, unlockAllowed)
            }

            ActionType.OPEN_QUICK_SETTINGS -> {
                if (PresenceMonitor.isCurrentlyLocked(context)) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = service ?: return AegiraErrors.permissionMissing("Accessibility Service")
                openQuickSettingsWithVisibleSwipes(acc)
            }

            ActionType.TOGGLE_MOBILE_DATA, ActionType.TAP_ANCHOR -> {
                if (PresenceMonitor.isCurrentlyLocked(context)) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = service ?: return AegiraErrors.permissionMissing("Accessibility Service")
                toggleQuickSettingsTileVisibly(
                    acc = acc,
                    anchors = anchors,
                    tileName = "Mobile Data",
                    // Avoid bare "data" so we never accidentally tap "Data Saver"!
                    // Includes Vivo Funtouch OS label ("data network"), Pixel ("internet"), Samsung/OnePlus/Xiaomi ("mobile data").
                    keywords = listOf("data network", "mobile data", "cellular data", "mobile network", "internet"),
                    anchorRole = step.anchorRole ?: AnchorRole.MOBILE_DATA_TILE,
                    desiredState = step.desiredState ?: DesiredToggleState.TOGGLE,
                    readRealHardwareState = { readMobileDataEnabled() },
                    fallbackDirectToggle = null
                )
            }

            ActionType.OPEN_APP -> {
                if (PresenceMonitor.isCurrentlyLocked(context)) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                openAllowedAppByName(step.targetQuery ?: step.label)
            }

            ActionType.SEARCH_CONTACT, ActionType.CALL_CONTACT -> {
                if (PresenceMonitor.isCurrentlyLocked(context)) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = service ?: return AegiraErrors.permissionMissing("Accessibility Service")
                val query = step.targetQuery?.trim().orEmpty().ifEmpty {
                    return AegiraErrors.contactNotFound("unknown")
                }
                searchAndOptionallyCallContactVisibly(
                    acc = acc,
                    query = query,
                    shouldDial = (step.type == ActionType.CALL_CONTACT && !isDryRun)
                )
            }

            ActionType.NAVIGATE_PHONE -> {
                if (PresenceMonitor.isCurrentlyLocked(context)) {
                    return AegiraErrors.phoneLockedTouchBlocked()
                }
                val acc = service ?: return AegiraErrors.permissionMissing("Accessibility Service")
                val decider = navStepDecider ?: return AegiraErrors.modelNotLoaded()
                runBoundedNavigationLoop(
                    acc = acc,
                    goal = step.targetQuery ?: step.label,
                    decider = decider
                )
            }

            ActionType.VERIFY_STATE -> null
        }
    }

    /**
     * Launches any non-blocked installed app by friendly label (Phone, Messages, Settings, etc.).
     * Hard-enforces RedLinePolicy so banking/UPI/password/installer apps can never be launched.
     */
    private suspend fun openAllowedAppByName(nameRaw: String): AegiraError? {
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
        val resolvedPkg = intent.resolveActivity(context.packageManager)?.packageName
        if (resolvedPkg != null && RedLinePolicy.isPackageBlocked(resolvedPkg)) {
            return AegiraErrors.safetyBlocked("Opening sensitive app ($resolvedPkg) is permanently blocked.")
        }
        return runCatching {
            context.startActivity(intent)
            delay(900L)
            null
        }.getOrElse {
            AegiraErrors.targetNotFound("the app \"$nameRaw\"")
        }
    }

    /**
     * Visible Phone App -> Contacts -> Search -> Verify flow (foundation for voice calling!).
     * - If contact does NOT exist: stops safely and reports exact 2-line error (never dials!).
     * - During Safe Test / Dry Run (`shouldDial == false`): stops cleanly AFTER locating the contact!
     */
    private suspend fun searchAndOptionallyCallContactVisibly(
        acc: AegiraAccessibilityService,
        query: String,
        shouldDial: Boolean
    ): AegiraError? {
        // Step 1: Open Phone app
        acc.overlayController.showHud("Opening Phone app")
        val openErr = openAllowedAppByName("phone")
        if (openErr != null) return openErr
        delay(800L)

        // Step 2: Tap Contacts tab visibly if present
        NodeTreeInspector.findMatchingNode(acc.rootInActiveWindow, listOf("contacts", "contact"))?.let { tab ->
            acc.performVisibleTap(tab.bounds.exactCenterX(), tab.bounds.exactCenterY(), "Opening Contacts tab")
            delay(700L)
        }

        // Step 3: Tap Search bar visibly and enter query
        val searchTrigger = NodeTreeInspector.findMatchingNode(
            acc.rootInActiveWindow,
            listOf("search contacts", "search", "find")
        )
        if (searchTrigger != null) {
            acc.performVisibleTap(searchTrigger.bounds.exactCenterX(), searchTrigger.bounds.exactCenterY(), "Searching \"$query\"")
            delay(500L)
        }

        val inputNode = CompactScreenSerializer.findEditableNode(acc.rootInActiveWindow)
            ?: return AegiraErrors.targetNotFound("the Contacts search box")
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, query)
        }
        inputNode.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        delay(950L)

        // Step 4: Verify whether a REAL contact matching query appeared (ignore empty/search states!)
        val matchNode = findContactResultNode(acc.rootInActiveWindow, query)
            ?: return AegiraErrors.contactNotFound(query)

        acc.overlayController.showTouchRipple(
            matchNode.bounds.exactCenterX(),
            matchNode.bounds.exactCenterY(),
            if (shouldDial) "Found \"$query\" · Opening" else "Found \"$query\" (trial stopped before dialing)"
        )
        delay(950L)

        if (!shouldDial) {
            // Dry-run safety guarantee: NEVER place a real call until explicitly requested!
            return null
        }

        acc.performVisibleTap(matchNode.bounds.exactCenterX(), matchNode.bounds.exactCenterY(), "Opening \"$query\"")
        delay(800L)
        val callBtn = NodeTreeInspector.findMatchingNode(acc.rootInActiveWindow, listOf("call", "dial", "phone"))
            ?: return AegiraErrors.targetNotFound("the Call button for \"$query\"")
        acc.performVisibleTap(callBtn.bounds.exactCenterX(), callBtn.bounds.exactCenterY(), "Calling \"$query\"")
        delay(500L)
        return null
    }

    private fun findContactResultNode(root: AccessibilityNodeInfo?, query: String): FoundUiNode? {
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
                    val r = android.graphics.Rect()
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
     * Fast bounded Observe -> Think -> Act -> Verify loop across ANY non-blocked app on the phone.
     * - Max 10 steps prevents runaway loops.
     * - RedLinePolicy runs on EVERY single screen transition.
     * - Uses compact numbered UI items so Gemma 4 E2B outputs ~15-25 tokens per step.
     */
    private suspend fun runBoundedNavigationLoop(
        acc: AegiraAccessibilityService,
        goal: String,
        decider: suspend (goal: String, pkg: String, compactScreen: String, stepIdx: Int) -> Result<NavStepDecision>
    ): AegiraError? {
        val dm = context.resources.displayMetrics
        for (stepIdx in 0 until 10) {
            if (AegiraAccessibilityBridge.emergencyStopRequested.get()) {
                return AegiraErrors.userEmergencyStop()
            }
            val root = acc.rootInActiveWindow ?: return AegiraErrors.hallucinationAbort("No active screen window found.")
            val pkg = root.packageName?.toString().orEmpty()
            if (RedLinePolicy.isPackageBlocked(pkg)) {
                return AegiraErrors.safetyBlocked("Sensitive app ($pkg) is permanently blocked.")
            }

            val snapshot = CompactScreenSerializer.serialize(root)
            acc.overlayController.showHud("Navigating ${stepIdx + 1}/10 · Reading screen")
            val decision = decider(goal, pkg, snapshot.compactText, stepIdx).getOrElse { err ->
                return AegiraErrors.hallucinationAbort(err.message?.take(80) ?: "AI could not pick the next step.")
            }

            when (decision.op) {
                NavOp.DONE -> return null
                NavOp.ABORT -> return AegiraErrors.hallucinationAbort(decision.why ?: "AI stopped safely.")
                NavOp.BACK -> {
                    acc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
                    delay(500L)
                }
                NavOp.SCROLL_DOWN -> {
                    acc.performVisibleSwipe(dm.widthPixels * 0.5f, dm.heightPixels * 0.78f, dm.widthPixels * 0.5f, dm.heightPixels * 0.25f, 340L, "Scrolling down")
                    delay(650L)
                }
                NavOp.SCROLL_UP -> {
                    acc.performVisibleSwipe(dm.widthPixels * 0.5f, dm.heightPixels * 0.28f, dm.widthPixels * 0.5f, dm.heightPixels * 0.78f, 340L, "Scrolling up")
                    delay(650L)
                }
                NavOp.TAP -> {
                    val rect = decision.id?.let { snapshot.indexedBounds[it] }
                        ?: return AegiraErrors.hallucinationAbort("AI picked a screen item that does not exist.")
                    acc.performVisibleTap(rect.exactCenterX(), rect.exactCenterY(), "Tapping #${decision.id}")
                    delay(750L)
                }
                NavOp.TYPE -> {
                    val rect = decision.id?.let { snapshot.indexedBounds[it] }
                        ?: return AegiraErrors.hallucinationAbort("AI picked a text box that does not exist.")
                    acc.performVisibleTap(rect.exactCenterX(), rect.exactCenterY(), "Typing into #${decision.id}")
                    delay(400L)
                    val input = CompactScreenSerializer.findEditableNode(acc.rootInActiveWindow)
                        ?: return AegiraErrors.targetNotFound("the text box")
                    val args = Bundle().apply {
                        putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, decision.text.orEmpty())
                    }
                    input.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
                    delay(650L)
                }
            }
        }
        return AegiraErrors.hallucinationAbort("Reached max 10 navigation steps without finishing.")
    }

    /**
     * Two-stage visible pull-down:
     * 1) Swipe down from top edge -> Notifications shade (with copper swipe trail)
     * 2) Swipe down again -> Full Quick Settings buttons (Bluetooth, Wi-Fi, Flashlight, Mobile Data)
     */
    private suspend fun openQuickSettingsWithVisibleSwipes(acc: AegiraAccessibilityService): AegiraError? {
        val dm: DisplayMetrics = context.resources.displayMetrics
        val cx = dm.widthPixels * 0.5f

        val swipe1 = acc.performVisibleSwipe(
            startX = cx,
            startY = dm.heightPixels * 0.02f,
            endX = cx,
            endY = dm.heightPixels * 0.55f,
            durationMs = 340L,
            stepLabel = "1/4 · Swiping down notifications"
        )
        if (!swipe1) {
            acc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_NOTIFICATIONS)
        }
        delay(650L)
        if (AegiraAccessibilityBridge.emergencyStopRequested.get()) return AegiraErrors.userEmergencyStop()

        val swipe2 = acc.performVisibleSwipe(
            startX = cx,
            startY = dm.heightPixels * 0.25f,
            endX = cx,
            endY = dm.heightPixels * 0.78f,
            durationMs = 360L,
            stepLabel = "2/4 · Expanding Quick Settings"
        )
        if (!swipe2) {
            acc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_QUICK_SETTINGS)
        }
        delay(700L)
        return null
    }

    /**
     * Complete 4-step visible touch cycle that NEVER reverses the tile toggle when returning:
     * 1) Swipe down notifications (if not already open)
     * 2) Expand Quick Settings tiles
     * 3) Check tile state -> Tap ONLY if state needs to change (visible copper ripple!)
     * 4) Dismiss shade cleanly with BACK back to where AEGIRA started
     */
    private suspend fun toggleQuickSettingsTileVisibly(
        acc: AegiraAccessibilityService,
        anchors: List<IconAnchor>,
        tileName: String,
        keywords: List<String>,
        anchorRole: AnchorRole,
        desiredState: DesiredToggleState,
        readRealHardwareState: () -> Boolean?,
        fallbackDirectToggle: ((DesiredToggleState) -> Boolean)?
    ): AegiraError? {
        val dm: DisplayMetrics = context.resources.displayMetrics

        // Check real OS state first when available (immune to OEM Quick Settings text bugs like Vivo "Disable").
        val realBefore = readRealHardwareState()

        // Check if tile is already visible (e.g., if OPEN_QUICK_SETTINGS just ran)
        var node = NodeTreeInspector.findMatchingNode(acc.rootInActiveWindow, keywords)
        if (node == null) {
            val openErr = openQuickSettingsWithVisibleSwipes(acc)
            if (openErr != null) return openErr
            node = NodeTreeInspector.findMatchingNode(acc.rootInActiveWindow, keywords)
        }

        val targetX: Float
        val targetY: Float
        val beforeState: Boolean? = realBefore ?: node?.isCheckedState

        // Skip tap if tile is ALREADY in the desired ON/OFF state (prevents accidental flip!)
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
                    // Close shade cleanly before returning fallback or error
                    closeShadeWithoutReversing(acc)
                    if (fallbackDirectToggle != null && fallbackDirectToggle(desiredState)) {
                        return null
                    }
                    return AegiraErrors.targetNotFound("the $tileName button")
                }
            }

            if (targetX !in 1f..(dm.widthPixels - 1f) || targetY !in 1f..(dm.heightPixels - 1f)) {
                closeShadeWithoutReversing(acc)
                return AegiraErrors.hallucinationAbort("Computed touch location was outside the screen.")
            }

            val tapped = acc.performVisibleTap(targetX, targetY, "3/4 · Tapping $tileName")
            if (!tapped) {
                closeShadeWithoutReversing(acc)
                return AegiraErrors.postConditionFailed("Tap $tileName")
            }
            delay(850L)

            val realAfter = readRealHardwareState()
            val afterState = realAfter ?: NodeTreeInspector.findMatchingNode(acc.rootInActiveWindow, keywords)?.isCheckedState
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
            acc.overlayController.showHud("3/4 · $tileName is already ${if (beforeState == true) "ON" else "OFF"}")
            delay(500L)
        }

        // Phase 3 (returning safely to starting screen without reversing any step)
        // runs once for the entire plan inside executePlan()'s finally{} block.
        return null
    }

    /**
     * Reads true Mobile Data state from Android Settings.Global (zero extra permissions required!).
     * Immune to OEM Quick Settings label quirks across Vivo, Samsung, Xiaomi, OnePlus, and Pixel.
     */
    private fun readMobileDataEnabled(): Boolean? {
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

    private suspend fun closeShadeWithoutReversing(acc: AegiraAccessibilityService) {
        val pkg = acc.rootInActiveWindow?.packageName?.toString()
        if (pkg != null && pkg.contains("systemui")) {
            acc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
            delay(400L)
        }
        val pkgAfter = acc.rootInActiveWindow?.packageName?.toString()
        if (pkgAfter != null && pkgAfter.contains("systemui")) {
            acc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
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
}

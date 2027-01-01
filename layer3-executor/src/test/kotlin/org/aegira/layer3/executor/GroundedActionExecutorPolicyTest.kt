package org.aegira.layer3.executor

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.ActionStep
import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.DesiredToggleState
import org.aegira.core.model.NavOp
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.PlannerSource
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.KeystoreCipher
import org.aegira.core.security.Sha256Verifier
import org.aegira.layer1.gate.StatusSnapshotCollector
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

private class Layer3TestCipher : KeystoreCipher("l3_test") {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val rng = SecureRandom()

    override fun encrypt(plainText: String): String {
        if (plainText.isEmpty()) return ""
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        return Base64.encodeToString(iv + c.doFinal(plainText.toByteArray()), Base64.NO_WRAP)
    }

    override fun decrypt(encoded: String): String {
        if (encoded.isEmpty()) return ""
        val raw = Base64.decode(encoded, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, raw.copyOfRange(0, 12)))
        return String(c.doFinal(raw.copyOfRange(12, raw.size)))
    }
}

private class FakeAccessibilityDriver(
    var activePkg: String? = "com.android.launcher",
    var mobileDataTileChecked: Boolean? = false,
    var contactNodeMatch: Boolean = true,
    var navTapTargetRect: Rect = Rect(100, 300, 200, 400)
) : AccessibilityActionDriver {
    val taps = mutableListOf<String>()
    val swipes = mutableListOf<String>()
    val globalActions = mutableListOf<Int>()
    val launchedActivities = mutableListOf<Intent>()
    var onTap: ((String) -> Unit)? = null
    var onSwipe: ((String) -> Unit)? = null
    var onSetText: ((String) -> Unit)? = null
    var onSerializeNav: (() -> Unit)? = null

    val backActionCount: Int
        get() = globalActions.count { it == AccessibilityService.GLOBAL_ACTION_BACK }

    override fun currentPackageName(): String? = activePkg
    override fun showHud(text: String) = Unit
    override fun showTouchRipple(x: Float, y: Float, label: String) = Unit
    override fun hideOverlays() = Unit
    override fun performGlobalAction(globalActionId: Int): Boolean {
        globalActions += globalActionId
        return true
    }

    override suspend fun performVisibleTap(x: Float, y: Float, stepLabel: String): Boolean {
        onTap?.invoke(stepLabel)
        taps += stepLabel
        if (stepLabel.contains("Mobile Data")) {
            mobileDataTileChecked = !(mobileDataTileChecked ?: false)
        }
        return true
    }

    override suspend fun performVisibleSwipe(
        startX: Float,
        startY: Float,
        endX: Float,
        endY: Float,
        durationMs: Long,
        stepLabel: String
    ): Boolean {
        onSwipe?.invoke(stepLabel)
        swipes += stepLabel
        return true
    }

    override fun findMatchingTileNode(keywords: List<String>): FoundUiNode? {
        if (keywords.any { it.contains("mobile data") || it.contains("data network") }) {
            return FoundUiNode("Mobile Data", "", "", Rect(50, 50, 250, 150), mobileDataTileChecked, "com.android.systemui")
        }
        return null
    }

    override fun findMatchingUiNode(keywords: List<String>): FoundUiNode? {
        if (keywords.any { it == "call" || it == "dial" }) {
            return FoundUiNode("Call", "", "", Rect(300, 600, 420, 700), null, "com.android.dialer")
        }
        return null
    }

    override fun findContactResultNode(query: String): FoundUiNode? {
        return if (contactNodeMatch) {
            FoundUiNode("Mom", "", "", Rect(100, 350, 400, 450), null, "com.android.dialer")
        } else null
    }

    override fun setEditableText(text: String): Boolean {
        onSetText?.invoke(text)
        return true
    }

    override fun serializeCompactScreen(): CompactScreenSnapshot {
        onSerializeNav?.invoke()
        return CompactScreenSnapshot(
            packageName = activePkg ?: "com.android.settings",
            compactText = "[1]\"Next\"(btn)",
            indexedBounds = mapOf(1 to navTapTargetRect),
            indexedEditable = emptySet()
        )
    }

    override fun setNavNodeText(rect: Rect, text: String): Boolean {
        onSetText?.invoke(text)
        return true
    }

    override fun startActivityIntent(intent: Intent): Boolean {
        launchedActivities += intent
        activePkg = intent.`package` ?: "com.android.dialer"
        return true
    }
}

private class FakeTorchController(ctx: Context, var state: Boolean? = false) : TorchController(ctx) {
    val calls = mutableListOf<Boolean>()
    override fun readTorchState(): Boolean? = state
    override fun setTorch(desiredOn: Boolean): Boolean {
        calls += desiredOn
        state = desiredOn
        return true
    }
    override fun toggle(): Boolean = setTorch(!(state ?: false))
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35])
class GroundedActionExecutorPolicyTest {

    private lateinit var db: AegiraDatabase
    private lateinit var vault: AegiraVaultRepository
    private lateinit var driver: FakeAccessibilityDriver
    private lateinit var torch: FakeTorchController
    private lateinit var executor: GroundedActionExecutor
    private var deviceLocked = false
    private var mobileDataHw: Boolean? = false

    @Before
    fun setup() {
        AegiraAccessibilityBridge.clearEmergencyStop()
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        vault = AegiraVaultRepository(db, Layer3TestCipher())
        driver = FakeAccessibilityDriver()
        torch = FakeTorchController(ctx)
        executor = GroundedActionExecutor(
            context = ctx,
            vault = vault,
            statusCollector = StatusSnapshotCollector(ctx),
            torchController = torch,
            isLockedProvider = { deviceLocked },
            mobileDataStateProvider = { mobileDataHw },
            driverProvider = { driver }
        )
    }

    @After
    fun tearDown() {
        AegiraAccessibilityBridge.clearEmergencyStop()
        db.close()
    }

    @Test
    fun helperActionsCannotBypassParentCapabilityInExecutor() = runBlocking {
        val contact = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT)
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, mobileDataEnabled = true))

        val cfg = vault.getSkillConfig()
        val auth = PermissionPolicy.authorize(
            contactCapabilities = contact.capabilities,
            globalCapabilities = cfg.enabledCapabilities(),
            isDeviceLocked = false
        )
        val sneakyPlan = ActionPlan(
            requestId = "r1",
            summary = "Sneaky QS",
            steps = listOf(ActionStep(0, ActionType.OPEN_QUICK_SETTINGS, "Open QS")),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )

        val res = executor.executePlan(
            plan = sneakyPlan,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions
        )
        assertTrue(res is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (res as ExecutionResult.Stopped).error.code)
        assertEquals(0, driver.backActionCount)
    }

    @Test
    fun verifyStateChecksGroundedEvidenceAndRejectsContradictionsOrRevocation() = runBlocking {
        val contact = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.READ_PHONE_STATUS, ContactCapability.TOGGLE_MOBILE_DATA)
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, mobileDataEnabled = true))

        val cfg = vault.getSkillConfig()
        val auth = PermissionPolicy.authorize(
            contactCapabilities = contact.capabilities,
            globalCapabilities = cfg.enabledCapabilities(),
            isDeviceLocked = false
        )

        // Valid status + verify
        val statusAndVerifyPlan = ActionPlan(
            requestId = "r2",
            summary = "Status and verify",
            steps = listOf(
                ActionStep(0, ActionType.GET_STATUS_SNAPSHOT, "Read status"),
                ActionStep(1, ActionType.VERIFY_STATE, "Confirm status")
            ),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        val okRes = executor.executePlan(
            plan = statusAndVerifyPlan,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions
        )
        assertTrue(okRes is ExecutionResult.Success)
        assertEquals(2, (okRes as ExecutionResult.Success).stepsCompleted)

        // Contradictory hardware state causes VERIFY_STATE to fail rather than fabricate success
        mobileDataHw = false
        driver.mobileDataTileChecked = false
        val contradictedVerify = ActionPlan(
            requestId = "r-contradict",
            summary = "Mobile data ON and verify",
            steps = listOf(
                ActionStep(0, ActionType.TOGGLE_MOBILE_DATA, "Data ON", desiredState = DesiredToggleState.ON),
                ActionStep(1, ActionType.VERIFY_STATE, "Confirm data ON")
            ),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        // Step 0 fails post-condition first unless mobileDataHw transitions during tap, so test mismatch on step 1:
        driver.onTap = { label ->
            if (label.contains("Mobile Data")) {
                mobileDataHw = true
            }
        }
        // Flip hardware back to false just before VERIFY_STATE reads it
        var verifyChecks = 0
        val resMismatch = executor.executePlan(
            plan = contradictedVerify,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            liveAuthorizer = { locked ->
                verifyChecks++
                if (verifyChecks >= 4) mobileDataHw = false
                PermissionPolicy.authorize(contact.capabilities, cfg.enabledCapabilities(), locked)
            }
        )
        assertTrue(resMismatch is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.POST_CONDITION_FAILED, (resMismatch as ExecutionResult.Stopped).error.code)

        // Revoking permission before VERIFY_STATE runs aborts cleanly
        var stepCheckCount = 0
        val resRevokeVerify = executor.executePlan(
            plan = statusAndVerifyPlan,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            liveAuthorizer = { locked ->
                stepCheckCount++
                if (stepCheckCount >= 3) {
                    vault.saveContact(contact.copy(capabilities = emptySet()), null)
                }
                vault.resolveLiveAuthorization("c1", locked)?.authorization
            }
        )
        assertTrue(resRevokeVerify is ExecutionResult.Stopped)
        assertEquals(1, (resRevokeVerify as ExecutionResult.Stopped).stepsCompleted)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, resRevokeVerify.error.code)
        assertEquals(0, driver.backActionCount)
    }

    @Test
    fun midStepRevocationInCallAndNavigationHaltsBeforeTapAndIssuesZeroBackActions() = runBlocking {
        val contact = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.INITIATE_CALLS, ContactCapability.NAVIGATE_APPLICATIONS)
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(callingAndNavigationEnabled = true))

        val snap = vault.loadGateSnapshot()
        val auth = PermissionPolicy.authorize(
            contactCapabilities = contact.capabilities,
            globalCapabilities = snap.config.enabledCapabilities(),
            isDeviceLocked = false
        )

        // 1. Revoke right when search enters text (before Call tap runs!) -> Call tap NEVER executes & backActionCount == 0
        driver.onSetText = {
            runBlocking {
                vault.saveContact(contact.copy(capabilities = emptySet()), null)
            }
        }
        val callPlan = ActionPlan(
            requestId = "r-call",
            summary = "Call Mom",
            steps = listOf(ActionStep(0, ActionType.CALL_CONTACT, "Call Mom", targetQuery = "Mom")),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        val callRes = executor.executePlan(
            plan = callPlan,
            sourceType = TriggerSourceType.NOTIFICATION_SMS,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision
        )
        assertTrue(callRes is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (callRes as ExecutionResult.Stopped).error.code)
        assertTrue(driver.taps.none { it.contains("Calling") })
        assertEquals(0, driver.backActionCount)

        // 2. Restore permission & test revocation inside NAVIGATE_PHONE loop during decider -> tap never runs & backActionCount == 0
        driver.onSetText = null
        driver.taps.clear()
        driver.globalActions.clear()
        vault.saveContact(contact, null)
        val rev2 = vault.policyRevision.value

        val navPlan = ActionPlan(
            requestId = "r-nav",
            summary = "Navigate Settings",
            steps = listOf(ActionStep(0, ActionType.NAVIGATE_PHONE, "Navigate", targetQuery = "Next")),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        val navRes = executor.executePlan(
            plan = navPlan,
            sourceType = TriggerSourceType.NOTIFICATION_SMS,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = rev2,
            navStepDecider = { _, _, _, _ ->
                // Simulate global SkillConfig disabling navigation while LLM was choosing step
                vault.updateSkillConfig { it.copy(callingAndNavigationEnabled = false) }
                Result.success(NavStepDecision(op = NavOp.TAP, id = 1))
            }
        )
        assertTrue(navRes is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (navRes as ExecutionResult.Stopped).error.code)
        assertTrue(driver.taps.isEmpty())
        assertEquals(0, driver.backActionCount)
    }

    @Test
    fun codewordChangePolicyRevisionChangeAndLockScreenTransitionBlockExecutionImmediately() = runBlocking {
        val contact = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.READ_PHONE_STATUS, ContactCapability.TOGGLE_MOBILE_DATA)
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, mobileDataEnabled = true))

        val revInitial = vault.policyRevision.value
        val twoStep = ActionPlan(
            requestId = "r-lock",
            summary = "Status then data",
            steps = listOf(
                ActionStep(0, ActionType.GET_STATUS_SNAPSHOT, "Read status"),
                ActionStep(1, ActionType.TOGGLE_MOBILE_DATA, "Data ON", desiredState = DesiredToggleState.ON)
            ),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        val auth = PermissionPolicy.authorize(contact.capabilities, vault.getSkillConfig().enabledCapabilities(), false)

        // Baseline unlocked run succeeds with matching live revision & real hardware flip
        mobileDataHw = false
        driver.mobileDataTileChecked = false
        driver.onTap = { label -> if (label.contains("Mobile Data")) mobileDataHw = true }
        val resCodeWord = executor.executePlan(
            plan = twoStep,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            expectedCodeWordHash = null,
            expectedPolicyRevision = revInitial
        )
        assertTrue(resCodeWord is ExecutionResult.Success)

        // Codeword change between step 0 and step 1 (null -> "lotus") halts execution via vault.resolveLiveAuthorization
        var hookCount = 0
        val resNewCodeWord = executor.executePlan(
            plan = ActionPlan(
                requestId = "r-cw",
                summary = "Two status",
                steps = listOf(
                    ActionStep(0, ActionType.GET_STATUS_SNAPSHOT, "S1"),
                    ActionStep(1, ActionType.GET_STATUS_SNAPSHOT, "S2")
                ),
                plannedBy = PlannerSource.DETERMINISTIC_MOCK,
                confidence = 0.99f
            ),
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            liveAuthorizer = { locked ->
                hookCount++
                if (hookCount == 3) {
                    vault.saveContact(contact.copy(hasCodeWord = true), plainCodeWord = "lotus")
                }
                vault.resolveLiveAuthorization("c1", locked, expectedCodeWordHash = null)?.authorization
            }
        )
        assertTrue(resNewCodeWord is ExecutionResult.Stopped)
        assertEquals(1, (resNewCodeWord as ExecutionResult.Stopped).stepsCompleted)

        // Lock screen engages between step 0 and step 1 -> step 1 (TOGGLE_MOBILE_DATA) blocked with PHONE_LOCKED_BLOCKED & zero BACK
        vault.saveContact(contact.copy(hasCodeWord = true, capabilities = contact.capabilities + ContactCapability.EMERGENCY_ACCESS), plainCodeWord = "lotus")
        vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, mobileDataEnabled = true, emergencyAccessEnabled = true))
        val hash = Sha256Verifier.hashString("lotus")
        val rev3 = vault.policyRevision.value
        deviceLocked = false
        mobileDataHw = false
        driver.mobileDataTileChecked = false
        var lockSwitchCount = 0
        val resLocked = executor.executePlan(
            plan = twoStep,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            liveAuthorizer = { locked ->
                lockSwitchCount++
                if (lockSwitchCount == 2) {
                    // Simulate keyguard engaging right after Step 0 completes before Step 1
                    deviceLocked = true
                }
                vault.resolveLiveAuthorization(
                    contactId = "c1",
                    isDeviceLocked = locked,
                    emergencyCodeWordVerified = true,
                    expectedCodeWordHash = hash,
                    expectedPolicyRevision = rev3
                )?.authorization
            }
        )
        assertTrue(resLocked is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.PHONE_LOCKED_BLOCKED, (resLocked as ExecutionResult.Stopped).error.code)
        assertEquals(0, driver.backActionCount)
    }

    @Test
    fun abortRemainsPermittedBridgeRevocationSkipsBackAndOpenAppVerifyRejectsStaleScreen() = runBlocking {
        val contact = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.OPEN_APPLICATIONS, ContactCapability.TOGGLE_MOBILE_DATA)
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(callingAndNavigationEnabled = true, mobileDataEnabled = true))

        // 1. ABORT executes cleanly even with empty capabilities
        val abortRes = executor.executePlan(
            plan = ActionPlan(
                requestId = "r-abort",
                summary = "Abort",
                steps = listOf(ActionStep(0, ActionType.ABORT, "Abort safely")),
                plannedBy = PlannerSource.DETERMINISTIC_MOCK,
                confidence = 0.99f
            ),
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = setOf(ActionType.ABORT)
        )
        assertTrue(abortRes is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (abortRes as ExecutionResult.Stopped).error.code)

        // 2. AegiraAccessibilityBridge.requestRevocationStop() after navigating into app halts remaining steps and issues ZERO BACK
        driver.globalActions.clear()
        val twoAppSteps = ActionPlan(
            requestId = "r-rev-bridge",
            summary = "Open settings twice",
            steps = listOf(
                ActionStep(0, ActionType.OPEN_APP, "Open Settings", targetQuery = "settings"),
                ActionStep(1, ActionType.TOGGLE_MOBILE_DATA, "Data ON", desiredState = DesiredToggleState.ON)
            ),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        val auth = PermissionPolicy.authorize(contact.capabilities, vault.getSkillConfig().enabledCapabilities(), false)
        var triggerStop = 0
        val resRevBridge = executor.executePlan(
            plan = twoAppSteps,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            liveAuthorizer = { locked ->
                triggerStop++
                if (triggerStop == 3) {
                    AegiraAccessibilityBridge.requestRevocationStop()
                }
                vault.resolveLiveAuthorization("c1", locked)?.authorization
            }
        )
        assertTrue(resRevBridge is ExecutionResult.Stopped)
        assertEquals(1, (resRevBridge as ExecutionResult.Stopped).stepsCompleted)
        assertEquals(0, driver.backActionCount)
        AegiraAccessibilityBridge.clearEmergencyStop()

        // 3. Stale window mismatch causes OPEN_APP + VERIFY_STATE to fail with POST_CONDITION_FAILED
        driver.activePkg = "com.android.launcher"
        val openAndVerifyWrongPkg = ActionPlan(
            requestId = "r-open-stale",
            summary = "Open settings verify",
            steps = listOf(
                ActionStep(0, ActionType.OPEN_APP, "Open Settings", targetQuery = "settings", expectedPackage = "com.android.settings"),
                ActionStep(1, ActionType.VERIFY_STATE, "Verify Settings foreground")
            ),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        // Launcher starts app -> FakeAccessibilityDriver sets pkg to dialer unless action is Dial -> simulate wrong activePkg staying launcher on step 1
        driver.globalActions.clear()
        val resWrongPkg = executor.executePlan(
            plan = openAndVerifyWrongPkg,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c1",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions
        )
        assertTrue(resWrongPkg is ExecutionResult.Stopped)
        assertEquals(AegiraErrorCode.POST_CONDITION_FAILED, (resWrongPkg as ExecutionResult.Stopped).error.code)
    }

    @Test
    fun executePlanNeverClearsActiveOrNewerEmergencyStop() = runBlocking {
        val contact = TrustedContact(
            id = "c-stop",
            contactLookupKey = "k-stop",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT)
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(flashlightEnabled = true))
        val snap = vault.loadGateSnapshot()
        val auth = PermissionPolicy.authorize(contact.capabilities, snap.config.enabledCapabilities(), false)

        val torchPlan = ActionPlan(
            requestId = "r-torch-stop",
            summary = "Turn on flashlight",
            steps = listOf(ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Torch ON", desiredState = DesiredToggleState.ON)),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )

        // 1. Active Emergency STOP before executePlan must NEVER be cleared by executePlan
        torch.state = false
        torch.calls.clear()
        val entryEpoch = AegiraAccessibilityBridge.currentStopEpoch()
        AegiraAccessibilityBridge.requestEmergencyStop(invokeCallback = false)
        val resActiveStop = executor.executePlan(
            plan = torchPlan,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c-stop",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            expectedStopEpoch = entryEpoch
        )
        assertTrue(resActiveStop is ExecutionResult.Stopped)
        assertEquals(0, (resActiveStop as ExecutionResult.Stopped).stepsCompleted)
        assertEquals(AegiraErrorCode.USER_EMERGENCY_STOP, resActiveStop.error.code)
        assertTrue("Emergency stop flag must stay set", AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertTrue("No side-effect calls may occur", torch.calls.isEmpty())

        // 2. Stale expectedStopEpoch even after latch reset in another harness fails closed cleanly
        AegiraAccessibilityBridge.clearEmergencyStop()
        val resEpochMismatch = executor.executePlan(
            plan = torchPlan,
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            contactId = "c-stop",
            contactLabel = "Mom",
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            expectedStopEpoch = entryEpoch // superseded by newer stopEpoch
        )
        assertTrue(resEpochMismatch is ExecutionResult.Stopped)
        assertEquals(0, (resEpochMismatch as ExecutionResult.Stopped).stepsCompleted)
        assertEquals(AegiraErrorCode.USER_EMERGENCY_STOP, resEpochMismatch.error.code)
        assertTrue(torch.calls.isEmpty())
    }

    @Test
    fun sendMessageStepEnforcesLiveAuthSelfInvariantAndFailClosedDispatcher() = runBlocking {
        val contact = TrustedContact(
            id = "c-msg",
            contactLookupKey = "k-msg",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = true,
            capabilities = setOf(ContactCapability.SEND_MESSAGES, ContactCapability.EMERGENCY_ACCESS),
            allowSmsFallback = true
        )
        vault.saveContact(contact, plainCodeWord = "lotus")
        vault.saveSkillConfig(SkillConfig(messagingEnabled = true, emergencyAccessEnabled = true))
        val snap = vault.loadGateSnapshot()
        val auth = PermissionPolicy.authorize(
            contactCapabilities = contact.capabilities,
            globalCapabilities = snap.config.enabledCapabilities(),
            isDeviceLocked = false,
            emergencyCodeWordVerified = true,
            contactAllowSmsFallback = contact.allowSmsFallback
        )
        val selfStep = ActionStep(
            index = 0,
            type = ActionType.SEND_MESSAGE,
            label = "Message Mom",
            targetQuery = "SELF",
            recipientType = org.aegira.core.model.MessageRecipientType.SELF_REQUESTER,
            messageBody = "hi"
        )
        val selfPlan = ActionPlan(
            requestId = "r-msg-self",
            summary = "Message Mom",
            steps = listOf(selfStep),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )

        // 1. Fail closed if no outboundMessageSender callback is supplied
        val missingDispatcherRes = executor.executePlan(
            plan = selfPlan,
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            contactId = contact.id,
            contactLabel = contact.displayName,
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            outboundMessageSender = null
        )
        assertTrue(missingDispatcherRes is ExecutionResult.Stopped)

        // 2. Spoofed SELF_REQUESTER with targetQuery="Alice" fails before outboundMessageSender runs
        var senderInvoked = 0
        val spoofedPlan = selfPlan.copy(
            steps = listOf(selfStep.copy(targetQuery = "Alice"))
        )
        val spoofedRes = executor.executePlan(
            plan = spoofedPlan,
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            contactId = contact.id,
            contactLabel = contact.displayName,
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            outboundMessageSender = {
                senderInvoked++
                null
            }
        )
        assertTrue(spoofedRes is ExecutionResult.Stopped)
        assertEquals(0, senderInvoked)

        // 3. Valid SELF_REQUESTER executes once live auth succeeds (with expectedCodeWordHash)
        val lotusHash = Sha256Verifier.hashString("lotus")
        deviceLocked = true
        val lockedRes = executor.executePlan(
            plan = selfPlan,
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            contactId = contact.id,
            contactLabel = contact.displayName,
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            liveAuthorizer = { locked ->
                vault.resolveLiveAuthorization(
                    contactId = contact.id,
                    isDeviceLocked = locked,
                    emergencyCodeWordVerified = true,
                    expectedCodeWordHash = lotusHash
                )?.authorization
            },
            outboundMessageSender = {
                senderInvoked++
                null
            }
        )
        assertTrue(lockedRes is ExecutionResult.Success)
        assertEquals(1, senderInvoked)

        // 4. Locked without emergency codeword verification MUST fail closed
        val lockedNoCodeRes = executor.executePlan(
            plan = selfPlan,
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            contactId = contact.id,
            contactLabel = contact.displayName,
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            liveAuthorizer = { locked ->
                vault.resolveLiveAuthorization(
                    contactId = contact.id,
                    isDeviceLocked = locked,
                    emergencyCodeWordVerified = false,
                    expectedCodeWordHash = lotusHash
                )?.authorization
            },
            outboundMessageSender = {
                senderInvoked++
                null
            }
        )
        assertTrue(lockedNoCodeRes is ExecutionResult.Stopped)
        assertEquals(1, senderInvoked)
    }

    @Test
    fun sendMessageEnforces240CharLimitAtExecutorBoundary() = runBlocking {
        val contact = TrustedContact(
            id = "c-len",
            contactLookupKey = "k-len",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )
        vault.saveContact(contact, null)
        vault.saveSkillConfig(SkillConfig(messagingEnabled = true))
        val snap = vault.loadGateSnapshot()
        val auth = PermissionPolicy.authorize(contact.capabilities, snap.config.enabledCapabilities(), false)
        var invoked = 0

        val ok240 = ActionPlan(
            requestId = "r-240",
            summary = "Msg 240",
            steps = listOf(
                ActionStep(
                    0,
                    ActionType.SEND_MESSAGE,
                    "Msg 240",
                    targetQuery = "SELF",
                    recipientType = org.aegira.core.model.MessageRecipientType.SELF_REQUESTER,
                    messageBody = "a".repeat(240)
                )
            ),
            plannedBy = PlannerSource.DETERMINISTIC_MOCK,
            confidence = 0.99f
        )
        val okRes = executor.executePlan(
            plan = ok240,
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            contactId = contact.id,
            contactLabel = contact.displayName,
            initialAllowedActions = auth.allowedActions,
            expectedPolicyRevision = snap.policyRevision,
            outboundMessageSender = { invoked++; null }
        )
        assertTrue(okRes is ExecutionResult.Success)
        assertEquals(1, invoked)

        for (badLen in listOf(241, 280)) {
            val badPlan = ActionPlan(
                requestId = "r-$badLen",
                summary = "Msg $badLen",
                steps = listOf(
                    ActionStep(
                        0,
                        ActionType.SEND_MESSAGE,
                        "Msg $badLen",
                        targetQuery = "SELF",
                        recipientType = org.aegira.core.model.MessageRecipientType.SELF_REQUESTER,
                        messageBody = "b".repeat(badLen)
                    )
                ),
                plannedBy = PlannerSource.DETERMINISTIC_MOCK,
                confidence = 0.99f
            )
            val badRes = executor.executePlan(
                plan = badPlan,
                sourceType = TriggerSourceType.NOTIFICATION_CHAT,
                contactId = contact.id,
                contactLabel = contact.displayName,
                initialAllowedActions = auth.allowedActions,
                expectedPolicyRevision = snap.policyRevision,
                outboundMessageSender = { invoked++; null }
            )
            assertTrue("Executor MUST block body len=$badLen", badRes is ExecutionResult.Stopped)
            assertEquals("outboundMessageSender must not be invoked for len=$badLen", 1, invoked)
        }
    }
}

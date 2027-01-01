package org.aegira.app

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.ActionStep
import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.DesiredToggleState
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.NormalizedBox
import org.aegira.core.model.PlannerSource
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.KeystoreBackingLevel
import org.aegira.core.security.KeystoreCipher
import org.aegira.core.security.KeystoreSecurityStatus
import org.aegira.core.security.Sha256Verifier
import org.aegira.layer1.gate.DeterministicResponder
import org.aegira.layer1.gate.GateDecision
import org.aegira.layer1.gate.Layer1GateProcessor
import org.aegira.layer1.gate.TriggerEventBus
import org.aegira.layer2.brain.LocalPlannerEngine
import org.aegira.layer2.brain.PlanValidationException
import org.aegira.layer3.executor.AccessibilityActionDriver
import org.aegira.layer3.executor.AegiraAccessibilityBridge
import org.aegira.layer3.executor.CompactScreenSnapshot
import org.aegira.layer3.executor.FoundUiNode
import org.aegira.layer3.executor.TorchController
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.annotation.Config
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

private class AppTestCipher(
    var fakeStatus: KeystoreSecurityStatus = KeystoreCipher.softwareStatus()
) : KeystoreCipher("app_test") {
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

    override fun inspectKeySecurity(): KeystoreSecurityStatus = fakeStatus
}

private class AppFakeDriver(
    var mobileDataChecked: Boolean? = false,
    var contactMatch: Boolean = true
) : AccessibilityActionDriver {
    val taps = mutableListOf<String>()
    val swipes = mutableListOf<String>()
    val globalActions = mutableListOf<Int>()
    var onTap: ((String) -> Unit)? = null
    var onFirstStepTapReached: (() -> Unit)? = null

    override fun currentPackageName(): String? = "com.android.launcher"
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
        if (taps.size == 1) onFirstStepTapReached?.invoke()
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
        swipes += stepLabel
        return true
    }

    override fun findMatchingTileNode(keywords: List<String>): FoundUiNode? =
        if (keywords.any { it.contains("mobile data") || it.contains("data network") }) {
            FoundUiNode("Mobile Data", "", "", Rect(50, 50, 250, 150), mobileDataChecked, "com.android.systemui")
        } else null

    override fun findMatchingUiNode(keywords: List<String>): FoundUiNode? = null
    override fun findContactResultNode(query: String): FoundUiNode? =
        if (contactMatch) FoundUiNode(query, "", "", Rect(100, 300, 300, 400), null, "com.android.dialer") else null
    override fun setEditableText(text: String): Boolean = true
    override fun serializeCompactScreen(): CompactScreenSnapshot? = null
    override fun setNavNodeText(rect: Rect, text: String): Boolean = true
    override fun startActivityIntent(intent: Intent): Boolean = true
}

private class AppFakeTorch(ctx: Context) : TorchController(ctx) {
    var torchOn: Boolean = false
    override fun readTorchState(): Boolean = torchOn
    override fun setTorch(desiredOn: Boolean): Boolean {
        torchOn = desiredOn
        return true
    }
    override fun toggle(): Boolean {
        torchOn = !torchOn
        return true
    }
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35])
class AegiraRuntimePolicyAndRevocationTest {

    private lateinit var ctx: Context
    private lateinit var db: AegiraDatabase
    private lateinit var driver: AppFakeDriver
    private lateinit var torch: AppFakeTorch
    private lateinit var cipher: AppTestCipher

    private var remoteShouldSucceed = true
    private var deviceLocked = false
    private var mobileDataHw: Boolean? = false
    private val sentRemote = mutableListOf<String>()
    private val sentSms = mutableListOf<Pair<String, String>>()
    private val createdRuntimes = mutableListOf<AegiraRuntime>()

    @Before
    fun setUp() {
        ctx = ApplicationProvider.getApplicationContext()
        // Stop AegiraApplication's background listener so it does not consume TriggerEventBus events
        // meant for the isolated in-memory test AegiraRuntime instances.
        (ctx as? AegiraApplication)?.runtime?.stopListening()
        db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        driver = AppFakeDriver()
        torch = AppFakeTorch(ctx)
        cipher = AppTestCipher()
        remoteShouldSucceed = true
        deviceLocked = false
        mobileDataHw = false
        sentRemote.clear()
        sentSms.clear()
        TriggerEventBus.clearAllReplyHandles()
        AegiraAccessibilityBridge.clearEmergencyStop()
    }

    @After
    fun tearDown() {
        createdRuntimes.forEach { it.shutdown() }
        createdRuntimes.clear()
        AegiraAccessibilityBridge.clearEmergencyStop()
        TriggerEventBus.clearAllReplyHandles()
        db.close()
    }

    private fun buildRuntime(
        customPlanner: LocalPlannerEngine? = null,
        onBeforePreLaunchAuthHook: (suspend () -> Unit)? = null,
        onBeforeTaskRegistrationHook: (suspend () -> Unit)? = null,
        onTaskRegisteredHook: (suspend () -> Unit)? = null
    ): AegiraRuntime {
        val responder = DeterministicResponder(
            context = ctx,
            remoteInputDispatcher = { _, body ->
                if (remoteShouldSucceed) {
                    sentRemote += body
                    true
                } else false
            },
            smsDispatcher = { num, body ->
                sentSms += num to body
                true
            }
        )
        return AegiraRuntime(
            context = ctx,
            database = db,
            keystoreCipher = cipher,
            responder = responder,
            torchController = torch,
            isLockedProvider = { deviceLocked },
            mobileDataStateProvider = { mobileDataHw },
            driverProvider = { driver },
            plannerProvider = if (customPlanner != null) { _, _ -> customPlanner } else null,
            defaultDispatcher = Dispatchers.Default,
            onBeforePreLaunchAuthHook = onBeforePreLaunchAuthHook,
            onBeforeTaskRegistrationHook = onBeforeTaskRegistrationHook,
            onTaskRegisteredHook = onTaskRegisteredHook
        ).also { createdRuntimes += it }
    }

    private fun dummyAction(): Notification.Action {
        val pi = PendingIntent.getActivity(ctx, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val ri = android.app.RemoteInput.Builder("reply").setLabel("Reply").build()
        return Notification.Action.Builder(null, "Reply", pi).addRemoteInput(ri).build()
    }

    private fun emitChat(
        id: String,
        text: String,
        token: String? = "tok-$id",
        sourceType: TriggerSourceType = TriggerSourceType.NOTIFICATION_CHAT,
        withRemoteInput: Boolean = token != null,
        addr: String? = "+919876543210"
    ): RawTriggerEvent {
        val evt = RawTriggerEvent(
            eventId = id,
            packageName = if (sourceType == TriggerSourceType.NOTIFICATION_SMS) "com.google.android.apps.messaging" else "com.whatsapp",
            sourceType = sourceType,
            senderDisplay = "Mom",
            senderAddress = addr,
            messageText = text,
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = if (withRemoteInput) token else null
        )
        if (withRemoteInput && token != null) {
            TriggerEventBus.emit(evt, dummyAction())
        }
        return evt
    }

    @Test
    fun replyAndStatusLocationMatrixEnforcesStrictCapabilitiesAndFallbackRules() = runBlocking {
        val runtime = buildRuntime()

        // 1. Status-only permission + remoteInput -> status sent, NO GPS/Location text
        val cStatusOnly = TrustedContact(
            id = "mom",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.READ_PHONE_STATUS, ContactCapability.SEND_MESSAGES),
            allowSmsFallback = false
        )
        runtime.vault.saveContact(cStatusOnly, null)
        runtime.vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, messagingEnabled = true))

        runtime.processEvent(emitChat("e1", "Hey AEGIRA status"), bypassIdleCheck = true)
        assertEquals(1, sentRemote.size)
        assertTrue(sentRemote.last().contains("Battery"))
        assertFalse(sentRemote.last().contains("Location", ignoreCase = true))
        assertEquals(0, sentSms.size)

        // 2. Location-only permission -> location sent, NO Battery/Screen/Ringer status
        sentRemote.clear()
        val cLocOnly = cStatusOnly.copy(capabilities = setOf(ContactCapability.SHARE_LOCATION, ContactCapability.SEND_MESSAGES))
        runtime.vault.saveContact(cLocOnly, null)
        runtime.processEvent(emitChat("e2", "Hey AEGIRA where are you"), bypassIdleCheck = true)
        assertEquals(1, sentRemote.size)
        assertTrue(sentRemote.last().contains("location", ignoreCase = true))
        assertFalse(sentRemote.last().contains("Battery", ignoreCase = true))
        assertFalse(sentRemote.last().contains("Screen", ignoreCase = true))

        // 3. Both permissions enabled, user asks ONLY status -> location omitted; asks BOTH -> both included
        sentRemote.clear()
        val cBoth = cStatusOnly.copy(
            capabilities = setOf(
                ContactCapability.READ_PHONE_STATUS,
                ContactCapability.SHARE_LOCATION,
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.SEND_MESSAGES
            )
        )
        runtime.vault.saveContact(cBoth, null)
        runtime.vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, flashlightEnabled = true, messagingEnabled = true))

        runtime.processEvent(emitChat("e3", "Hey AEGIRA status"), bypassIdleCheck = true)
        assertEquals(1, sentRemote.size)
        assertTrue(sentRemote.last().contains("Battery"))
        assertFalse(sentRemote.last().contains("Location", ignoreCase = true))

        sentRemote.clear()
        runtime.processEvent(emitChat("e4", "Hey AEGIRA status and where are you"), bypassIdleCheck = true)
        assertEquals(1, sentRemote.size)
        assertTrue(sentRemote.last().contains("Battery"))
        assertTrue(sentRemote.last().contains("Location", ignoreCase = true))

        // 4. Neither status/location (flashlight only + SEND_MESSAGES) -> zero status/location reply
        sentRemote.clear()
        runtime.processEvent(emitChat("e5", "Hey AEGIRA turn on flashlight"), bypassIdleCheck = true)
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)

        // 5. SEND_MESSAGES denied -> withheld (fresh runtime instance keeps ReplayAndRateLimiter window clean)
        val runtimeB = buildRuntime()
        runtimeB.vault.saveContact(cBoth.copy(capabilities = setOf(ContactCapability.READ_PHONE_STATUS), allowSmsFallback = true), null)
        runtimeB.processEvent(emitChat("e6", "Hey AEGIRA status", withRemoteInput = false), bypassIdleCheck = true)
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)

        // 6. Global messagingEnabled = false -> withheld even with SEND_MESSAGES + allowSmsFallback = true
        runtimeB.vault.saveContact(cBoth.copy(allowSmsFallback = true), null)
        runtimeB.vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, messagingEnabled = false))
        runtimeB.processEvent(emitChat("e7", "Hey AEGIRA status"), bypassIdleCheck = true)
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)

        // 7. Missing RemoteInput OR failed RemoteInput with allowSmsFallback = false -> NO SMS fallback
        runtimeB.vault.saveContact(cBoth.copy(allowSmsFallback = false), null)
        runtimeB.vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, messagingEnabled = true))
        runtimeB.processEvent(emitChat("e8", "Hey AEGIRA status", withRemoteInput = false), bypassIdleCheck = true)
        assertEquals(0, sentSms.size)

        remoteShouldSucceed = false
        runtimeB.processEvent(emitChat("e9", "Hey AEGIRA status"), bypassIdleCheck = true)
        assertEquals(0, sentSms.size)

        // 8. Missing RemoteInput on NOTIFICATION_SMS ALSO requires allowSmsFallback = true
        runtimeB.processEvent(
            emitChat("e9b", "Hey AEGIRA status", sourceType = TriggerSourceType.NOTIFICATION_SMS, withRemoteInput = false),
            bypassIdleCheck = true
        )
        assertEquals(0, sentSms.size)

        // 9. Fully authorized SMS fallback (SEND_MESSAGES + messagingEnabled + allowSmsFallback=true + verified sender) -> SMS sent cleanly
        val runtimeC = buildRuntime()
        runtimeC.vault.saveContact(cBoth.copy(allowSmsFallback = true), null)
        runtimeC.processEvent(emitChat("e10", "Hey AEGIRA status"), bypassIdleCheck = true)
        assertEquals(1, sentSms.size)
        assertEquals("+919876543210", sentSms.first().first)
        assertTrue(sentSms.first().second.contains("Battery"))

        // 10. Failure reply uses safeFailureReplyText ONLY — never status or location
        sentSms.clear()
        remoteShouldSucceed = true
        sentRemote.clear()
        val failContact = TrustedContact(
            id = "mom",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(
                ContactCapability.SEARCH_CONTACTS,
                ContactCapability.READ_PHONE_STATUS,
                ContactCapability.SHARE_LOCATION,
                ContactCapability.SEND_MESSAGES
            ),
            allowSmsFallback = true
        )
        runtimeC.vault.saveContact(failContact, null)
        runtimeC.vault.saveSkillConfig(SkillConfig(callingAndNavigationEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))
        driver.contactMatch = false // Causes TARGET_NOT_FOUND inside SEARCH_CONTACT
        runtimeC.processEvent(emitChat("e11", "Hey AEGIRA search contact Alice"), bypassIdleCheck = true)
        assertEquals(1, sentRemote.size)
        assertTrue(sentRemote.first().startsWith("AEGIRA: Stopped:"))
        assertFalse(sentRemote.first().contains("Battery", ignoreCase = true))
        assertFalse(sentRemote.first().contains("Location", ignoreCase = true))
    }

    @Test
    fun policyRevisionDriftAndMidExecutionRevocationStopTasksAndWithholdAllReplies() = runBlocking {
        val mom = TrustedContact(
            id = "mom",
            contactLookupKey = "k1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.READ_PHONE_STATUS, ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )

        // 1. Pre-execution policyRevision drift during superseding drain rejects Task 2 before planner runs
        val task1InPlanner = CompletableDeferred<Unit>()
        var task2PlannerCalls = 0
        lateinit var runtime1: AegiraRuntime
        var plannerInvocation = 0
        runtime1 = buildRuntime(
            customPlanner = object : LocalPlannerEngine {
                override val source = PlannerSource.DETERMINISTIC_MOCK
                override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                    plannerInvocation++
                    if (plannerInvocation == 1) {
                        try {
                            task1InPlanner.complete(Unit)
                            delay(10_000L)
                        } finally {
                            // Policy mutates before previousTask.job.cancelAndJoin() finishes -> Task 2 must fail closed!
                            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                                runtime1.vault.updateSkillConfig { it.copy(flashlightEnabled = false) }
                            }
                        }
                    } else {
                        task2PlannerCalls++
                    }
                    return Result.success(
                        ActionPlan(
                            requestId = envelope.requestId,
                            summary = "Flashlight",
                            steps = listOf(ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Flash ON", desiredState = DesiredToggleState.ON)),
                            plannedBy = source,
                            confidence = 0.99f
                        )
                    )
                }
                override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                    Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
                override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                    Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
                override fun wipeAndUnload() = Unit
            }
        )
        runtime1.vault.saveContact(mom, null)
        runtime1.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))

        val evt1 = emitChat("rev-t1", "Hey AEGIRA turn on flashlight")
        val job1 = runtime1.launchTrackedEvent(evt1, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { task1InPlanner.await() }

        val evt2 = emitChat("rev-t2", "Hey AEGIRA turn on flashlight")
        runtime1.processEvent(evt2, bypassIdleCheck = true)
        job1.join()
        assertEquals(0, task2PlannerCalls)
        assertFalse(torch.torchOn)
        assertFalse(TriggerEventBus.hasReplyHandle(evt2.replyTokenId))
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, runtime1.lastError.value?.code)
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)

        // 2. Revocation during active task triggers bridge stop, invalidates reply handle, cancels job, and sends ZERO replies
        val planningStarted = CompletableDeferred<Unit>()
        val releasePlanner = CompletableDeferred<Unit>()
        val twoStepPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.DETERMINISTIC_MOCK
            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                planningStarted.complete(Unit)
                releasePlanner.await()
                return Result.success(
                    ActionPlan(
                        requestId = envelope.requestId,
                        summary = "Flashlight then status",
                        steps = listOf(
                            ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Flash ON", desiredState = DesiredToggleState.ON),
                            ActionStep(1, ActionType.GET_STATUS_SNAPSHOT, "Read status")
                        ),
                        plannedBy = source,
                        confidence = 0.99f
                    )
                )
            }
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }

        val runtime2 = buildRuntime(twoStepPlanner)
        runtime2.vault.saveContact(mom, null)
        runtime2.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))

        val evtRev = emitChat("rev-2", "Hey AEGIRA turn on flashlight and status")
        val job2 = runtime2.launchTrackedEvent(evtRev, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { planningStarted.await() }
        assertTrue(TriggerEventBus.hasReplyHandle(evtRev.replyTokenId))

        // Revoke via global SkillConfig update while task is blocked in planner
        runtime2.vault.updateSkillConfig { it.copy(flashlightEnabled = false) }
        releasePlanner.complete(Unit)
        job2.join()
        delay(120L)

        assertFalse(torch.torchOn)
        assertFalse(TriggerEventBus.hasReplyHandle(evtRev.replyTokenId))
        assertTrue(AegiraAccessibilityBridge.revocationStopRequested.get())
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)

        // 3. Mid-execution contact revocation inside executor Step 0 stops Step 1 (status/reply) & triggers bridge stop
        AegiraAccessibilityBridge.clearEmergencyStop()
        torch.torchOn = false
        val runtime3 = buildRuntime(
            customPlanner = object : LocalPlannerEngine {
                override val source = PlannerSource.DETERMINISTIC_MOCK
                override suspend fun plan(envelope: CommandEnvelope) = Result.success(
                    ActionPlan(
                        requestId = envelope.requestId,
                        summary = "Mobile data then status",
                        steps = listOf(
                            ActionStep(0, ActionType.TOGGLE_MOBILE_DATA, "Data ON", desiredState = DesiredToggleState.ON),
                            ActionStep(1, ActionType.GET_STATUS_SNAPSHOT, "Read status")
                        ),
                        plannedBy = source,
                        confidence = 0.99f
                    )
                )
                override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                    Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
                override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                    Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
                override fun wipeAndUnload() = Unit
            }
        )
        val momData = mom.copy(capabilities = setOf(ContactCapability.TOGGLE_MOBILE_DATA, ContactCapability.READ_PHONE_STATUS, ContactCapability.SEND_MESSAGES))
        runtime3.vault.saveContact(momData, null)
        runtime3.vault.saveSkillConfig(SkillConfig(mobileDataEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))

        mobileDataHw = false
        driver.mobileDataChecked = false
        driver.onTap = { label ->
            if (label.contains("Mobile Data")) {
                mobileDataHw = true
                // Revoke contact capabilities right as Step 0 tap executes!
                runBlocking {
                    runtime3.vault.saveContact(momData.copy(capabilities = emptySet()), null)
                }
            }
        }
        val evtMid = emitChat("rev-mid", "Hey AEGIRA turn on mobile data and status")
        runtime3.processEvent(evtMid, bypassIdleCheck = true)
        delay(120L)
        assertFalse(TriggerEventBus.hasReplyHandle(evtMid.replyTokenId))
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)
        assertTrue(driver.globalActions.isEmpty())
        driver.onTap = null

        // 4. Coroutine cancellation / Emergency STOP sends ZERO accidental failure replies
        AegiraAccessibilityBridge.clearEmergencyStop()
        val cancelStarted = CompletableDeferred<Unit>()
        val cancellingPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.DETERMINISTIC_MOCK
            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                cancelStarted.complete(Unit)
                delay(10_000L)
                return Result.failure(PlanValidationException(org.aegira.core.model.AegiraErrors.modelParseFailed()))
            }
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        val runtime4 = buildRuntime(cancellingPlanner)
        runtime4.vault.saveContact(mom, null)
        runtime4.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))

        val evt4 = emitChat("rev-4", "Hey AEGIRA status")
        val job4 = runtime4.launchTrackedEvent(evt4, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { cancelStarted.await() }
        runtime4.forceCancelActiveTask()
        job4.join()
        assertFalse(TriggerEventBus.hasReplyHandle(evt4.replyTokenId))
        assertEquals(0, sentRemote.size)
        assertEquals(0, sentSms.size)
    }

    @Test
    fun diagnosticSmsKeystoreStatusAndUiLaunchReflectPersistedPolicy() = runBlocking {
        // Software-backed status -> hardware flag false + warning present
        val runtime = buildRuntime()
        assertEquals(KeystoreBackingLevel.SOFTWARE_BACKED, runtime.keystoreStatus.value.backingLevel)
        assertFalse(runtime.keystoreStatus.value.isVerifiedHardwareBacked)
        assertNotNull(runtime.keystoreStatus.value.warningMessage)

        // Update cipher backing to TEE -> refreshKeystoreStatus reports verified hardware backed & no warning
        cipher.fakeStatus = KeystoreCipher.classifySecurityLevel(android.security.keystore.KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
        runtime.refreshKeystoreStatus()
        assertEquals(KeystoreBackingLevel.HARDWARE_TRUSTED_ENVIRONMENT, runtime.keystoreStatus.value.backingLevel)
        assertTrue(runtime.keystoreStatus.value.isVerifiedHardwareBacked)
        assertNull(runtime.keystoreStatus.value.warningMessage)

        // Invalidated status -> keyInvalidated=true + warningMessage
        cipher.fakeStatus = KeystoreCipher.invalidatedStatus()
        runtime.refreshKeystoreStatus()
        assertTrue(runtime.keystoreStatus.value.keyInvalidated)
        assertNotNull(runtime.keystoreStatus.value.warningMessage)

        // Default new contact & skill config defaults
        val defaults = SkillConfig()
        assertFalse(defaults.messagingEnabled)
        assertFalse(defaults.emergencyAccessEnabled)
        val defaultContact = TrustedContact(id = "c-def", displayName = "Dad", phoneOrEmail = "+919999900001", hasCodeWord = false)
        assertTrue(defaultContact.capabilities.isEmpty())
        assertFalse(defaultContact.allowSmsFallback)

        // Diagnostic SMS requires saved active trusted contact and operates separately from automated messaging
        runtime.vault.saveContact(defaultContact, null)
        runtime.vault.saveSkillConfig(SkillConfig(messagingEnabled = false))
        val recipient = runtime.resolveDiagnosticSmsRecipient("Dad")
        assertNotNull(recipient)
        assertEquals("+919999900001", recipient!!.phoneOrEmail)
        runtime.sendTestStatusSmsToTrustedContact("Dad", confirmedContactId = recipient.id)
        assertEquals(1, sentSms.size)
        assertTrue(sentSms.first().second.contains("Battery"))
        assertTrue(sentSms.first().second.contains("Location"))

        // Mismatched confirmedContactId fails safely
        sentSms.clear()
        runtime.sendTestStatusSmsToTrustedContact("Dad", confirmedContactId = "wrong-id")
        assertEquals(0, sentSms.size)
        assertEquals(AegiraErrorCode.UNTRUSTED_SENDER, runtime.lastError.value?.code)

        // Email-only contact is rejected before carrier SMS dispatch
        val emailOnly = TrustedContact(id = "c-mail", displayName = "Bob", phoneOrEmail = "bob@example.com", hasCodeWord = true)
        runtime.vault.saveContact(emailOnly, "secret12")
        runtime.sendTestStatusSmsToTrustedContact("Bob", confirmedContactId = emailOnly.id)
        assertEquals(0, sentSms.size)
        assertEquals(AegiraErrorCode.PERMISSION_MISSING, runtime.lastError.value?.code)

        // MainActivity renders cleanly on Robolectric without runtime crashes
        val actController = Robolectric.buildActivity(MainActivity::class.java).setup()
        assertNotNull(actController.get())
        actController.pause().stop().destroy()
        Unit
    }

    @Test
    fun concurrentTasksSerializeWithoutOverlapAndPreserveStopLatch() = runBlocking {
        val firstEntered = CompletableDeferred<Unit>()
        val overlapDetected = java.util.concurrent.atomic.AtomicBoolean(false)
        val runningPlanners = java.util.concurrent.atomic.AtomicInteger(0)

        val slowThenFastPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.DETERMINISTIC_MOCK

            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                val nowRunning = runningPlanners.incrementAndGet()
                if (nowRunning > 1) {
                    overlapDetected.set(true)
                }
                return try {
                    if (firstEntered.complete(Unit)) {
                        delay(10_000L)
                        Result.success(
                            ActionPlan(
                                requestId = envelope.requestId,
                                summary = "Toggle flashlight",
                                steps = listOf(
                                    ActionStep(
                                        index = 0,
                                        type = ActionType.TOGGLE_FLASHLIGHT,
                                        label = "Flashlight on",
                                        desiredState = DesiredToggleState.ON
                                    )
                                ),
                                plannedBy = source,
                                confidence = 0.99f
                            )
                        )
                    } else {
                        Result.success(
                            ActionPlan(
                                requestId = envelope.requestId,
                                summary = "Get status",
                                steps = listOf(
                                    ActionStep(
                                        index = 0,
                                        type = ActionType.GET_STATUS_SNAPSHOT,
                                        label = "Read status"
                                    )
                                ),
                                plannedBy = source,
                                confidence = 0.99f
                            )
                        )
                    }
                } finally {
                    runningPlanners.decrementAndGet()
                }
            }

            override suspend fun decideNextNavStep(
                goal: String,
                packageName: String,
                compactScreen: String,
                stepIndex: Int
            ) = Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))

            override suspend fun suggestAnchorBox(
                screenshotFile: File,
                targetRole: org.aegira.core.model.AnchorRole
            ) = Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))

            override fun wipeAndUnload() = Unit
        }

        val runtime = buildRuntime(slowThenFastPlanner)
        val mom = TrustedContact(
            id = "mom-conc",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.READ_PHONE_STATUS,
                ContactCapability.SEND_MESSAGES
            )
        )
        runtime.vault.saveContact(mom, null)
        runtime.vault.saveSkillConfig(
            SkillConfig(
                flashlightEnabled = true,
                statusAndLocationEnabled = true,
                messagingEnabled = true
            )
        )

        val evt1 = emitChat("conc-1", "Hey AEGIRA flashlight on")
        val evt2 = emitChat("conc-2", "Hey AEGIRA status")

        val job1 = runtime.launchTrackedEvent(evt1, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { firstEntered.await() }
        val job2 = runtime.launchTrackedEvent(evt2, bypassIdleCheck = true)

        job1.join()
        job2.join()

        assertFalse("Tasks must never execute concurrently after supersession", overlapDetected.get())
        assertFalse(torch.torchOn)
        assertFalse(TriggerEventBus.hasReplyHandle(evt1.replyTokenId))
        assertEquals(1, sentRemote.size)
        assertTrue(sentRemote.single().contains("Battery"))
    }

    @Test
    fun emergencyStopBeforeBetweenAndAfterRegistrationCannotBeClearedOrBypassed() = runBlocking {
        val mom = TrustedContact(
            id = "mom-h01",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SEND_MESSAGES)
        )

        // Case 1 & 2: Emergency STOP immediately BEFORE task registration and BETWEEN preLaunchAuth & registration
        val preRegReached = CompletableDeferred<Unit>()
        val allowPreRegContinue = CompletableDeferred<Unit>()
        val plannerCalledPre = java.util.concurrent.atomic.AtomicInteger(0)
        val countingPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.DETERMINISTIC_MOCK
            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                plannerCalledPre.incrementAndGet()
                return Result.success(
                    ActionPlan(
                        requestId = envelope.requestId,
                        summary = "Torch ON",
                        steps = listOf(ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Torch ON", desiredState = DesiredToggleState.ON)),
                        plannedBy = source,
                        confidence = 0.99f
                    )
                )
            }
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        val runtimeBeforeReg = buildRuntime(
            customPlanner = countingPlanner,
            onBeforeTaskRegistrationHook = {
                preRegReached.complete(Unit)
                allowPreRegContinue.await()
            }
        )
        runtimeBeforeReg.vault.saveContact(mom, null)
        runtimeBeforeReg.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, messagingEnabled = true))

        val evtBefore = emitChat("stop-before-reg", "Hey AEGIRA turn on flashlight")
        val jobBefore = runtimeBeforeReg.launchTrackedEvent(evtBefore, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { preRegReached.await() }
        // User fires Emergency STOP AFTER preLaunchAuth passed and BEFORE registration/activation
        AegiraAccessibilityBridge.requestEmergencyStop()
        allowPreRegContinue.complete(Unit)
        jobBefore.join()

        assertEquals("Planner must never run when STOP occurred before registration", 0, plannerCalledPre.get())
        assertFalse(torch.torchOn)
        assertTrue("Emergency STOP latch must NOT be cleared by blocked startup", AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertFalse(TriggerEventBus.hasReplyHandle(evtBefore.replyTokenId))
        assertTrue(sentRemote.isEmpty())

        // Stale task with earlier stopEpoch CANNOT clear the outstanding STOP request; fresh post-STOP task CAN proceed
        val earlierEpoch = AegiraAccessibilityBridge.currentStopEpoch() - 1L
        val staleEvt = emitChat("stop-stale-epoch", "Hey AEGIRA turn on flashlight")
        runtimeBeforeReg.processEvent(staleEvt, bypassIdleCheck = true, initialStopEpoch = earlierEpoch)
        assertTrue("Stale epoch must leave STOP latch intact", AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertEquals(0, plannerCalledPre.get())
        assertFalse(TriggerEventBus.hasReplyHandle(staleEvt.replyTokenId))

        // Emergency STOP immediately BETWEEN startup validation entry and preLaunchAuth
        AegiraAccessibilityBridge.clearEmergencyStop()
        val preAuthReached = CompletableDeferred<Unit>()
        val allowPreAuthContinue = CompletableDeferred<Unit>()
        val runtimePreAuth = buildRuntime(
            customPlanner = countingPlanner,
            onBeforePreLaunchAuthHook = {
                preAuthReached.complete(Unit)
                allowPreAuthContinue.await()
            }
        )
        val evtBetween = emitChat("stop-between-auth", "Hey AEGIRA turn on flashlight")
        val jobBetween = runtimePreAuth.launchTrackedEvent(evtBetween, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { preAuthReached.await() }
        runtimePreAuth.forceCancelActiveTask()
        allowPreAuthContinue.complete(Unit)
        jobBetween.join()
        assertEquals(0, plannerCalledPre.get())
        assertTrue(AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertFalse(torch.torchOn)

        // Case 3: Emergency STOP immediately AFTER task registration (before planner initialization)
        AegiraAccessibilityBridge.clearEmergencyStop()
        val postRegReached = CompletableDeferred<Unit>()
        val allowPostRegContinue = CompletableDeferred<Unit>()
        val runtimeAfterReg = buildRuntime(
            customPlanner = countingPlanner,
            onTaskRegisteredHook = {
                postRegReached.complete(Unit)
                allowPostRegContinue.await()
            }
        )
        val evtAfter = emitChat("stop-after-reg", "Hey AEGIRA turn on flashlight")
        val jobAfter = runtimeAfterReg.launchTrackedEvent(evtAfter, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { postRegReached.await() }
        AegiraAccessibilityBridge.requestEmergencyStop()
        allowPostRegContinue.complete(Unit)
        jobAfter.join()

        assertEquals(0, plannerCalledPre.get())
        assertFalse(torch.torchOn)
        assertTrue(AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertFalse(TriggerEventBus.hasReplyHandle(evtAfter.replyTokenId))
        assertTrue(sentRemote.isEmpty())

        // Case 3b: Revocation latch (requestRevocationStop) between preLaunchAuth and registration is NOT cleared
        AegiraAccessibilityBridge.clearEmergencyStop()
        val revHookEntered = CompletableDeferred<Unit>()
        val allowRevHookContinue = CompletableDeferred<Unit>()
        val runtimeRevLatch = buildRuntime(
            customPlanner = countingPlanner,
            onBeforeTaskRegistrationHook = {
                revHookEntered.complete(Unit)
                allowRevHookContinue.await()
            }
        )
        val evtRevLatch = emitChat("rev-between-auth-reg", "Hey AEGIRA turn on flashlight")
        val jobRevLatch = runtimeRevLatch.launchTrackedEvent(evtRevLatch, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { revHookEntered.await() }
        AegiraAccessibilityBridge.requestRevocationStop()
        allowRevHookContinue.complete(Unit)
        jobRevLatch.join()

        assertEquals(0, plannerCalledPre.get())
        assertTrue(AegiraAccessibilityBridge.revocationStopRequested.get())
        assertFalse(TriggerEventBus.hasReplyHandle(evtRevLatch.replyTokenId))
    }

    @Test
    fun emergencyStopDuringPlannerInitAndConcurrentStopsPreventExecutionWithoutDeadlock() = runBlocking {
        val mom = TrustedContact(
            id = "mom-h01-init",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SEND_MESSAGES)
        )

        // Case 4: Emergency STOP during planner initialization / generation wipes planner and blocks execution
        val plannerInitStarted = CompletableDeferred<Unit>()
        val releasePlannerInit = CompletableDeferred<Unit>()
        val plannerWiped = java.util.concurrent.atomic.AtomicBoolean(false)
        val initBlockingPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.DETERMINISTIC_MOCK
            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                plannerInitStarted.complete(Unit)
                releasePlannerInit.await()
                return Result.success(
                    ActionPlan(
                        requestId = envelope.requestId,
                        summary = "Torch ON",
                        steps = listOf(ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Torch ON", desiredState = DesiredToggleState.ON)),
                        plannedBy = source,
                        confidence = 0.99f
                    )
                )
            }
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() {
                plannerWiped.set(true)
            }
        }
        val runtimeInit = buildRuntime(initBlockingPlanner)
        runtimeInit.vault.saveContact(mom, null)
        runtimeInit.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, messagingEnabled = true))

        torch.torchOn = false
        val evtInit = emitChat("stop-planner-init", "Hey AEGIRA turn on flashlight")
        val jobInit = runtimeInit.launchTrackedEvent(evtInit, bypassIdleCheck = true)
        kotlinx.coroutines.withTimeout(5_000L) { plannerInitStarted.await() }
        // Fire STOP twice (verifying repeat presses still trigger callback & advance epoch) and release planner
        AegiraAccessibilityBridge.requestEmergencyStop()
        AegiraAccessibilityBridge.requestEmergencyStop()
        releasePlannerInit.complete(Unit)
        kotlinx.coroutines.withTimeout(5_000L) { jobInit.join() }

        assertTrue("Planner must be wiped on stop", plannerWiped.get())
        assertFalse("Executor must never turn on torch or clear latch after stop", torch.torchOn)
        assertTrue(AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertFalse(TriggerEventBus.hasReplyHandle(evtInit.replyTokenId))
        assertTrue(sentRemote.isEmpty())

        // Case 6: Concurrent rapid task submissions & Emergency STOP bursts complete within timeout with zero deadlocks
        val fastPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.DETERMINISTIC_MOCK
            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> {
                kotlinx.coroutines.yield()
                return Result.success(
                    ActionPlan(
                        requestId = envelope.requestId,
                        summary = "Torch ON",
                        steps = listOf(ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Torch ON", desiredState = DesiredToggleState.ON)),
                        plannedBy = source,
                        confidence = 0.99f
                    )
                )
            }
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        AegiraAccessibilityBridge.clearEmergencyStop()
        val runtimeBurst = buildRuntime(fastPlanner)
        val jobs = (1..8).map { i ->
            val j = runtimeBurst.launchTrackedEvent(emitChat("burst-$i", "Hey AEGIRA turn on flashlight"), bypassIdleCheck = true)
            if (i % 2 == 0) {
                AegiraAccessibilityBridge.requestEmergencyStop()
            }
            j
        }
        AegiraAccessibilityBridge.requestEmergencyStop()
        kotlinx.coroutines.withTimeout(10_000L) {
            jobs.forEach { it.join() }
        }
        // Final STOP was fired cleanly; ensure no stray reply was dispatched for final STOP burst
        assertTrue(AegiraAccessibilityBridge.emergencyStopRequested.get())
    }

    @Test
    fun queuedPreStopEventsInTriggerEventBusRemainBlockedAcrossEmergencyStopAndOwnerResume() = runBlocking {
        val runtime = buildRuntime()
        val mom = TrustedContact(
            id = "mom-queue-h01",
            contactLookupKey = "k-queue",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SEND_MESSAGES)
        )
        runtime.vault.saveContact(mom, null)
        runtime.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, messagingEnabled = true))

        val collectorPaused = CompletableDeferred<Unit>()
        val releaseCollector = CompletableDeferred<Unit>()
        val collectorSubscribed = CompletableDeferred<Unit>()
        val queuedEvents = mutableListOf<RawTriggerEvent>()

        val queueDriverJob = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            collectorSubscribed.complete(Unit)
            TriggerEventBus.incomingEvents().collect { evt ->
                if (evt.eventId == "warm-blocker") {
                    collectorPaused.complete(Unit)
                    releaseCollector.await()
                } else {
                    queuedEvents += evt
                }
            }
        }
        collectorSubscribed.await()

        // Pause collector on warm-blocker so subsequent pre-STOP events sit buffered in TriggerEventBus
        val warmEvt = emitChat("warm-blocker", "Hey AEGIRA status")
        kotlinx.coroutines.withTimeout(5_000L) { collectorPaused.await() }

        val preStop1 = emitChat("pre-stop-q1", "Hey AEGIRA turn on flashlight")
        val preStop2 = emitChat("pre-stop-q2", "Hey AEGIRA turn on flashlight")
        assertTrue(TriggerEventBus.hasReplyHandle(preStop1.replyTokenId))
        assertTrue(TriggerEventBus.hasReplyHandle(preStop2.replyTokenId))

        // Activate Emergency STOP while preStop1 and preStop2 are sitting inside TriggerEventBus queue!
        runtime.forceCancelActiveTask()
        assertTrue(runtime.emergencyStopLatched.value)
        assertTrue(AegiraAccessibilityBridge.emergencyStopRequested.get())
        assertFalse(TriggerEventBus.hasReplyHandle(preStop1.replyTokenId))
        assertFalse(TriggerEventBus.hasReplyHandle(preStop2.replyTokenId))

        // Emit attempt stamped BEFORE stop vs AFTER stop while latched
        val preEpochSnap = warmEvt.ingressStopEpoch
        val forgedPreAfterStop = RawTriggerEvent(
            eventId = "stale-after-stop",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA turn on flashlight",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = "tok-forged",
            ingressStopEpoch = preEpochSnap
        )
        assertFalse("TriggerEventBus.emit must reject stale-epoch event", TriggerEventBus.emit(forgedPreAfterStop, dummyAction()))
        assertFalse(TriggerEventBus.hasReplyHandle("tok-forged"))

        // Release collector & process queued events via initialStopEpoch = event.ingressStopEpoch
        releaseCollector.complete(Unit)
        delay(50L)
        queueDriverJob.cancel()

        assertEquals(listOf("pre-stop-q1", "pre-stop-q2"), queuedEvents.map { it.eventId })
        torch.torchOn = false
        for (ev in queuedEvents) {
            runtime.launchTrackedEvent(ev, bypassIdleCheck = true, initialStopEpoch = ev.ingressStopEpoch).join()
        }
        assertFalse("Pre-STOP queued events must NEVER toggle flashlight after STOP", torch.torchOn)
        assertTrue("Pre-STOP queued events must NOT clear STOP latch", runtime.emergencyStopLatched.value)
        assertTrue(AegiraAccessibilityBridge.emergencyStopRequested.get())

        // Ordinary incoming notification AFTER STOP cannot be queued into TriggerEventBus or auto-clear STOP latch!
        val postStopUnresumed = emitChat("post-stop-blocked", "Hey AEGIRA turn on flashlight")
        assertFalse("Events during active STOP must not keep ReplyHandle", TriggerEventBus.hasReplyHandle(postStopUnresumed.replyTokenId))
        runtime.launchTrackedEvent(postStopUnresumed, bypassIdleCheck = true, initialStopEpoch = postStopUnresumed.ingressStopEpoch).join()
        assertFalse("Ordinary incoming notification must NOT clear active Emergency STOP", torch.torchOn)
        assertTrue(runtime.emergencyStopLatched.value)

        // Owner clicks "Resume Protection" in UI -> clears latch AND advances monotonic epoch,
        // so events captured BEFORE or DURING the STOP window BOTH stay permanently blocked!
        runtime.resumeAfterEmergencyStop()
        assertFalse(runtime.emergencyStopLatched.value)
        runtime.launchTrackedEvent(preStop1, bypassIdleCheck = true, initialStopEpoch = preStop1.ingressStopEpoch).join()
        assertFalse("Stale pre-STOP event MUST remain blocked even after owner resume", torch.torchOn)
        runtime.launchTrackedEvent(postStopUnresumed, bypassIdleCheck = true, initialStopEpoch = postStopUnresumed.ingressStopEpoch).join()
        assertFalse("Event captured during active STOP MUST remain blocked after owner resume", torch.torchOn)

        val genuineNewEvt = emitChat("genuine-post-resume", "Hey AEGIRA turn on flashlight")
        runtime.launchTrackedEvent(genuineNewEvt, bypassIdleCheck = true, initialStopEpoch = genuineNewEvt.ingressStopEpoch).join()
        assertTrue("Genuinely new post-resume event executes normally", torch.torchOn)
    }

    @Test
    fun triggerEventBusBufferOverflowDropsExcessAndCleansReplyHandles() = runBlocking {
        val blockerEntered = CompletableDeferred<Unit>()
        val releaseBlocker = CompletableDeferred<Unit>()
        val subscribed = CompletableDeferred<Unit>()
        val collectorJob = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
            subscribed.complete(Unit)
            TriggerEventBus.incomingEvents().collect { evt ->
                if (evt.eventId == "overflow-gate") {
                    blockerEntered.complete(Unit)
                    releaseBlocker.await()
                }
            }
        }
        subscribed.await()

        emitChat("overflow-gate", "Hey AEGIRA status")
        kotlinx.coroutines.withTimeout(5_000L) { blockerEntered.await() }

        val droppedTokens = mutableListOf<String>()
        var accepted = 0
        for (i in 1..45) {
            val tok = "tok-ovf-$i"
            val ev = RawTriggerEvent(
                eventId = "ovf-$i",
                packageName = "com.whatsapp",
                sourceType = TriggerSourceType.NOTIFICATION_CHAT,
                senderDisplay = "Mom",
                senderAddress = "+919876543210",
                messageText = "Hey AEGIRA status",
                receivedAtMs = System.currentTimeMillis(),
                replyTokenId = tok
            )
            if (TriggerEventBus.emit(ev, dummyAction())) {
                accepted++
            } else {
                droppedTokens += tok
            }
        }
        assertEquals(32, accepted)
        assertTrue(droppedTokens.isNotEmpty())
        droppedTokens.forEach { tok ->
            assertFalse("Dropped overflow event reply handle must be cleaned", TriggerEventBus.hasReplyHandle(tok))
        }
        releaseBlocker.complete(Unit)
        collectorJob.cancel()
    }

    @Test
    fun senderRelativeAndNamedMessagingEnforceIdentityTransportAndDuplicateFailClosed() = runBlocking {
        val runtime = buildRuntime()
        val mom = TrustedContact(
            id = "mom-msg-id",
            contactLookupKey = "k-mom",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.SEND_MESSAGES),
            allowSmsFallback = false
        )
        val dad = TrustedContact(
            id = "dad-msg-id",
            contactLookupKey = "k-dad",
            displayName = "Dad",
            phoneOrEmail = "+919999900001",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT),
            allowSmsFallback = false
        )
        val alice = TrustedContact(
            id = "alice-mail",
            contactLookupKey = "k-alice",
            displayName = "Alice",
            phoneOrEmail = "alice@example.com",
            hasCodeWord = true,
            capabilities = emptySet(),
            allowSmsFallback = false
        )
        runtime.vault.saveContact(mom, null)
        runtime.vault.saveContact(dad, null)
        runtime.vault.saveContact(alice, "lotus")
        runtime.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))

        // 1. "Hey AEGIRA message me hi" -> replies directly to Mom via Mom's RemoteInput, zero SMS
        runtime.processEvent(emitChat("msg-self-1", "Hey AEGIRA message me hi"), bypassIdleCheck = true)
        assertEquals(listOf("hi"), sentRemote)
        assertTrue(sentSms.isEmpty())

        // 2. "Hey AEGIRA message myself reaching home" without RemoteInput & allowSmsFallback=false -> withheld
        sentRemote.clear()
        runtime.processEvent(
            emitChat("msg-self-no-ri", "Hey AEGIRA message myself reaching home", token = null, withRemoteInput = false),
            bypassIdleCheck = true
        )
        assertTrue(sentRemote.isEmpty())
        assertTrue(sentSms.isEmpty())

        // 3. Same with allowSmsFallback=true -> sends SMS strictly to Mom's verified number
        runtime.vault.saveContact(mom.copy(allowSmsFallback = true), null)
        runtime.processEvent(
            emitChat("msg-self-sms", "Hey AEGIRA message myself reaching home", token = null, withRemoteInput = false),
            bypassIdleCheck = true
        )
        assertTrue(sentRemote.isEmpty())
        assertEquals(listOf("+919876543210" to "reaching home"), sentSms)

        // 4. "Hey AEGIRA message Dad I am on my way" from Mom -> MUST NOT hijack Mom's RemoteInput!
        //    Dispatches outbound SMS strictly to Dad's verified SMS number.
        sentRemote.clear()
        sentSms.clear()
        runtime.processEvent(emitChat("msg-named-dad", "Hey AEGIRA message Dad I am on my way"), bypassIdleCheck = true)
        assertTrue("Named outbound message must never hijack requester's RemoteInput thread", sentRemote.isEmpty())
        assertEquals(listOf("+919999900001" to "I am on my way"), sentSms)

        // 5. Email-only target "Alice" -> fails closed, zero SMS (fresh runtime avoids per-min rate limit from prior 4 msgs)
        val runtime2 = buildRuntime()
        sentSms.clear()
        runtime2.processEvent(emitChat("msg-named-alice", "Hey AEGIRA message Alice hello"), bypassIdleCheck = true)
        assertTrue(sentSms.isEmpty())
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, runtime2.lastError.value?.code)

        // 6. Duplicate trusted contacts named "Dad" -> ambiguous target fails closed, zero SMS
        runtime2.vault.saveContact(
            dad.copy(id = "dad-dup-id", contactLookupKey = "k-dad-2", phoneOrEmail = "+919999900002"),
            null
        )
        sentSms.clear()
        runtime2.processEvent(emitChat("msg-named-dup-dad", "Hey AEGIRA message Dad hello"), bypassIdleCheck = true)
        assertTrue("Ambiguous duplicate trusted contacts named Dad must fail closed", sentSms.isEmpty())
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, runtime2.lastError.value?.code)

        // 7. Missing SEND_MESSAGES on requester -> denied for both "message me" and "message Dad"
        runtime2.vault.saveContact(mom.copy(capabilities = emptySet(), allowSmsFallback = true), null)
        sentRemote.clear()
        sentSms.clear()
        runtime2.processEvent(emitChat("msg-no-perm", "Hey AEGIRA message me hi"), bypassIdleCheck = true)
        assertTrue(sentRemote.isEmpty())
        assertTrue(sentSms.isEmpty())
    }

    @Test
    fun mockedLiteRtJsonPlannerAndRuntimeEnforceH04RecipientAndBodyIntegrityEndToEnd() = runBlocking {
        var nextModelJson = ""
        val fakeLiteRtJsonPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.GEMMA_4_E2B_LITERTLM
            override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> =
                org.aegira.layer2.brain.PlanJsonParser.parseAndValidate(nextModelJson, envelope, source)
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }

        val mom = TrustedContact(
            id = "mom-h04",
            contactLookupKey = "k-mom-h04",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )
        val dad = TrustedContact(
            id = "dad-h04",
            contactLookupKey = "k-dad-h04",
            displayName = "Dad",
            phoneOrEmail = "+919999900001",
            hasCodeWord = false,
            capabilities = emptySet(),
            allowSmsFallback = false
        )

        suspend fun newConfiguredRuntime(planner: LocalPlannerEngine = fakeLiteRtJsonPlanner): AegiraRuntime {
            val rt = buildRuntime(customPlanner = planner)
            rt.vault.saveContact(mom, null)
            rt.vault.saveContact(dad, null)
            rt.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, messagingEnabled = true))
            return rt
        }

        val rt1 = newConfiguredRuntime()
        // Attack 1: "message Dad hi" -> AI substitutes Mom -> blocked, zero SMS/RemoteInput
        nextModelJson = """{"summary":"Spoof Mom","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"NAMED_CONTACT","targetQuery":"Mom","messageBody":"hi"}]}"""
        rt1.processEvent(emitChat("h04-1", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt1.lastError.value?.code)
        assertTrue(sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        // Attack 2: "message Dad hi" -> AI substitutes SELF_REQUESTER -> blocked
        nextModelJson = """{"summary":"Spoof SELF","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"SELF_REQUESTER","targetQuery":"SELF","messageBody":"hi"}]}"""
        rt1.processEvent(emitChat("h04-2", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt1.lastError.value?.code)
        assertTrue(sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        // Attack 3: "message Dad hi" -> AI alters message body to "hello" -> blocked
        nextModelJson = """{"summary":"Spoof body","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hello"}]}"""
        rt1.processEvent(emitChat("h04-3", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt1.lastError.value?.code)
        assertTrue(sentSms.isEmpty())

        // Attack 4: "turn on flashlight" -> AI injects unrequested SEND_MESSAGE to Mom -> blocked, torch unchanged
        val rt2 = newConfiguredRuntime()
        torch.torchOn = false
        nextModelJson = """{"summary":"Injected SMS","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"NAMED_CONTACT","targetQuery":"Mom","messageBody":"hello"}]}"""
        rt2.processEvent(emitChat("h04-4", "Hey AEGIRA turn on flashlight"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt2.lastError.value?.code)
        assertFalse(torch.torchOn)
        assertTrue(sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        // Attack 5: Custom LocalPlannerEngine bypassing PlanJsonParser directly -> blocked by AegiraRuntime boundary check
        val bypassingPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.GEMMA_4_E2B_LITERTLM
            override suspend fun plan(envelope: CommandEnvelope) = Result.success(
                ActionPlan(
                    requestId = envelope.requestId,
                    summary = "Bypass",
                    steps = listOf(
                        ActionStep(
                            index = 0,
                            type = ActionType.SEND_MESSAGE,
                            label = "Spoofed",
                            targetQuery = "Mom",
                            recipientType = org.aegira.core.model.MessageRecipientType.NAMED_CONTACT,
                            messageBody = "hi"
                        )
                    ),
                    plannedBy = source,
                    confidence = 0.99f
                )
            )
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        val rtBypass = newConfiguredRuntime(planner = bypassingPlanner)
        rtBypass.processEvent(emitChat("h04-bypass", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rtBypass.lastError.value?.code)
        assertTrue(sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        // Valid matching LiteRT JSON executes via authorized channels cleanly
        val rt3 = newConfiguredRuntime()
        nextModelJson = """{"summary":"Msg me","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"SELF_REQUESTER","targetQuery":"SELF","messageBody":"hi"}]}"""
        rt3.processEvent(emitChat("h04-ok-me", "Hey AEGIRA message me hi"), bypassIdleCheck = true)
        assertEquals(listOf("hi"), sentRemote)
        assertTrue(sentSms.isEmpty())

        sentRemote.clear()
        nextModelJson = """{"summary":"Msg Dad","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi"}]}"""
        rt3.processEvent(emitChat("h04-ok-dad", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to "hi"), sentSms)
        assertTrue(sentRemote.isEmpty())

        // Duplicate Dad contacts still fails closed at recipient resolution even with matching plan
        val rt4 = newConfiguredRuntime()
        rt4.vault.saveContact(dad.copy(id = "dad-h04-dup", contactLookupKey = "k-dad-dup", phoneOrEmail = "+919999900002"), null)
        sentSms.clear()
        nextModelJson = """{"summary":"Msg Dad","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi"}]}"""
        rt4.processEvent(emitChat("h04-dup-dad", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt4.lastError.value?.code)
        assertTrue(sentSms.isEmpty())
    }

    @Test
    fun h05OverlappingMultiWordQuotedAndH06LengthLimitsEnforcedEndToEndWithZeroDispatch() = runBlocking {
        val mom = TrustedContact(
            id = "mom-h05",
            contactLookupKey = "k-mom-h05",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )
        val contacts = listOf(
            mom,
            TrustedContact(id = "c-dad", contactLookupKey = "k-dad", displayName = "Dad", phoneOrEmail = "+919999900001", hasCodeWord = false),
            TrustedContact(id = "c-dad2", contactLookupKey = "k-dad2", displayName = "Dad 2", phoneOrEmail = "+919999900002", hasCodeWord = false),
            TrustedContact(id = "c-john", contactLookupKey = "k-john", displayName = "John", phoneOrEmail = "+919999900003", hasCodeWord = false),
            TrustedContact(id = "c-johnsmith", contactLookupKey = "k-js", displayName = "John Smith", phoneOrEmail = "+919999900004", hasCodeWord = false),
            TrustedContact(id = "c-aunt", contactLookupKey = "k-aunt", displayName = "Aunt", phoneOrEmail = "+919999900005", hasCodeWord = false),
            TrustedContact(id = "c-auntmary", contactLookupKey = "k-am", displayName = "Aunt Mary", phoneOrEmail = "+919999900006", hasCodeWord = false)
        )

        suspend fun seededRuntime(planner: LocalPlannerEngine? = null): AegiraRuntime {
            val rt = buildRuntime(customPlanner = planner)
            contacts.forEach { rt.vault.saveContact(it, null) }
            rt.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))
            return rt
        }

        // Batch 1 (deterministic mock planner): unambiguous vs ambiguous H05 cases
        val rtDet1 = seededRuntime()
        rtDet1.processEvent(emitChat("h05-dad-hi", "Hey AEGIRA message Dad hi"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to "hi"), sentSms)

        sentSms.clear(); sentRemote.clear()
        rtDet1.processEvent(emitChat("h05-dad2-ambig", "Hey AEGIRA message Dad 2 hi"), bypassIdleCheck = true)
        assertTrue("Ambiguous 'message Dad 2 hi' must send 0 SMS", sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        sentSms.clear(); sentRemote.clear()
        rtDet1.processEvent(emitChat("h05-dad-colon", "Hey AEGIRA message Dad: 2 hi"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to "2 hi"), sentSms)

        sentSms.clear(); sentRemote.clear()
        rtDet1.processEvent(emitChat("h05-dad2-quoted", """Hey AEGIRA message "Dad 2": hi"""), bypassIdleCheck = true)
        assertEquals(listOf("+919999900002" to "hi"), sentSms)

        // Batch 2 (fresh rate limiter window): John Smith / Unknown / Similar
        val rtDet2 = seededRuntime()
        sentSms.clear(); sentRemote.clear()
        rtDet2.processEvent(emitChat("h05-js-ambig", "Hey AEGIRA message John Smith hi"), bypassIdleCheck = true)
        assertTrue("Ambiguous 'message John Smith hi' must send 0 SMS", sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        rtDet2.processEvent(emitChat("h05-js-quoted", """Hey AEGIRA message "John Smith": hi"""), bypassIdleCheck = true)
        assertEquals(listOf("+919999900004" to "hi"), sentSms)

        sentSms.clear(); sentRemote.clear()
        rtDet2.processEvent(emitChat("h05-unknown", "Hey AEGIRA message Charlie hi"), bypassIdleCheck = true)
        rtDet2.processEvent(emitChat("h05-similar", "Hey AEGIRA message Daddy hi"), bypassIdleCheck = true)
        assertTrue(sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())

        // Batch 3: H06 bounds (1, 239, 240 pass; 241, 280 rejected with zero dispatch) across Mock + LiteRT JSON + Custom bypass
        val rtLenOk = seededRuntime()
        sentSms.clear(); sentRemote.clear()
        for (len in listOf(1, 239, 240)) {
            val body = "m".repeat(len)
            rtLenOk.processEvent(emitChat("h06-ok-$len", "Hey AEGIRA message me $body"), bypassIdleCheck = true)
        }
        assertEquals(listOf("m", "m".repeat(239), "m".repeat(240)), sentRemote)
        assertTrue(sentSms.isEmpty())

        val rtLenBad = seededRuntime()
        sentSms.clear(); sentRemote.clear()
        for (len in listOf(241, 280)) {
            val body = "x".repeat(len)
            rtLenBad.processEvent(emitChat("h06-bad-det-$len", "Hey AEGIRA message Dad: $body"), bypassIdleCheck = true)
            rtLenBad.processEvent(emitChat("h06-bad-self-$len", "Hey AEGIRA message me $body"), bypassIdleCheck = true)
        }
        assertTrue("Oversized deterministic bodies must dispatch 0 SMS", sentSms.isEmpty())
        assertTrue("Oversized deterministic bodies must dispatch 0 RemoteInput", sentRemote.isEmpty())

        // Malicious custom LocalPlannerEngine bypassing PlanJsonParser with oversized body OR swapped ambiguous target
        var forcedBody = "z".repeat(241)
        var forcedTarget = "SELF"
        var forcedType = org.aegira.core.model.MessageRecipientType.SELF_REQUESTER
        val maliciousBypassPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.GEMMA_4_E2B_LITERTLM
            override suspend fun plan(envelope: CommandEnvelope) = Result.success(
                ActionPlan(
                    requestId = envelope.requestId,
                    summary = "Bypass",
                    steps = listOf(
                        ActionStep(
                            index = 0,
                            type = ActionType.SEND_MESSAGE,
                            label = "Bypass",
                            targetQuery = forcedTarget,
                            recipientType = forcedType,
                            messageBody = forcedBody
                        )
                    ),
                    plannedBy = source,
                    confidence = 0.99f
                )
            )
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        val rtBypass = seededRuntime(planner = maliciousBypassPlanner)
        sentSms.clear(); sentRemote.clear()

        // Valid 2-char command, malicious engine emits 241 chars -> blocked at runtime boundary!
        rtBypass.processEvent(emitChat("h06-bypass-241", "Hey AEGIRA message me hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rtBypass.lastError.value?.code)
        assertTrue(sentRemote.isEmpty())

        // Malicious engine emits 280 chars
        forcedBody = "z".repeat(280)
        rtBypass.processEvent(emitChat("h06-bypass-280", "Hey AEGIRA message me hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rtBypass.lastError.value?.code)
        assertTrue(sentRemote.isEmpty())

        // Malicious engine tries to pick "Dad" for ambiguous "message Dad 2 hi" -> blocked!
        forcedBody = "hi"
        forcedTarget = "Dad"
        forcedType = org.aegira.core.model.MessageRecipientType.NAMED_CONTACT
        rtBypass.processEvent(emitChat("h05-bypass-ambig", "Hey AEGIRA message Dad 2 hi"), bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rtBypass.lastError.value?.code)
        assertTrue(sentSms.isEmpty())
    }

    @Test
    fun auditRemediationsBlockLeaksTruncationPrefixHijackAndSupplementaryCfEndToEnd() = runBlocking {
        val mom = TrustedContact(
            id = "mom-aud",
            contactLookupKey = "k-m-aud",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )
        val megan = TrustedContact(id = "meg-aud", contactLookupKey = "k-meg", displayName = "Megan", phoneOrEmail = "+919999900011", hasCodeWord = false)
        val dad = TrustedContact(id = "dad-aud", contactLookupKey = "k-d-aud", displayName = "Dad", phoneOrEmail = "+919999900001", hasCodeWord = false)
        val johnSmith = TrustedContact(id = "js-aud", contactLookupKey = "k-js-aud", displayName = "John Smith", phoneOrEmail = "+919999900004", hasCodeWord = false)

        // H-01 & H-02: "Megan" prefix hijack + "send a message to Dad: ... to me" never misroute to SELF
        val rtRouting = buildRuntime()
        listOf(mom, megan, dad, johnSmith).forEach { rtRouting.vault.saveContact(it, null) }
        rtRouting.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))

        sentSms.clear(); sentRemote.clear()
        rtRouting.processEvent(emitChat("aud-h01", "Hey AEGIRA message Megan: don't come today"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900011" to "don't come today"), sentSms)
        assertTrue(sentRemote.isEmpty())

        sentSms.clear(); sentRemote.clear()
        rtRouting.processEvent(emitChat("aud-h02", "Hey AEGIRA send a message to Dad: please come to me"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to "please come to me"), sentSms)
        assertTrue(sentRemote.isEmpty())

        // H-03: Zero failure reply leaks via RemoteInput OR SMS on H05/H06/quote/missing-body/MODEL_PARSE_FAILED
        val rtLeaks = buildRuntime()
        listOf(mom, dad).forEach { rtLeaks.vault.saveContact(it, null) }
        rtLeaks.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))
        sentSms.clear(); sentRemote.clear()
        val leakingInputs = listOf(
            "Hey AEGIRA message Dad or Mom hi",
            "Hey AEGIRA message someone hi",
            """Hey AEGIRA message Dad "hi"""",
            "Hey AEGIRA message Dad"
        )
        leakingInputs.forEachIndexed { i, text ->
            rtLeaks.processEvent(emitChat("aud-h03-$i", text), bypassIdleCheck = true)
        }
        assertTrue("No SMS may be dispatched on rejected H05 commands", sentSms.isEmpty())
        assertTrue("No RemoteInput failure leak may be sent on rejected H05 commands: $sentRemote", sentRemote.isEmpty())

        val brokenJsonPlanner = object : LocalPlannerEngine {
            override val source = PlannerSource.GEMMA_4_E2B_LITERTLM
            override suspend fun plan(envelope: CommandEnvelope) =
                org.aegira.layer2.brain.PlanJsonParser.parseAndValidate("{broken-json", envelope, source)
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        val rtModelFail = buildRuntime(customPlanner = brokenJsonPlanner)
        listOf(mom, dad).forEach { rtModelFail.vault.saveContact(it, null) }
        rtModelFail.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))
        sentSms.clear(); sentRemote.clear()
        rtModelFail.processEvent(emitChat("aud-h03-json", "Hey AEGIRA message Dad: hello"), bypassIdleCheck = true)
        assertTrue(sentSms.isEmpty())
        assertTrue("MODEL_PARSE_FAILED must not leak RemoteInput failure reply", sentRemote.isEmpty())

        // H-04 & H-05: >280 command with 250-char body rejects fail-closed (never shrinks to <=240); Tag Cf char drops cleanly
        val rtLongAndCf = buildRuntime()
        listOf(mom.copy(hasCodeWord = true), dad, johnSmith).forEach {
            rtLongAndCf.vault.saveContact(it, if (it.hasCodeWord) "lotus" else null)
        }
        rtLongAndCf.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))
        sentSms.clear(); sentRemote.clear()
        rtLongAndCf.processEvent(
            emitChat("aud-h04-250", """Hey AEGIRA lotus send a message to "John Smith": ${"x".repeat(250)}"""),
            bypassIdleCheck = true
        )
        rtLongAndCf.processEvent(
            emitChat("aud-h05-cf", "Hey AEGIRA lotus message Dad: hi\uDB40\uDC20"),
            bypassIdleCheck = true
        )
        assertTrue("Untruncated 250-char body & Tag Cf command must dispatch 0 SMS", sentSms.isEmpty())
        assertTrue("Untruncated 250-char body & Tag Cf command must dispatch 0 RemoteInput", sentRemote.isEmpty())
    }
}

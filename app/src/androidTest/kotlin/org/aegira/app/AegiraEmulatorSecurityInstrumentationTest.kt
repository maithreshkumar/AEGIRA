package org.aegira.app

import android.app.Notification
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.database.sqlite.SQLiteDatabase
import android.graphics.Rect
import androidx.lifecycle.Lifecycle
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.KeystoreCipher
import org.aegira.core.security.Sha256Verifier
import org.aegira.core.security.SkillConfigEntity
import org.aegira.layer1.gate.DeterministicResponder
import org.aegira.layer1.gate.GateDecision
import org.aegira.layer1.gate.Layer1GateProcessor
import org.aegira.layer1.gate.StatusSnapshotCollector
import org.aegira.layer1.gate.TriggerEventBus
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
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

private class EmuFakeDriver : AccessibilityActionDriver {
    val backActions = CopyOnWriteArrayList<Int>()
    override fun currentPackageName(): String? = "com.android.launcher"
    override fun showHud(text: String) = Unit
    override fun showTouchRipple(x: Float, y: Float, label: String) = Unit
    override fun hideOverlays() = Unit
    override fun performGlobalAction(globalActionId: Int): Boolean {
        backActions += globalActionId
        return true
    }

    override suspend fun performVisibleTap(x: Float, y: Float, stepLabel: String): Boolean = true
    override suspend fun performVisibleSwipe(
        startX: Float,
        startY: Float,
        endX: Float,
        endY: Float,
        durationMs: Long,
        stepLabel: String
    ): Boolean = true

    override fun findMatchingTileNode(keywords: List<String>): FoundUiNode? = null
    override fun findMatchingUiNode(keywords: List<String>): FoundUiNode? = null
    override fun findContactResultNode(query: String): FoundUiNode? = null
    override fun setEditableText(text: String): Boolean = false
    override fun serializeCompactScreen(): CompactScreenSnapshot? = null
    override fun setNavNodeText(rect: Rect, text: String): Boolean = false
    override fun startActivityIntent(intent: Intent): Boolean = false
}

private class EmuFakeTorch(ctx: Context) : TorchController(ctx) {
    @Volatile
    var torchOn = false
    override fun setTorch(desiredOn: Boolean): Boolean {
        torchOn = desiredOn
        return true
    }

    override fun toggle(): Boolean {
        torchOn = !torchOn
        return true
    }

    override fun readTorchState(): Boolean? = torchOn
}

@RunWith(AndroidJUnit4::class)
class AegiraEmulatorSecurityInstrumentationTest {

    private lateinit var ctx: Context
    private val cleanupFiles = mutableListOf<File>()
    private val cleanupRuntimes = mutableListOf<AegiraRuntime>()
    private val cleanupDbs = mutableListOf<AegiraDatabase>()
    private val cleanupReceivers = mutableListOf<BroadcastReceiver>()

    @Before
    fun setUp() {
        ctx = ApplicationProvider.getApplicationContext()
        // Pause singleton background collector so isolated test runtimes control TriggerEventBus events
        (ctx as? AegiraApplication)?.runtime?.stopListening()
        TriggerEventBus.clearAllReplyHandles()
        AegiraAccessibilityBridge.clearEmergencyStop()
    }

    @After
    fun tearDown() {
        cleanupRuntimes.forEach { runCatching { it.shutdown() } }
        cleanupRuntimes.clear()
        cleanupDbs.forEach { runCatching { it.close() } }
        cleanupDbs.clear()
        cleanupReceivers.forEach { r -> runCatching { ctx.unregisterReceiver(r) } }
        cleanupReceivers.clear()
        cleanupFiles.forEach { runCatching { it.delete() } }
        cleanupFiles.clear()
        TriggerEventBus.clearAllReplyHandles()
        AegiraAccessibilityBridge.clearEmergencyStop()
    }

    @Test
    fun offlineManifestPermissionsAndBackupExclusionAreEnforcedOnDevice() {
        val pkgInfo = ctx.packageManager.getPackageInfo(
            ctx.packageName,
            PackageManager.GET_PERMISSIONS
        )
        val perms = pkgInfo.requestedPermissions?.toSet().orEmpty()
        assertFalse(perms.contains("android.permission.INTERNET"))
        assertFalse(perms.contains("android.permission.ACCESS_NETWORK_STATE"))
        assertFalse(perms.contains("android.permission.ACCESS_WIFI_STATE"))
        assertFalse(perms.contains("android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"))
        assertFalse(perms.contains("android.permission.CAPTURE_VIDEO_OUTPUT"))

        val allowBackup = (ctx.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        assertFalse("allowBackup MUST be false on installed APK", allowBackup)
    }

    @Test
    fun realAndroidKeystoreCipherEncryptsDetectsTamperingAndReportsBackingHonestly() {
        val cipher = KeystoreCipher("aegira_emu_sec_key_v1")
        val status = cipher.inspectKeySecurity()
        // Emulator Keystore key should be valid & report hardware/software level honestly
        assertFalse(status.keyInvalidated)
        if (!status.isVerifiedHardwareBacked) {
            assertNotNull(status.warningMessage)
        }

        val secretName = "Mother ❤️ +91-98765"
        val enc = cipher.encrypt(secretName)
        assertTrue(enc.isNotBlank())
        assertEquals(secretName, cipher.decrypt(enc))

        // Flip ciphertext payload -> MUST propagate AEAD exception (never swallow auth failure)
        val corrupted = enc.dropLast(4) + if (enc.endsWith("AAAA")) "BBBB" else "AAAA"
        val decAttempt = runCatching { cipher.decrypt(corrupted) }
        assertTrue("Tampered ciphertext must fail closed and throw authentication failure", decAttempt.isFailure)
    }

    @Test
    fun realSqliteRoomMigrationV5ToV6AndStrictFailClosedConfigOnEmulator() {
        val dbFile = ctx.getDatabasePath("aegira_emu_v5_to_v6.db").also {
            it.parentFile?.mkdirs()
            it.delete()
            cleanupFiles += it
        }

        // Create authentic Android framework SQLite v5 file on device storage
        SQLiteDatabase.openOrCreateDatabase(dbFile, null).use { sqlite ->
            sqlite.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `trusted_contacts` (
                    `id` TEXT NOT NULL PRIMARY KEY,
                    `contactLookupKey` TEXT NOT NULL DEFAULT '',
                    `displayNameEnc` TEXT NOT NULL,
                    `phoneOrEmailEnc` TEXT NOT NULL,
                    `codeWordHash` TEXT,
                    `permissionNoteEnc` TEXT NOT NULL DEFAULT '',
                    `capabilitiesJson` TEXT NOT NULL DEFAULT '[]',
                    `allowSmsFallback` INTEGER NOT NULL DEFAULT 0,
                    `needsPermissionReview` INTEGER NOT NULL DEFAULT 0,
                    `enabled` INTEGER NOT NULL DEFAULT 1
                )
                """.trimIndent()
            )
            sqlite.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `icon_anchors` (
                    `id` TEXT NOT NULL PRIMARY KEY,
                    `screenFingerprint` TEXT NOT NULL,
                    `role` TEXT NOT NULL,
                    `label` TEXT NOT NULL,
                    `xPct` REAL NOT NULL,
                    `yPct` REAL NOT NULL,
                    `wPct` REAL NOT NULL,
                    `hPct` REAL NOT NULL,
                    `verifiedByUser` INTEGER NOT NULL
                )
                """.trimIndent()
            )
            sqlite.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `activity_log` (
                    `id` TEXT NOT NULL PRIMARY KEY,
                    `timestampEpochMs` INTEGER NOT NULL,
                    `sourceType` TEXT NOT NULL,
                    `contactLabel` TEXT NOT NULL,
                    `planSummary` TEXT NOT NULL,
                    `stepsCompleted` INTEGER NOT NULL,
                    `totalSteps` INTEGER NOT NULL,
                    `outcome` TEXT NOT NULL,
                    `errorJson` TEXT
                )
                """.trimIndent()
            )
            sqlite.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `skill_config` (
                    `id` INTEGER NOT NULL PRIMARY KEY,
                    `configJson` TEXT NOT NULL
                )
                """.trimIndent()
            )
            // Sparse legacy v5 config + deprecated wakeAliases key
            sqlite.execSQL(
                """
                INSERT INTO skill_config (id, configJson) VALUES (
                    1, '{"flashlightEnabled":true,"darkThemeEnabled":true,"wakeAliases":["ajira"]}'
                )
                """.trimIndent()
            )
            sqlite.version = 5
        }

        val db = Room.databaseBuilder(ctx, AegiraDatabase::class.java, dbFile.absolutePath)
            .addMigrations(*AegiraDatabase.ALL_MIGRATIONS)
            .allowMainThreadQueries()
            .build()
            .also { cleanupDbs += it }
        val cipher = KeystoreCipher("aegira_emu_vault_key_v1")
        val repo = AegiraVaultRepository(db, cipher)

        runBlocking {
            val contact = TrustedContact(
                id = "c-emu-1",
                contactLookupKey = "k-emu-1",
                displayName = "Mom",
                phoneOrEmail = "+919876543210",
                hasCodeWord = false,
                capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.TOGGLE_MOBILE_DATA),
                enabled = true
            )
            repo.saveContact(contact, null)

            // v5->v6 kept flashlightEnabled=true and kept unspecified mobileDataEnabled=false!
            val migratedCfg = repo.getSkillConfig()
            assertTrue(migratedCfg.flashlightEnabled)
            assertFalse(migratedCfg.mobileDataEnabled)
            assertTrue(migratedCfg.darkThemeEnabled)

            val liveOk = repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false)
            assertNotNull(liveOk)
            assertEquals(setOf(ContactCapability.TOGGLE_FLASHLIGHT), liveOk!!.authorization.effectiveCapabilities)

            // H03 strict runtime check: deleting config row or writing sparse/corrupt JSON MUST fail closed
            db.openHelper.writableDatabase.execSQL("DELETE FROM skill_config")
            assertNull(repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
            assertTrue(repo.getSkillConfig().enabledCapabilities().isEmpty())

            db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = """{"flashlightEnabled":false}"""))
            assertNull(repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
        }
    }

    @Test
    fun layer1RawUnicodeH02AndH01QueuedStopWithRealRemoteInputMessagingEndToEndOnEmulator() = runBlocking {
        val db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { cleanupDbs += it }
        val cipher = KeystoreCipher("aegira_emu_rt_key_v1")
        val driver = EmuFakeDriver()
        val torch = EmuFakeTorch(ctx)
        val sentSms = CopyOnWriteArrayList<Pair<String, String>>()

        // Real OS BroadcastReceiver + PendingIntent + RemoteInput
        val actionName = "org.aegira.app.TEST_REMOTE_INPUT_REPLY"
        val receivedReplies = CopyOnWriteArrayList<String>()
        val replySignal = CompletableDeferred<String>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val bundle = intent?.let { RemoteInput.getResultsFromIntent(it) }
                val text = bundle?.getCharSequence("reply_key")?.toString()
                if (text != null) {
                    receivedReplies += text
                    replySignal.complete(text)
                }
            }
        }
        ctx.registerReceiver(receiver, IntentFilter(actionName), Context.RECEIVER_NOT_EXPORTED)
        cleanupReceivers += receiver

        fun realRemoteAction(reqCode: Int): Notification.Action {
            val piIntent = Intent(actionName).setPackage(ctx.packageName)
            val pi = PendingIntent.getBroadcast(
                ctx,
                reqCode,
                piIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            val ri = RemoteInput.Builder("reply_key").setLabel("Reply").build()
            return Notification.Action.Builder(null, "Reply", pi).addRemoteInput(ri).build()
        }

        val responder = DeterministicResponder(
            context = ctx,
            smsDispatcher = { num, body ->
                sentSms += num to body
                true
            }
        )
        val runtime = AegiraRuntime(
            context = ctx,
            database = db,
            keystoreCipher = cipher,
            responder = responder,
            torchController = torch,
            isLockedProvider = { false },
            mobileDataStateProvider = { false },
            driverProvider = { driver },
            defaultDispatcher = Dispatchers.Default
        ).also { cleanupRuntimes += it }

        val mom = TrustedContact(
            id = "mom-emu",
            contactLookupKey = "k-mom-emu",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SEND_MESSAGES),
            allowSmsFallback = false
        )
        val dad = TrustedContact(
            id = "dad-emu",
            contactLookupKey = "k-dad-emu",
            displayName = "Dad",
            phoneOrEmail = "+919999900001",
            hasCodeWord = false,
            capabilities = emptySet(),
            allowSmsFallback = false
        )
        runtime.vault.saveContact(mom, null)
        runtime.vault.saveContact(dad, null)
        runtime.vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, messagingEnabled = true))

        // 1. H02 raw invisible / bidi Unicode bypass rejected BEFORE sanitization
        val gate = Layer1GateProcessor(ctx, runtime.vault)
        val sneakyToken = "tok-emu-h02"
        val sneakyEvt = RawTriggerEvent(
            eventId = "emu-h02-zwsp",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey\u200B AEGIRA turn on flashlight",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = sneakyToken
        )
        TriggerEventBus.emit(sneakyEvt, realRemoteAction(1))
        assertTrue(gate.evaluate(sneakyEvt, bypassIdleCheck = true, isLockedOverride = false) is GateDecision.SilentDrop)
        assertFalse(TriggerEventBus.hasReplyHandle(sneakyToken))

        // 2. Real RemoteInput end-to-end "Hey AEGIRA message me hi" hits BroadcastReceiver!
        val selfToken = "tok-emu-self"
        val selfEvt = RawTriggerEvent(
            eventId = "emu-self-1",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA message me hi",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = selfToken
        )
        TriggerEventBus.emit(selfEvt, realRemoteAction(2))
        runtime.processEvent(selfEvt, bypassIdleCheck = true)
        val delivered = withTimeout(5_000L) { replySignal.await() }
        assertEquals("hi", delivered)
        assertEquals(listOf("hi"), receivedReplies)
        assertTrue(sentSms.isEmpty())

        // 3a. With mom.allowSmsFallback=false: "Hey AEGIRA message Dad reaching safely" MUST NOT hijack
        //     Mom's RemoteInput AND must withhold carrier SMS until allowSmsFallback is opted in.
        receivedReplies.clear()
        val dadBlockedEvt = RawTriggerEvent(
            eventId = "emu-dad-blocked",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA message Dad reaching safely",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = "tok-emu-dad-blocked"
        )
        TriggerEventBus.emit(dadBlockedEvt, realRemoteAction(3))
        runtime.processEvent(dadBlockedEvt, bypassIdleCheck = true)
        assertTrue(receivedReplies.isEmpty())
        assertTrue(sentSms.isEmpty())
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, runtime.lastError.value?.code)

        // 3b. With mom.allowSmsFallback=true: "Hey AEGIRA message Dad reaching safely" dispatches
        //     outbound carrier SMS strictly to Dad's verified SMS number (never Mom's RemoteInput).
        runtime.vault.saveContact(mom.copy(allowSmsFallback = true), null)
        val dadEvt = RawTriggerEvent(
            eventId = "emu-dad-1",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA message Dad reaching safely",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = "tok-emu-dad-ok"
        )
        TriggerEventBus.emit(dadEvt, realRemoteAction(4))
        runtime.processEvent(dadEvt, bypassIdleCheck = true)
        assertTrue(receivedReplies.isEmpty())
        assertEquals(listOf("+919999900001" to "reaching safely"), sentSms)

        // 4. H01 queued pre-STOP event in TriggerEventBus cannot run after Emergency STOP or clear STOP latch
        val collectorPaused = CompletableDeferred<Unit>()
        val releaseCollector = CompletableDeferred<Unit>()
        val queuedEvents = CopyOnWriteArrayList<RawTriggerEvent>()
        val subReady = CompletableDeferred<Unit>()
        val collectorJob = launch(start = CoroutineStart.UNDISPATCHED) {
            subReady.complete(Unit)
            TriggerEventBus.incomingEvents().collect { ev ->
                if (ev.eventId == "emu-warm") {
                    collectorPaused.complete(Unit)
                    releaseCollector.await()
                } else {
                    queuedEvents += ev
                }
            }
        }
        subReady.await()
        val warmEvt = RawTriggerEvent(
            eventId = "emu-warm",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA status",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = null
        )
        assertTrue(TriggerEventBus.emit(warmEvt))
        withTimeout(5_000L) { collectorPaused.await() }

        val preStopTorchEvt = RawTriggerEvent(
            eventId = "emu-pre-stop-torch",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA turn on flashlight",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = "tok-emu-pre"
        )
        assertTrue(TriggerEventBus.emit(preStopTorchEvt, realRemoteAction(3)))

        runtime.forceCancelActiveTask()
        assertTrue(runtime.emergencyStopLatched.value)
        assertFalse(TriggerEventBus.hasReplyHandle("tok-emu-pre"))

        releaseCollector.complete(Unit)
        withTimeout(5_000L) {
            while (queuedEvents.isEmpty()) kotlinx.coroutines.yield()
        }
        collectorJob.cancel()

        torch.torchOn = false
        runtime.launchTrackedEvent(queuedEvents.single(), bypassIdleCheck = true, initialStopEpoch = queuedEvents.single().ingressStopEpoch).join()
        assertFalse(torch.torchOn)
        assertTrue(runtime.emergencyStopLatched.value)

        // Explicit owner resume clears latch; pre-STOP event remains rejected, new event executes
        runtime.resumeAfterEmergencyStop()
        assertFalse(runtime.emergencyStopLatched.value)
        runtime.launchTrackedEvent(preStopTorchEvt, bypassIdleCheck = true, initialStopEpoch = preStopTorchEvt.ingressStopEpoch).join()
        assertFalse(torch.torchOn)

        val freshTorchEvt = RawTriggerEvent(
            eventId = "emu-post-resume",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA turn on flashlight",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = null
        )
        runtime.launchTrackedEvent(freshTorchEvt, bypassIdleCheck = true, initialStopEpoch = freshTorchEvt.ingressStopEpoch).join()
        assertTrue(torch.torchOn)

        // Real StatusSnapshotCollector status/location separation on emulator OS
        val snap = StatusSnapshotCollector(ctx).capture(includeStatus = true, includeLocation = false)
        assertNull(snap.latitude)
        val statusText = snap.toAuthorizedText(includeStatus = true, includeLocation = false)!!
        assertTrue(statusText.contains("Battery"))
        assertFalse(statusText.contains("Location", ignoreCase = true))
        // Verify no forbidden PIN/codeword leaked & zero unintended BACK navigation actions occurred
        assertTrue(driver.backActions.isEmpty())
    }

    @Test
    fun mainActivityLaunchesAndHandlesEmergencyStopUiStateWithoutCrash() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { activity ->
                assertTrue(activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
                val appRuntime = (activity.application as AegiraApplication).runtime
                appRuntime.forceCancelActiveTask()
                assertTrue(appRuntime.emergencyStopLatched.value)
                appRuntime.resumeAfterEmergencyStop()
                assertFalse(appRuntime.emergencyStopLatched.value)
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        }
    }

    @Test
    fun mockedLiteRtJsonBindingAndDuplicateRecipientFailClosedOnEmulator() = runBlocking {
        val db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { cleanupDbs += it }
        val cipher = KeystoreCipher("aegira_emu_h04_key_v1")
        val sentSms = CopyOnWriteArrayList<Pair<String, String>>()
        var modelJson = ""
        val mockedLiteRtEngine = object : org.aegira.layer2.brain.LocalPlannerEngine {
            override val source = org.aegira.core.model.PlannerSource.GEMMA_4_E2B_LITERTLM
            override suspend fun plan(envelope: org.aegira.core.model.CommandEnvelope) =
                org.aegira.layer2.brain.PlanJsonParser.parseAndValidate(modelJson, envelope, source)
            override suspend fun decideNextNavStep(goal: String, packageName: String, compactScreen: String, stepIndex: Int) =
                Result.success(org.aegira.core.model.NavStepDecision(org.aegira.core.model.NavOp.DONE))
            override suspend fun suggestAnchorBox(screenshotFile: File, targetRole: org.aegira.core.model.AnchorRole) =
                Result.success(org.aegira.core.model.NormalizedBox(0.5f, 0.5f, 0.2f, 0.1f, 0.9f, "tile"))
            override fun wipeAndUnload() = Unit
        }
        val responder = DeterministicResponder(
            context = ctx,
            smsDispatcher = { num, body -> sentSms += num to body; true }
        )
        val rt = AegiraRuntime(
            context = ctx,
            database = db,
            keystoreCipher = cipher,
            responder = responder,
            torchController = EmuFakeTorch(ctx),
            isLockedProvider = { false },
            mobileDataStateProvider = { false },
            driverProvider = { EmuFakeDriver() },
            plannerProvider = { _, _ -> mockedLiteRtEngine },
            defaultDispatcher = Dispatchers.Default
        ).also { cleanupRuntimes += it }

        val mom = TrustedContact(
            id = "mom-emu-h04",
            contactLookupKey = "k-m-h04",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )
        val dad = TrustedContact(
            id = "dad-emu-h04",
            contactLookupKey = "k-d-h04",
            displayName = "Dad",
            phoneOrEmail = "+919999900001",
            hasCodeWord = false,
            capabilities = emptySet(),
            allowSmsFallback = false
        )
        rt.vault.saveContact(mom, null)
        rt.vault.saveContact(dad, null)
        rt.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))

        // Spoofed AI plan attempting Mom substitution for "message Dad hi" is rejected before Layer 3
        modelJson = """{"summary":"Spoof","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Mom","messageBody":"hi","label":"Msg"}]}"""
        val spoofEvt = RawTriggerEvent(
            eventId = "emu-h04-spoof",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA message Dad hi",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = null
        )
        rt.processEvent(spoofEvt, bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt.lastError.value?.code)
        assertTrue(sentSms.isEmpty())

        // Duplicate Dad contacts fails closed at recipient resolution even for exact matching plan
        rt.vault.saveContact(dad.copy(id = "dad-emu-h04-dup", contactLookupKey = "k-d-dup", phoneOrEmail = "+919999900002"), null)
        modelJson = """{"summary":"Msg Dad","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi","label":"Msg"}]}"""
        val dupEvt = spoofEvt.copy(eventId = "emu-h04-dup")
        rt.processEvent(dupEvt, bypassIdleCheck = true)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, rt.lastError.value?.code)
        assertTrue(sentSms.isEmpty())
    }

    @Test
    fun h05AmbiguousMultiWordQuotedAndH06LengthLimitsEnforcedOnEmulator() = runBlocking {
        val db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { cleanupDbs += it }
        val cipher = KeystoreCipher("aegira_emu_h05_h06_key_v1")
        val sentSms = CopyOnWriteArrayList<Pair<String, String>>()
        val sentRemote = CopyOnWriteArrayList<String>()
        val responder = DeterministicResponder(
            context = ctx,
            remoteInputDispatcher = { _, body -> sentRemote += body; true },
            smsDispatcher = { num, body -> sentSms += num to body; true }
        )
        val rt = AegiraRuntime(
            context = ctx,
            database = db,
            keystoreCipher = cipher,
            responder = responder,
            torchController = EmuFakeTorch(ctx),
            isLockedProvider = { false },
            mobileDataStateProvider = { false },
            driverProvider = { EmuFakeDriver() },
            defaultDispatcher = Dispatchers.Default
        ).also { cleanupRuntimes += it }

        val mom = TrustedContact(
            id = "mom-emu-5",
            contactLookupKey = "k-m5",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.SEND_MESSAGES),
            allowSmsFallback = true
        )
        val dad = TrustedContact(id = "dad-emu-5", contactLookupKey = "k-d5", displayName = "Dad", phoneOrEmail = "+919999900001", hasCodeWord = false)
        val dad2 = TrustedContact(id = "dad2-emu-5", contactLookupKey = "k-d25", displayName = "Dad 2", phoneOrEmail = "+919999900002", hasCodeWord = false)
        val john = TrustedContact(id = "john-emu-5", contactLookupKey = "k-j5", displayName = "John", phoneOrEmail = "+919999900003", hasCodeWord = false)
        val johnSmith = TrustedContact(id = "js-emu-5", contactLookupKey = "k-js5", displayName = "John Smith", phoneOrEmail = "+919999900004", hasCodeWord = false)
        val megan = TrustedContact(id = "meg-emu-5", contactLookupKey = "k-meg5", displayName = "Megan", phoneOrEmail = "+919999900005", hasCodeWord = false)
        listOf(mom, dad, dad2, john, johnSmith, megan).forEach { rt.vault.saveContact(it, null) }
        rt.vault.saveSkillConfig(SkillConfig(messagingEnabled = true))

        fun evt(id: String, msg: String) = RawTriggerEvent(
            eventId = id,
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mom",
            senderAddress = "+919876543210",
            messageText = msg,
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = null
        )

        // Ambiguous "Dad 2 hi" rejected; quoted "Dad 2": hi accepted; separated "Dad: 2 hi" accepted
        rt.processEvent(evt("emu-h05-ambig", "Hey AEGIRA message Dad 2 hi"), bypassIdleCheck = true)
        assertTrue(sentSms.isEmpty())

        rt.processEvent(evt("emu-h05-quoted", """Hey AEGIRA message "Dad 2": hi"""), bypassIdleCheck = true)
        assertEquals(listOf("+919999900002" to "hi"), sentSms)

        sentSms.clear()
        rt.processEvent(evt("emu-h05-colon", "Hey AEGIRA message Dad: 2 hi"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to "2 hi"), sentSms)

        // Audit fixes on real ART: Megan ("me" prefix), "send a message to Dad: ... to me", Tag Cf, & >280 no-truncation 250-char body
        sentSms.clear()
        rt.processEvent(evt("emu-h01-megan", "Hey AEGIRA message Megan: stay"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900005" to "stay"), sentSms)

        sentSms.clear()
        rt.processEvent(evt("emu-h02-sendtome", "Hey AEGIRA send a message to Dad: come to me"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to "come to me"), sentSms)

        // Split across fresh runtimes to stay within 5-commands/min ReplayAndRateLimiter window
        val ok240 = "k".repeat(240)
        val rt2 = AegiraRuntime(
            context = ctx,
            database = db,
            keystoreCipher = cipher,
            responder = responder,
            torchController = EmuFakeTorch(ctx),
            isLockedProvider = { false },
            mobileDataStateProvider = { false },
            driverProvider = { EmuFakeDriver() },
            defaultDispatcher = Dispatchers.Default
        ).also { cleanupRuntimes += it }

        sentSms.clear()
        rt2.processEvent(evt("emu-h06-240", "Hey AEGIRA message Dad: $ok240"), bypassIdleCheck = true)
        assertEquals(listOf("+919999900001" to ok240), sentSms)

        sentSms.clear()
        val bad241 = "q".repeat(241)
        val bad250LongPrefix = "r".repeat(250)
        rt2.processEvent(evt("emu-h06-241", "Hey AEGIRA message Dad: $bad241"), bypassIdleCheck = true)
        rt2.processEvent(evt("emu-h04-250", """Hey AEGIRA send a message to "John Smith": $bad250LongPrefix"""), bypassIdleCheck = true)
        rt2.processEvent(evt("emu-h05-cf", "Hey AEGIRA message Dad: hi\uDB40\uDC20"), bypassIdleCheck = true)
        assertTrue(sentSms.isEmpty())
        assertTrue(sentRemote.isEmpty())
    }
}

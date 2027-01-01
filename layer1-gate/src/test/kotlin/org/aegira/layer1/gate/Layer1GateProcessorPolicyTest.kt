package org.aegira.layer1.gate

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.KeystoreCipher
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

private class Layer1TestCipher : KeystoreCipher("l1_test") {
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

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35])
class Layer1GateProcessorPolicyTest {

    private lateinit var db: AegiraDatabase
    private lateinit var vault: AegiraVaultRepository
    private lateinit var processor: Layer1GateProcessor

    @Before
    fun setup() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        vault = AegiraVaultRepository(db, Layer1TestCipher())
        processor = Layer1GateProcessor(ctx, vault)
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun smsEvent(msg: String, id: String = "evt-1") = RawTriggerEvent(
        eventId = id,
        packageName = "com.google.android.apps.messaging",
        sourceType = TriggerSourceType.NOTIFICATION_SMS,
        senderDisplay = "Mother",
        senderAddress = "+919876543210",
        messageText = msg,
        receivedAtMs = System.currentTimeMillis()
    )

    @Test
    fun newContactWithDefaultDeniedCapabilitiesCannotExecute() = runBlocking {
        vault.saveContact(
            TrustedContact(
                id = "c1",
                contactLookupKey = "k1",
                displayName = "Mother",
                phoneOrEmail = "+919876543210",
                hasCodeWord = false
            ),
            plainCodeWord = null
        )
        val decision = processor.evaluate(smsEvent("Hey AEGIRA turn on flashlight"), bypassIdleCheck = true, isLockedOverride = false)
        assertTrue(decision is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (decision as GateDecision.Rejected).error.code)
    }

    @Test
    fun unlockRequestIsRejectedAndPinRedactedImmediately() = runBlocking {
        vault.saveContact(
            TrustedContact(
                id = "c1",
                contactLookupKey = "k1",
                displayName = "Mother",
                phoneOrEmail = "+919876543210",
                hasCodeWord = true,
                capabilities = ContactCapability.entries.toSet()
            ),
            plainCodeWord = "lotus"
        )
        vault.saveSkillConfig(SkillConfig(emergencyAccessEnabled = true))

        val decision = processor.evaluate(
            smsEvent("Hey AEGIRA lotus unlock phone with pin 4829"),
            bypassIdleCheck = true,
            isLockedOverride = true
        )
        assertTrue(decision is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.UNLOCK_OS_RESTRICTED, (decision as GateDecision.Rejected).error.code)
    }

    @Test
    fun lockedEmergencyAccessRequiresCodeWordAndDoesNotImplicitlyGrantOtherCapabilities() = runBlocking {
        val mom = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mother",
            phoneOrEmail = "+919876543210",
            hasCodeWord = true,
            capabilities = setOf(
                ContactCapability.EMERGENCY_ACCESS,
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.INITIATE_CALLS
            )
        )
        vault.saveContact(mom, plainCodeWord = "lotus")
        vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, callingAndNavigationEnabled = true, emergencyAccessEnabled = true))

        // Missing code word while locked -> rejected
        val missingCode = processor.evaluate(
            smsEvent("Hey AEGIRA turn on flashlight", id = "e1"),
            bypassIdleCheck = true,
            isLockedOverride = true
        )
        assertTrue(missingCode is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.INVALID_CODE_WORD, (missingCode as GateDecision.Rejected).error.code)

        // Valid code word while locked -> flashlight only (not calls, not status/location, not mobile data)
        val passed = processor.evaluate(
            smsEvent("Hey AEGIRA lotus turn on flashlight", id = "e2"),
            bypassIdleCheck = true,
            isLockedOverride = true
        )
        assertTrue(passed is GateDecision.Passed)
        val allowed = (passed as GateDecision.Passed).envelope.allowedActions
        assertTrue(ActionType.TOGGLE_FLASHLIGHT in allowed)
        assertTrue(ActionType.VERIFY_STATE in allowed)
        assertTrue(ActionType.ABORT in allowed)
        assertFalse(ActionType.CALL_CONTACT in allowed)
        assertFalse(ActionType.GET_STATUS_SNAPSHOT in allowed)
        assertFalse(ActionType.SHARE_LOCATION_TO_REQUESTER in allowed)
        assertFalse(ActionType.OPEN_QUICK_SETTINGS in allowed)
        assertFalse(ActionType.TAP_ANCHOR in allowed)
    }

    @Test
    fun globalDenialOverridesContactGrantInGateProcessor() = runBlocking {
        vault.saveContact(
            TrustedContact(
                id = "c1",
                contactLookupKey = "k1",
                displayName = "Mother",
                phoneOrEmail = "+919876543210",
                hasCodeWord = false,
                capabilities = setOf(ContactCapability.TOGGLE_MOBILE_DATA)
            ),
            plainCodeWord = null
        )
        vault.saveSkillConfig(SkillConfig(mobileDataEnabled = false))

        val decision = processor.evaluate(
            smsEvent("Hey AEGIRA turn on mobile data"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(decision is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (decision as GateDecision.Rejected).error.code)
    }

    @Test
    fun gateRejectsNumericOnlyQuotedGroupAndUnverifiedSendersAndRedactsBeforePlanner() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val mom = TrustedContact(
            id = "c1",
            contactLookupKey = "k1",
            displayName = "Mother",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.INITIATE_CALLS)
        )
        vault.saveContact(mom, plainCodeWord = null)
        vault.saveSkillConfig(SkillConfig(flashlightEnabled = true, callingAndNavigationEnabled = true))

        // Group conversation drops and discards any reply handle
        val dummyAction = dummyReplyAction(ctx)
        val groupEvt = RawTriggerEvent(
            eventId = "grp-1",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mother",
            senderAddress = "+919876543210",
            messageText = "Hey AEGIRA turn on flashlight",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = "tok-grp",
            isGroupConversation = true
        )
        TriggerEventBus.emit(groupEvt, dummyAction)
        assertFalse(TriggerEventBus.hasReplyHandle("tok-grp"))
        val groupRes = processor.evaluate(groupEvt, bypassIdleCheck = true, isLockedOverride = false)
        assertEquals(GateDecision.SilentDrop(SilentDropReason.GROUP_CONVERSATION), groupRes)

        // Quoted or forwarded wake phrase must not activate
        val quotedRes = processor.evaluate(
            smsEvent("> Hey AEGIRA turn on flashlight", id = "q1"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertEquals(GateDecision.SilentDrop(SilentDropReason.QUOTED_OR_FORWARDED), quotedRes)

        // Display name only (no address, no codeword) on external SMS/chat notification is dropped & handle invalidated
        val spoofEvt = RawTriggerEvent(
            eventId = "spoof-1",
            packageName = "com.whatsapp",
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            senderDisplay = "Mother",
            senderAddress = null,
            messageText = "Hey AEGIRA turn on flashlight",
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = "tok-spoof"
        )
        TriggerEventBus.emit(spoofEvt, dummyAction)
        val spoofRes = processor.evaluate(spoofEvt, bypassIdleCheck = true, isLockedOverride = false)
        assertEquals(GateDecision.SilentDrop(SilentDropReason.CONTACT_MISMATCH), spoofRes)
        assertFalse(TriggerEventBus.hasReplyHandle("tok-spoof"))

        // Numeric-only command rejected cleanly
        val numRes = processor.evaluate(
            smsEvent("Hey AEGIRA 4829", id = "num-1"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(numRes is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.UNLOCK_OS_RESTRICTED, (numRes as GateDecision.Rejected).error.code)

        // Call with legitimate 10-digit number is preserved into sanitizedCommand; suspicious 4-8 digits in non-call command scrubbed
        val callPass = processor.evaluate(
            smsEvent("Hey AEGIRA call 9876543210", id = "call-1"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(callPass is GateDecision.Passed)
        assertEquals("call 9876543210", (callPass as GateDecision.Passed).envelope.sanitizedCommand)

        val scrubbedPass = processor.evaluate(
            smsEvent("Hey AEGIRA turn on flashlight 4829", id = "scrub-1"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(scrubbedPass is GateDecision.Passed)
        val scrubbedCmd = (scrubbedPass as GateDecision.Passed).envelope.sanitizedCommand
        assertFalse(scrubbedCmd.contains("4829"))
        assertTrue(scrubbedCmd.contains("[PIN_REDACTED]"))
    }

    @Test
    fun deterministicResponderEnforcesRemoteInputPreferenceSmsFallbackOptInAndSafeFailures() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        TriggerEventBus.clearAllReplyHandles()

        var remoteCalls = 0
        var smsCalls = 0
        var lastSmsBody = ""
        var remoteShouldSucceed = true
        val responder = DeterministicResponder(
            context = ctx,
            remoteInputDispatcher = { _, _ ->
                remoteCalls++
                remoteShouldSucceed
            },
            smsDispatcher = { _, body ->
                smsCalls++
                lastSmsBody = body
                true
            }
        )

        val dummyAction = dummyReplyAction(ctx)
        val baseAuthNoSms = PermissionPolicy.authorize(
            contactCapabilities = setOf(ContactCapability.READ_PHONE_STATUS, ContactCapability.SEND_MESSAGES),
            globalCapabilities = SkillConfig(statusAndLocationEnabled = true, messagingEnabled = true).enabledCapabilities(),
            isDeviceLocked = false,
            contactAllowSmsFallback = false
        )
        val baseAuthWithSms = PermissionPolicy.authorize(
            contactCapabilities = setOf(ContactCapability.READ_PHONE_STATUS, ContactCapability.SEND_MESSAGES),
            globalCapabilities = SkillConfig(statusAndLocationEnabled = true, messagingEnabled = true).enabledCapabilities(),
            isDeviceLocked = false,
            contactAllowSmsFallback = true
        )

        val now = System.currentTimeMillis()
        // 1. RemoteInput preferred for chat when handle valid -> SMS never touched
        val tok1 = "tok-chat-ok"
        TriggerEventBus.emit(
            RawTriggerEvent("e1", "com.whatsapp", TriggerSourceType.NOTIFICATION_CHAT, "Mom", "+919876543210", "status", now, tok1),
            dummyAction
        )
        val r1 = responder.sendAuthorizedReply(
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            replyTokenId = tok1,
            fallbackPhoneNumber = "+919876543210",
            messageText = "AEGIRA status: Battery 90%",
            liveAuthCheck = { baseAuthNoSms }
        )
        assertTrue(r1 is ReplyDispatchResult.SentRemoteInput)
        assertEquals(1, remoteCalls)
        assertEquals(0, smsCalls)
        assertFalse(TriggerEventBus.hasReplyHandle(tok1))

        // 2. RemoteInput unavailable on chat + allowSmsFallback=false -> withheld, 0 SMS
        val r2 = responder.sendAuthorizedReply(
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            replyTokenId = null,
            fallbackPhoneNumber = "+919876543210",
            messageText = "status",
            liveAuthCheck = { baseAuthNoSms }
        )
        assertTrue(r2 is ReplyDispatchResult.Withheld)
        assertEquals(0, smsCalls)

        // 3. RemoteInput failure + allowSmsFallback=false -> NO silent SMS fallback
        val tokFail = "tok-chat-fail"
        remoteShouldSucceed = false
        TriggerEventBus.emit(
            RawTriggerEvent("e2", "com.whatsapp", TriggerSourceType.NOTIFICATION_CHAT, "Mom", "+919876543210", "status", now, tokFail),
            dummyAction
        )
        val r3 = responder.sendAuthorizedReply(
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            replyTokenId = tokFail,
            fallbackPhoneNumber = "+919876543210",
            messageText = "status",
            liveAuthCheck = { baseAuthNoSms }
        )
        assertTrue(r3 is ReplyDispatchResult.Withheld)
        assertEquals(0, smsCalls)

        // 4. RemoteInput failure + allowSmsFallback=true + verified sender + SEND_MESSAGES + failureError -> sends strictly safe failure line
        val tokFallback = "tok-chat-fallback"
        TriggerEventBus.emit(
            RawTriggerEvent("e3", "com.whatsapp", TriggerSourceType.NOTIFICATION_CHAT, "Mom", "+919876543210", "status", now, tokFallback),
            dummyAction
        )
        val err = AegiraErrors.targetNotFound("Mobile Data")
        val r4 = responder.sendAuthorizedReply(
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            replyTokenId = tokFallback,
            fallbackPhoneNumber = "+919876543210",
            messageText = "UNSAFE_EXTRA_STATUS_OR_LOCATION",
            senderIdentityVerified = true,
            liveAuthCheck = { baseAuthWithSms },
            failureError = err
        )
        assertTrue(r4 is ReplyDispatchResult.SentCarrierSms)
        assertEquals(1, smsCalls)
        assertEquals("AEGIRA: ${err.line1}", lastSmsBody)

        // 5. Group conversation or revoked live auth -> withheld cleanly with zero dispatches
        val rGroup = responder.sendAuthorizedReply(
            sourceType = TriggerSourceType.NOTIFICATION_CHAT,
            replyTokenId = null,
            fallbackPhoneNumber = "+919876543210",
            messageText = "hello",
            isGroupConversation = true,
            liveAuthCheck = { baseAuthWithSms }
        )
        assertTrue(rGroup is ReplyDispatchResult.Withheld)

        val rRevoked = responder.sendAuthorizedReply(
            sourceType = TriggerSourceType.NOTIFICATION_SMS,
            replyTokenId = null,
            fallbackPhoneNumber = "+919876543210",
            messageText = "hello",
            liveAuthCheck = { null }
        )
        assertTrue(rRevoked is ReplyDispatchResult.Withheld)
        assertEquals(1, smsCalls)
    }

    private fun dummyReplyAction(ctx: Context): Notification.Action {
        val pi = PendingIntent.getActivity(ctx, 0, Intent(), PendingIntent.FLAG_IMMUTABLE)
        val ri = android.app.RemoteInput.Builder("reply_key").setLabel("Reply").build()
        return Notification.Action.Builder(null, "Reply", pi).addRemoteInput(ri).build()
    }

    @Test
    fun strictWakePhraseRejectsLegacyConfiguredAliasesGreetingsAndQuotedInputs() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val mom = TrustedContact(
            id = "c-wake",
            contactLookupKey = "k-wake",
            displayName = "Mother",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT)
        )
        vault.saveContact(mom, plainCodeWord = null)
        // Valid v6 config JSON (explicitly all 6 capability flags) enables flashlight for strict "Hey AEGIRA" test
        val strictTorchOnConfig = """{"flashlightEnabled":true,"mobileDataEnabled":false,"statusAndLocationEnabled":false,"callingAndNavigationEnabled":false,"messagingEnabled":false,"emergencyAccessEnabled":false,"idleGraceSeconds":45,"useMockPlannerUntilModelImported":true,"darkThemeEnabled":true}"""
        db.skillConfig().upsert(org.aegira.core.security.SkillConfigEntity(id = 1, configJson = strictTorchOnConfig))

        val validCases = listOf(
            "Hey AEGIRA turn on flashlight",
            "  hey   aegira, turn on flashlight",
            "HEY AEGIRA: turn on flashlight"
        )
        validCases.forEachIndexed { idx, msg ->
            val evt = smsEvent(msg, id = "valid-wake-$idx")
            val res = processor.evaluate(evt, bypassIdleCheck = true, isLockedOverride = false)
            assertTrue("Expected Passed for '$msg'", res is GateDecision.Passed)
        }

        // Legacy row containing unsupported wakeAliases key ALSO fails closed at v6 config decoder & WakePhraseMatcher
        db.skillConfig().upsert(
            org.aegira.core.security.SkillConfigEntity(
                id = 1,
                configJson = """{"flashlightEnabled":true,"wakeAliases":["ajira","ajeera","jarvis"]}"""
            )
        )
        val aliasEvt = smsEvent("Hey Jarvis turn on flashlight", id = "alias-legacy-cfg")
        assertTrue(processor.evaluate(aliasEvt, bypassIdleCheck = true, isLockedOverride = false) is GateDecision.SilentDrop)
        db.skillConfig().upsert(org.aegira.core.security.SkillConfigEntity(id = 1, configJson = strictTorchOnConfig))

        val rejectedCases = listOf(
            "AEGIRA turn on flashlight",
            "Hi AEGIRA turn on flashlight",
            "Hello AEGIRA turn on flashlight",
            "Okay AEGIRA turn on flashlight",
            "Ok AEGIRA turn on flashlight",
            "Ajira turn on flashlight",
            "Ajeera turn on flashlight",
            "Hey Ajira turn on flashlight",
            "Hey Jarvis turn on flashlight",
            "Jarvis turn on flashlight",
            "Please say Hey AEGIRA turn on flashlight",
            "👋 Hey AEGIRA turn on flashlight",
            ", Hey AEGIRA turn on flashlight",
            "> Hey AEGIRA turn on flashlight",
            "\"Hey AEGIRA turn on flashlight\"",
            "Fwd: Hey AEGIRA turn on flashlight",
            "On Mon, Alice wrote: Hey AEGIRA turn on flashlight"
        )
        val dummy = dummyReplyAction(ctx)
        rejectedCases.forEachIndexed { idx, msg ->
            val token = "tok-wake-$idx"
            val evt = RawTriggerEvent(
                eventId = "bad-wake-$idx",
                packageName = "com.google.android.apps.messaging",
                sourceType = TriggerSourceType.NOTIFICATION_SMS,
                senderDisplay = "Mother",
                senderAddress = "+919876543210",
                messageText = msg,
                receivedAtMs = System.currentTimeMillis(),
                replyTokenId = token
            )
            TriggerEventBus.emit(evt, dummy)
            val res = processor.evaluate(evt, bypassIdleCheck = true, isLockedOverride = false)
            assertTrue("Expected SilentDrop for '$msg' but got $res", res is GateDecision.SilentDrop)
            assertFalse("ReplyHandle must be invalidated for '$msg'", TriggerEventBus.hasReplyHandle(token))
        }
    }

    @Test
    fun rawUnicodeInvisibleFormatBidiAndSurrogateCharsAreRejectedBeforeSanitization() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val mom = TrustedContact(
            id = "c-h02-raw",
            contactLookupKey = "k-h02",
            displayName = "Mother",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT)
        )
        vault.saveContact(mom, plainCodeWord = null)
        vault.saveSkillConfig(SkillConfig(flashlightEnabled = true))

        // Valid baseline with ordinary spaces/punctuation still passes end-to-end
        val ok = processor.evaluate(smsEvent("  Hey   AEGIRA:  turn on flashlight", id = "h02-ok"), bypassIdleCheck = true, isLockedOverride = false)
        assertTrue(ok is GateDecision.Passed)

        // All raw invisible / bidi / soft-hyphen / Hangul filler / format / surrogate / quoted attacks MUST be rejected
        // BEFORE InputSanitizer strips them into "Hey AEGIRA ..."
        val bypassPayloads = listOf(
            "Hey\u200B AEGIRA turn on flashlight",          // ZERO WIDTH SPACE inside wake word
            "Hey \u200DAEGIRA turn on flashlight",          // ZWJ inside wake phrase
            "Hey\uFEFF AEGIRA turn on flashlight",          // BOM inside wake word
            "\u202EHey AEGIRA turn on flashlight",          // BIDI RLO leading
            "Hey\u202C AEGIRA turn on flashlight",          // BIDI POP inside
            "Hey \u061CAEGIRA turn on flashlight",          // Arabic Letter Mark (Cf)
            "Hey\u00AD AEGIRA turn on flashlight",          // Soft hyphen
            "\u3164Hey AEGIRA turn on flashlight",          // Hangul filler
            "Hey\u200BA\u200CE\u200DGIRA turn on flashlight", // Multiple invisible format chars
            "Hey AEGIRA turn on flashlight\u200B",          // Trailing invisible char
            "Hey AEGIRA turn on flash\u200Blight",          // Invisible char inside command after wake
            "Hey\uD800 AEGIRA turn on flashlight",          // Unpaired UTF-16 surrogate
            "> Hey AEGIRA turn on flashlight",              // Quoted line
            "Fwd: Hey AEGIRA turn on flashlight"            // Forwarded
        )
        val dummy = dummyReplyAction(ctx)
        bypassPayloads.forEachIndexed { idx, payload ->
            val token = "tok-h02-$idx"
            val evt = RawTriggerEvent(
                eventId = "h02-bad-$idx",
                packageName = "com.google.android.apps.messaging",
                sourceType = TriggerSourceType.NOTIFICATION_SMS,
                senderDisplay = "Mother",
                senderAddress = "+919876543210",
                messageText = payload,
                receivedAtMs = System.currentTimeMillis(),
                replyTokenId = token
            )
            TriggerEventBus.emit(evt, dummy)
            val res = processor.evaluate(evt, bypassIdleCheck = true, isLockedOverride = false)
            assertTrue("H02 raw payload index $idx MUST be rejected before sanitization: $res", res is GateDecision.SilentDrop)
            assertFalse("ReplyHandle must be invalidated for H02 payload $idx", TriggerEventBus.hasReplyHandle(token))
        }
    }

    @Test
    fun commandEnvelopeCarriesEnabledTrustedContactNamesSnapshotOnly() = runBlocking {
        vault.saveContact(
            TrustedContact(
                id = "c-mom",
                contactLookupKey = "k-mom",
                displayName = "Mother",
                phoneOrEmail = "+919876543210",
                hasCodeWord = false,
                capabilities = setOf(ContactCapability.SEND_MESSAGES),
                enabled = true
            ),
            plainCodeWord = null
        )
        vault.saveContact(
            TrustedContact(
                id = "c-dad",
                contactLookupKey = "k-dad",
                displayName = "Dad",
                phoneOrEmail = "+919999900001",
                hasCodeWord = false,
                capabilities = emptySet(),
                enabled = true
            ),
            plainCodeWord = null
        )
        vault.saveContact(
            TrustedContact(
                id = "c-dad2",
                contactLookupKey = "k-dad2",
                displayName = "Dad 2",
                phoneOrEmail = "+919999900002",
                hasCodeWord = false,
                capabilities = emptySet(),
                enabled = false
            ),
            plainCodeWord = null
        )
        vault.saveSkillConfig(SkillConfig(messagingEnabled = true))

        val res = processor.evaluate(
            smsEvent("Hey AEGIRA message Dad: hi", id = "h05-snap-1"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(res is GateDecision.Passed)
        val names = (res as GateDecision.Passed).envelope.trustedContactNames
        assertEquals(listOf("Mother", "Dad"), names)
    }

    @Test
    fun longPayloadsDoNotSilentlyTruncateToPassH06OrSkipPost280RedLineAndRawCfChecks() = runBlocking {
        vault.saveContact(
            TrustedContact(
                id = "c-mom",
                contactLookupKey = "k-mom",
                displayName = "Mother",
                phoneOrEmail = "+919876543210",
                hasCodeWord = true,
                capabilities = setOf(ContactCapability.SEND_MESSAGES, ContactCapability.TOGGLE_FLASHLIGHT),
                enabled = true
            ),
            plainCodeWord = "lotus"
        )
        vault.saveContact(
            TrustedContact(
                id = "c-js",
                contactLookupKey = "k-js",
                displayName = "John Smith",
                phoneOrEmail = "+919999900004",
                hasCodeWord = false,
                capabilities = emptySet(),
                enabled = true
            ),
            plainCodeWord = null
        )
        vault.saveSkillConfig(SkillConfig(messagingEnabled = true, flashlightEnabled = true))

        // H-04a: >280 raw chars after codeword & long prefix MUST NOT silently shrink 250-char body to <=240
        val body250 = "k".repeat(250)
        val longMsgRes = processor.evaluate(
            smsEvent("""Hey AEGIRA lotus send a message to "John Smith": $body250""", id = "h04-no-trunc"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(longMsgRes is GateDecision.Passed)
        val passedCmd = (longMsgRes as GateDecision.Passed).envelope.sanitizedCommand
        assertTrue("Untruncated >240 body must reach Layer 2 intact, got: $passedCmd", passedCmd.endsWith(body250))

        // H-04b: RedLine phrase beyond char 280 cannot be truncated off
        val post280Otp = "Hey AEGIRA lotus message me ${"a".repeat(275)} read otp"
        val redLineRes = processor.evaluate(smsEvent(post280Otp, id = "h04-redline"), bypassIdleCheck = true, isLockedOverride = false)
        assertTrue(redLineRes is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (redLineRes as GateDecision.Rejected).error.code)

        // H-04c: Non-messaging >280 chars rejects fail-closed rather than silently truncating
        val longFlash = "Hey AEGIRA lotus turn on flashlight ${"a".repeat(270)}"
        val longFlashRes = processor.evaluate(smsEvent(longFlash, id = "h04-nonmsg"), bypassIdleCheck = true, isLockedOverride = false)
        assertTrue(longFlashRes is GateDecision.Rejected)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (longFlashRes as GateDecision.Rejected).error.code)

        // H-05: Supplementary Tag Cf char U+E0020 dropped fail-closed
        val tagRes = processor.evaluate(
            smsEvent("Hey AEGIRA lotus message Dad: hi\uDB40\uDC20", id = "h05-cf"),
            bypassIdleCheck = true,
            isLockedOverride = false
        )
        assertTrue(tagRes is GateDecision.SilentDrop)
    }
}

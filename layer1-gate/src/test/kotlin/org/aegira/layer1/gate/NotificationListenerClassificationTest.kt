package org.aegira.layer1.gate

import android.app.Notification
import android.content.Context
import android.os.Bundle
import android.service.notification.StatusBarNotification
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.KeystoreCipher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.annotation.Config
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

private class NotificationTestCipher : KeystoreCipher("notif_test") {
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

class TestableNotificationListenerService : AegiraNotificationListenerService() {
    var fakeDefaultSmsPkg: String? = null
    override fun resolveDefaultSmsPackage(): String? = fakeDefaultSmsPkg
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35])
class NotificationListenerClassificationTest {

    @Test
    fun packageClassificationRejectsSmsSubstringsAndRequiresExactDefaultSmsMatch() {
        val googleMessages = "com.google.android.apps.messaging"

        // Signal (org.thoughtcrime.securesms contains "sms"!) MUST NEVER become NOTIFICATION_SMS
        assertEquals(
            TriggerSourceType.NOTIFICATION_CHAT,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "org.thoughtcrime.securesms",
                defaultSmsPackage = googleMessages,
                notificationCategory = Notification.CATEGORY_MESSAGE
            )
        )
        assertNotEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "org.thoughtcrime.securesms",
                defaultSmsPackage = googleMessages,
                notificationCategory = null
            )
        )

        // Arbitrary third-party packages with "sms", "mms", or "messaging" MUST NEVER become NOTIFICATION_SMS
        assertNotEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "com.example.chatmessaging",
                defaultSmsPackage = googleMessages,
                notificationCategory = Notification.CATEGORY_MESSAGE
            )
        )
        assertNotEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "com.spoof.mysms",
                defaultSmsPackage = googleMessages,
                notificationCategory = null
            )
        )
        assertNotEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "com.spoof.mmsclient",
                defaultSmsPackage = googleMessages,
                notificationCategory = null
            )
        )

        // WhatsApp and Email remain separated
        assertEquals(
            TriggerSourceType.NOTIFICATION_CHAT,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "com.whatsapp",
                defaultSmsPackage = googleMessages,
                notificationCategory = Notification.CATEGORY_MESSAGE
            )
        )
        assertEquals(
            TriggerSourceType.NOTIFICATION_EMAIL,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "com.google.android.gm",
                defaultSmsPackage = googleMessages,
                notificationCategory = Notification.CATEGORY_EMAIL
            )
        )

        // Exact default SMS package match -> NOTIFICATION_SMS
        assertEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = googleMessages,
                defaultSmsPackage = googleMessages,
                notificationCategory = Notification.CATEGORY_MESSAGE
            )
        )

        // Missing/unavailable default SMS package fails conservatively (never grants NOTIFICATION_SMS)
        assertNotEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = googleMessages,
                defaultSmsPackage = null,
                notificationCategory = Notification.CATEGORY_MESSAGE
            )
        )
        assertNotEquals(
            TriggerSourceType.NOTIFICATION_SMS,
            AegiraNotificationListenerService.classifyNotificationSource(
                pkg = "com.example.sms",
                defaultSmsPackage = "",
                notificationCategory = null
            )
        )
    }

    @Test
    fun postedSignalNotificationCannotEscalateToCarrierSmsWhenSmsFallbackDisabled() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val controller = Robolectric.buildService(TestableNotificationListenerService::class.java).create()
        val service = controller.get()
        service.fakeDefaultSmsPkg = "com.google.android.apps.messaging"

        TriggerEventBus.clearAllReplyHandles()

        val signalNotif = Notification.Builder(ctx, "ch")
            .setContentTitle("Mom")
            .setSubText("+919876543210")
            .setContentText("Hey AEGIRA status")
            .setCategory(Notification.CATEGORY_MESSAGE)
            .build()
        val sbnSignal = StatusBarNotification(
            "org.thoughtcrime.securesms",
            "org.thoughtcrime.securesms",
            1,
            null,
            1000,
            0,
            0,
            signalNotif,
            android.os.Process.myUserHandle(),
            System.currentTimeMillis()
        )

        val signalDeferred = async(start = CoroutineStart.UNDISPATCHED) {
            TriggerEventBus.incomingEvents().first()
        }
        service.onNotificationPosted(sbnSignal)
        val collectedSignal = withTimeout(2_000L) { signalDeferred.await() }
        assertEquals(TriggerSourceType.NOTIFICATION_CHAT, collectedSignal.sourceType)

        // Default SMS app receives NOTIFICATION_SMS; missing default fails conservatively
        val smsNotif = Notification.Builder(ctx, "ch")
            .setContentTitle("Mom")
            .setSubText("+919876543210")
            .setContentText("Hey AEGIRA status")
            .setCategory(Notification.CATEGORY_MESSAGE)
            .build()
        val sbnSms = StatusBarNotification(
            "com.google.android.apps.messaging",
            "com.google.android.apps.messaging",
            2,
            null,
            1001,
            0,
            0,
            smsNotif,
            android.os.Process.myUserHandle(),
            System.currentTimeMillis()
        )
        val smsDeferred = async(start = CoroutineStart.UNDISPATCHED) {
            TriggerEventBus.incomingEvents().first()
        }
        service.onNotificationPosted(sbnSms)
        val collectedSms = withTimeout(2_000L) { smsDeferred.await() }
        assertEquals(TriggerSourceType.NOTIFICATION_SMS, collectedSms.sourceType)

        service.fakeDefaultSmsPkg = null
        val noDefaultDeferred = async(start = CoroutineStart.UNDISPATCHED) {
            TriggerEventBus.incomingEvents().first()
        }
        service.onNotificationPosted(sbnSms)
        val collectedNoDefault = withTimeout(2_000L) { noDefaultDeferred.await() }
        assertNotEquals(TriggerSourceType.NOTIFICATION_SMS, collectedNoDefault.sourceType)

        // Evaluate Signal notification through real Layer1GateProcessor + DeterministicResponder with allowSmsFallback = false
        val db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java).allowMainThreadQueries().build()
        try {
            val vault = AegiraVaultRepository(db, NotificationTestCipher())
            vault.saveContact(
                TrustedContact(
                    id = "c-mom",
                    contactLookupKey = "k1",
                    displayName = "Mom",
                    phoneOrEmail = "+919876543210",
                    hasCodeWord = false,
                    capabilities = setOf(ContactCapability.READ_PHONE_STATUS, ContactCapability.SEND_MESSAGES),
                    allowSmsFallback = false
                ),
                plainCodeWord = null
            )
            vault.saveSkillConfig(SkillConfig(statusAndLocationEnabled = true, messagingEnabled = true))

            val decision = Layer1GateProcessor(ctx, vault).evaluate(collectedSignal, bypassIdleCheck = true, isLockedOverride = false)
            assertTrue(decision is GateDecision.Passed)
            val passed = decision as GateDecision.Passed

            var smsAttempts = 0
            val responder = DeterministicResponder(
                context = ctx,
                remoteInputDispatcher = { _, _ -> false },
                smsDispatcher = { _, _ ->
                    smsAttempts++
                    true
                }
            )
            val replyRes = responder.sendAuthorizedReply(
                sourceType = collectedSignal.sourceType,
                replyTokenId = passed.replyTokenId,
                fallbackPhoneNumber = passed.contact.phoneOrEmail,
                messageText = "AEGIRA status: Battery 90%",
                isGroupConversation = false,
                senderIdentityVerified = passed.senderIdentityVerified,
                liveAuthCheck = {
                    vault.resolveLiveAuthorization(
                        contactId = passed.contact.id,
                        isDeviceLocked = false,
                        expectedCodeWordHash = passed.codeWordHashSnapshot,
                        expectedPolicyRevision = passed.policyRevision
                    )?.authorization
                }
            )
            assertTrue(replyRes is ReplyDispatchResult.Withheld)
            assertEquals(0, smsAttempts)
        } finally {
            db.close()
        }
    }
}

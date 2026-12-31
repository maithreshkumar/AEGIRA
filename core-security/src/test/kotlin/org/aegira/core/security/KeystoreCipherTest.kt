package org.aegira.core.security

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35])
class KeystoreCipherTest {

    @Test
    fun securityLevelClassificationDistinguishesHardwareSoftwareUnknownAndInvalidated() {
        val strongBox = KeystoreCipher.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_STRONGBOX)
        assertEquals(KeystoreBackingLevel.HARDWARE_STRONGBOX, strongBox.backingLevel)
        assertTrue(strongBox.isVerifiedHardwareBacked)
        assertEquals(null, strongBox.warningMessage)

        val tee = KeystoreCipher.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
        assertEquals(KeystoreBackingLevel.HARDWARE_TRUSTED_ENVIRONMENT, tee.backingLevel)
        assertTrue(tee.isVerifiedHardwareBacked)
        assertEquals(null, tee.warningMessage)

        val unknownSecure = KeystoreCipher.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE)
        assertEquals(KeystoreBackingLevel.HARDWARE_TRUSTED_ENVIRONMENT, unknownSecure.backingLevel)
        assertTrue(unknownSecure.isVerifiedHardwareBacked)

        val software = KeystoreCipher.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_SOFTWARE)
        assertEquals(KeystoreBackingLevel.SOFTWARE_BACKED, software.backingLevel)
        assertFalse(software.isVerifiedHardwareBacked)
        assertNotNull(software.warningMessage)

        val unknown = KeystoreCipher.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_UNKNOWN)
        assertEquals(KeystoreBackingLevel.UNKNOWN_UNAVAILABLE, unknown.backingLevel)
        assertFalse(unknown.isVerifiedHardwareBacked)
        assertNotNull(unknown.warningMessage)

        val legacyHw = KeystoreCipher.classifyLegacyHardwareFlag(true)
        assertEquals(KeystoreBackingLevel.HARDWARE_BACKED, legacyHw.backingLevel)
        assertTrue(legacyHw.isVerifiedHardwareBacked)

        val legacySw = KeystoreCipher.classifyLegacyHardwareFlag(false)
        assertEquals(KeystoreBackingLevel.SOFTWARE_BACKED, legacySw.backingLevel)
        assertFalse(legacySw.isVerifiedHardwareBacked)
        assertNotNull(legacySw.warningMessage)

        val invalidated = KeystoreCipher.invalidatedStatus()
        assertEquals(KeystoreBackingLevel.UNKNOWN_UNAVAILABLE, invalidated.backingLevel)
        assertFalse(invalidated.isVerifiedHardwareBacked)
        assertTrue(invalidated.keyInvalidated)
        assertNotNull(invalidated.warningMessage)
    }

    @Test
    fun missingAndroidKeyStoreReportsUnknownAndDoesNotClaimHardware() {
        val cipher = KeystoreCipher("robolectric_unavailable_alias")
        val status = cipher.inspectKeySecurity()
        assertEquals(KeystoreBackingLevel.UNKNOWN_UNAVAILABLE, status.backingLevel)
        assertFalse(status.isVerifiedHardwareBacked)
        assertNotNull(status.warningMessage)
    }

    @Test
    fun cipherAndVaultDoNotSwallowAeadBadTagOrKeyInvalidation() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val rng = SecureRandom()

        val realAesCipher = object : KeystoreCipher("bad_tag_test") {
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

        // Tampered GCM ciphertext MUST throw AEADBadTagException cleanly
        val ctBytes = Base64.decode(realAesCipher.encrypt("Secret Contact"), Base64.NO_WRAP)
        ctBytes[ctBytes.lastIndex] = (ctBytes[ctBytes.lastIndex].toInt() xor 0xFF).toByte()
        val tampered = Base64.encodeToString(ctBytes, Base64.NO_WRAP)
        try {
            realAesCipher.decrypt(tampered)
            fail("Tampered ciphertext must throw AEADBadTagException")
        } catch (_: AEADBadTagException) {
            // Expected
        }

        // Vault fails closed on tampered ciphertext AND exposes explicit integrity warning
        val db = Room.inMemoryDatabaseBuilder(ctx, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            db.trustedContacts().upsert(
                TrustedContactEntity(
                    id = "c-tampered",
                    contactLookupKey = "k1",
                    displayNameEnc = tampered,
                    phoneOrEmailEnc = realAesCipher.encrypt("+919876543210"),
                    codeWordHash = null,
                    permissionNoteEnc = "",
                    capabilitiesJson = "[\"TOGGLE_FLASHLIGHT\",\"SEND_MESSAGES\"]",
                    allowSmsFallback = true,
                    needsPermissionReview = false,
                    enabled = true
                )
            )
            val repo = AegiraVaultRepository(db, realAesCipher)
            val loaded = repo.getEnabledContactsWithHashes()
            assertEquals(1, loaded.size)
            assertFalse(loaded.first().first.enabled)
            assertTrue(loaded.first().first.capabilities.isEmpty())
            assertFalse(loaded.first().first.allowSmsFallback)
            assertNotNull(repo.cipherIntegrityWarning.value)

            // KeyPermanentlyInvalidatedException propagates from KeystoreCipher ops and surfaces warning in vault
            val invalidatedCipher = object : KeystoreCipher("invalidated_test") {
                override fun encrypt(plainText: String): String {
                    throw KeyPermanentlyInvalidatedException("Key invalidated")
                }

                override fun decrypt(encoded: String): String {
                    throw KeyPermanentlyInvalidatedException("Key invalidated")
                }

                override fun inspectKeySecurity(): KeystoreSecurityStatus = invalidatedStatus()
            }
            try {
                invalidatedCipher.decrypt(tampered)
                fail("KeyPermanentlyInvalidatedException must propagate")
            } catch (_: KeyPermanentlyInvalidatedException) {
                // Expected
            }
            assertTrue(invalidatedCipher.inspectKeySecurity().keyInvalidated)

            val invalidatedRepo = AegiraVaultRepository(db, invalidatedCipher)
            invalidatedRepo.getEnabledContactsWithHashes()
            assertTrue(invalidatedRepo.cipherIntegrityWarning.value!!.contains("invalidated", ignoreCase = true))
        } finally {
            db.close()
        }
    }
}

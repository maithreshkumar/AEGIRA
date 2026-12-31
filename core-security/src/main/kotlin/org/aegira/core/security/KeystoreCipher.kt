package org.aegira.core.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

enum class KeystoreBackingLevel {
    HARDWARE_STRONGBOX,
    HARDWARE_TRUSTED_ENVIRONMENT,
    HARDWARE_BACKED,
    SOFTWARE_BACKED,
    UNKNOWN_UNAVAILABLE
}

data class KeystoreSecurityStatus(
    val backingLevel: KeystoreBackingLevel,
    val isVerifiedHardwareBacked: Boolean,
    val keyInvalidated: Boolean = false,
    val summary: String,
    val warningMessage: String?
)

/**
 * Android Keystore AES-256-GCM encryption for trusted contact records.
 * Verifies key backing accurately via Android [KeyInfo] without claiming hardware protection
 * unless confirmed, and propagates [javax.crypto.AEADBadTagException] and
 * [KeyPermanentlyInvalidatedException] rather than swallowing authentication failures.
 */
open class KeystoreCipher(private val alias: String = "aegira_master_aes_key") {

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(alias, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    open fun encrypt(plainText: String): String {
        if (plainText.isEmpty()) return ""
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ct, 0, combined, iv.size, ct.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    open fun decrypt(encoded: String): String {
        if (encoded.isEmpty()) return ""
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        val iv = combined.copyOfRange(0, GCM_IV_LENGTH_BYTES)
        val ct = combined.copyOfRange(GCM_IV_LENGTH_BYTES, combined.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    open fun inspectKeySecurity(): KeystoreSecurityStatus {
        return try {
            val key = getOrCreateKey()
            // Verify the key is actually usable for encryption before inspecting KeyInfo so
            // permanently invalidated keys are surfaced honestly rather than masked.
            Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, key)
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                classifySecurityLevel(info.securityLevel)
            } else {
                @Suppress("DEPRECATION")
                classifyLegacyHardwareFlag(info.isInsideSecureHardware)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            invalidatedStatus()
        } catch (_: Throwable) {
            unknownStatus("Android Keystore hardware backing could not be verified on this environment.")
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH_BYTES = 12
        private const val GCM_TAG_LENGTH_BITS = 128

        fun classifySecurityLevel(securityLevel: Int): KeystoreSecurityStatus = when (securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeystoreSecurityStatus(
                backingLevel = KeystoreBackingLevel.HARDWARE_STRONGBOX,
                isVerifiedHardwareBacked = true,
                summary = "Hardware-backed Keystore (StrongBox)",
                warningMessage = null
            )
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> KeystoreSecurityStatus(
                backingLevel = KeystoreBackingLevel.HARDWARE_TRUSTED_ENVIRONMENT,
                isVerifiedHardwareBacked = true,
                summary = "Hardware-backed Keystore (TEE)",
                warningMessage = null
            )
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> softwareStatus()
            else -> unknownStatus("Keystore reported unknown security level ($securityLevel).")
        }

        fun classifyLegacyHardwareFlag(isInsideSecureHardware: Boolean): KeystoreSecurityStatus =
            if (isInsideSecureHardware) {
                KeystoreSecurityStatus(
                    backingLevel = KeystoreBackingLevel.HARDWARE_BACKED,
                    isVerifiedHardwareBacked = true,
                    summary = "Hardware-backed Keystore verified",
                    warningMessage = null
                )
            } else {
                softwareStatus()
            }

        fun softwareStatus(): KeystoreSecurityStatus = KeystoreSecurityStatus(
            backingLevel = KeystoreBackingLevel.SOFTWARE_BACKED,
            isVerifiedHardwareBacked = false,
            summary = "Software-backed Android Keystore",
            warningMessage = "Device Keystore key is software-backed rather than isolated secure hardware. AEGIRA still encrypts local contact records, with reduced protection against privileged extraction."
        )

        fun unknownStatus(reason: String = "Hardware backing status unavailable."): KeystoreSecurityStatus = KeystoreSecurityStatus(
            backingLevel = KeystoreBackingLevel.UNKNOWN_UNAVAILABLE,
            isVerifiedHardwareBacked = false,
            summary = "Keystore backing unverified",
            warningMessage = reason
        )

        fun invalidatedStatus(): KeystoreSecurityStatus = KeystoreSecurityStatus(
            backingLevel = KeystoreBackingLevel.UNKNOWN_UNAVAILABLE,
            isVerifiedHardwareBacked = false,
            keyInvalidated = true,
            summary = "Keystore key invalidated",
            warningMessage = "Android Keystore key was permanently invalidated. Encrypted contact data cannot be unlocked until contacts are re-verified."
        )
    }
}

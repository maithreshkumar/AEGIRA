package org.aegira.core.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityPrimitivesTest {

    @Test
    fun sanitizerStripsZeroWidthAndBidiControlsAndCapsLength() {
        val sneaky = "Hey\u200B \u202EAEGIRA\uFEFF,   turn\u0007 on   flashlight"
        val cleaned = InputSanitizer.sanitize(sneaky)
        assertEquals("Hey AEGIRA, turn on flashlight", cleaned)

        val huge = "a".repeat(500)
        assertEquals(InputSanitizer.MAX_COMMAND_LENGTH, InputSanitizer.sanitize(huge).length)
    }

    @Test
    fun wakePhraseMatchesAliasesAndIgnoresNormalMessages() {
        assertEquals("turn on mobile data", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA, turn on mobile data"))
        assertEquals("call me.", WakePhraseMatcher.extractCommandIfInvoked("Hey, Ajira, call me."))
        assertEquals("send location", WakePhraseMatcher.extractCommandIfInvoked("hi ajeera send location"))
        assertEquals("turn on flashlight", WakePhraseMatcher.extractCommandIfInvoked("👋 Hey, AEGIRA turn on flashlight"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Ok Ajira"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey mom, coming home in 10 mins"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("I installed AEGIRA today"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Aegiras app is neat"))
    }

    @Test
    fun ephemeralPinZeroesCharArrayAndRedactsToString() {
        val raw = "4829".toCharArray()
        val pin = EphemeralPin(raw)
        assertEquals("EphemeralPin([REDACTED])", pin.toString())

        var capturedRef: CharArray? = null
        val result = pin.useChars { chars ->
            capturedRef = chars
            String(chars)
        }
        assertEquals("4829", result)
        assertTrue(pin.isCleared)
        assertTrue(capturedRef!!.all { it == '\u0000' })
    }

    @Test
    fun ephemeralPinZeroesEvenOnException() {
        val pin = EphemeralPin("1234".toCharArray())
        var captured: CharArray? = null
        runCatching {
            pin.useChars { chars ->
                captured = chars
                throw RuntimeException("simulated failure")
            }
        }
        assertTrue(pin.isCleared)
        assertTrue(captured!!.all { it == '\u0000' })
    }

    @Test
    fun redLinePolicyBlocksBankingOtpAndUrls() {
        assertTrue(RedLinePolicy.isPackageBlocked("com.google.android.apps.nbu.paisa.user"))
        assertTrue(RedLinePolicy.isPackageBlocked("com.example.mybank"))
        assertFalse(RedLinePolicy.isPackageBlocked("com.android.systemui"))

        assertNotNull(RedLinePolicy.findBlockedPhraseInCommand("read my OTP and reply"))
        assertNotNull(RedLinePolicy.findBlockedPhraseInCommand("open https://evil.example"))
        assertNull(RedLinePolicy.findBlockedPhraseInCommand("turn on flashlight and send location"))
    }

    @Test
    fun replayLimiterBlocksDuplicatesAndTracksUnlockCooldown() {
        val limiter = ReplayAndRateLimiter(replayWindowMs = 60_000L, maxCommandsPerMinute = 2, unlockCooldownMs = 600_000L)
        assertTrue(limiter.allowCommand("evt1", nowMs = 1_000L))
        assertFalse(limiter.allowCommand("evt1", nowMs = 2_000L))
        assertTrue(limiter.allowCommand("evt2", nowMs = 3_000L))
        assertFalse(limiter.allowCommand("evt3", nowMs = 4_000L))

        assertEquals(0L, limiter.remainingUnlockCooldownMinutes(10_000L))
        limiter.recordUnlockAttempt(10_000L)
        assertEquals(10L, limiter.remainingUnlockCooldownMinutes(10_000L))
        assertEquals(0L, limiter.remainingUnlockCooldownMinutes(610_000L))
    }
}

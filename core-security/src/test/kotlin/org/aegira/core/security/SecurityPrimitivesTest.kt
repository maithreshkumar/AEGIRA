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
    fun wakePhraseEnforcesStrictHeyAegiraSpecificationAndRejectsBypasses() {
        // 1-4: Valid "Hey AEGIRA" forms (case variations, normal whitespace, post-phrase punctuation)
        assertEquals("turn on mobile data", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA, turn on mobile data"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("hey aegira status"))
        assertEquals("turn on flashlight", WakePhraseMatcher.extractCommandIfInvoked("HEY AEGIRA turn on flashlight"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("   HeY   AeGiRa\tstatus"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Hey\nAEGIRA status"))
        assertEquals("call mom", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA: call mom"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA! status"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA - status"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA,"))
        assertEquals("status", WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA!!!"))

        // 5-7: Bare AEGIRA, alternate greetings, phonetic aliases rejected
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("AEGIRA"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hi AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hello AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Okay AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Ok AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Dear AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Ajeera status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Ajira status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey Ajeera status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey Ajira status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey, Ajira, call me."))

        // 9-10: Mid-sentence, quoted/forwarded, leading punctuation/emojis, suffix/split bypasses rejected
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey mom, coming home in 10 mins"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("I installed AEGIRA today"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Wait Hey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Aegiras app is neat"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRAs status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA_2 status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey AEGIRA/evil"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey, AEGIRA turn on flashlight"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("👋 Hey AEGIRA turn on flashlight"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("> Hey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("\"Hey AEGIRA status\""))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Fwd: Hey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked(", Hey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("!Hey AEGIRA status"))

        // 11: Null, empty, blank, malformed control/bidi/surrogate/punctuation-flood inputs handled safely
        assertNull(WakePhraseMatcher.extractCommandIfInvoked(null))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked(""))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("   \t\n  "))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("\u0000Hey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("\u001FHey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("\u202EHey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("\u061CHey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey\u00AD AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("Hey\u200BAEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("\uD800Hey AEGIRA status"))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked("!".repeat(5_000) + " Hey AEGIRA status"))
    }

    @Test
    fun ephemeralPinOwnsAndZeroesCallerCharArrayWithoutCopy() {
        val raw = "4829".toCharArray()
        val pin = EphemeralPin(raw)
        assertEquals("EphemeralPin([REDACTED])", pin.toString())

        var capturedRef: CharArray? = null
        val result = pin.useChars { chars ->
            capturedRef = chars
            assertTrue(chars === raw)
            String(chars)
        }
        assertEquals("4829", result)
        assertTrue(pin.isCleared)
        assertTrue(capturedRef!!.all { it == '\u0000' })
        assertTrue(raw.all { it == '\u0000' })
    }

    @Test
    fun ephemeralPinZeroesEvenOnException() {
        val raw = "1234".toCharArray()
        val pin = EphemeralPin(raw)
        var captured: CharArray? = null
        runCatching {
            pin.useChars { chars ->
                captured = chars
                throw RuntimeException("simulated failure")
            }
        }
        assertTrue(pin.isCleared)
        assertTrue(captured!!.all { it == '\u0000' })
        assertTrue(raw.all { it == '\u0000' })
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
    fun replayLimiterBlocksDuplicatesAndFloodRate() {
        val limiter = ReplayAndRateLimiter(replayWindowMs = 60_000L, maxCommandsPerMinute = 2)
        assertTrue(limiter.allowCommand("evt1", nowMs = 1_000L))
        assertFalse(limiter.allowCommand("evt1", nowMs = 2_000L))
        assertTrue(limiter.allowCommand("evt2", nowMs = 3_000L))
        assertFalse(limiter.allowCommand("evt3", nowMs = 4_000L))
    }

    @Test
    fun supplementaryCfTagCharactersAreRejectedRawAndStrippedInSanitizer() {
        val tagSpoof = "Hey AEGIRA message Dad: hi\uDB40\uDC20\uDB40\uDC68"
        assertTrue(InputSanitizer.containsProhibitedRawChars(tagSpoof))
        assertNull(WakePhraseMatcher.extractCommandIfInvoked(tagSpoof))
        assertEquals("Hey AEGIRA message Dad: hi", InputSanitizer.sanitize(tagSpoof))

        // Normal BMP/supplementary emojis like flashlight stay allowed
        val emojiCmd = "Hey AEGIRA turn on 🔦"
        assertFalse(InputSanitizer.containsProhibitedRawChars(emojiCmd))
        assertEquals("turn on 🔦", WakePhraseMatcher.extractCommandIfInvoked(emojiCmd))
    }
}

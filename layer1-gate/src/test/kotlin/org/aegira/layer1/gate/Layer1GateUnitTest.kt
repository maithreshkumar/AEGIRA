package org.aegira.layer1.gate

import org.aegira.core.model.ContactCapability
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.Sha256Verifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Layer1GateUnitTest {

    @Test
    fun pinRedactorScrubsSingleMultipleAlphanumericSpacedAndSuspiciousDigits() {
        val single = PinRedactor.extractAndRedact("unlock phone with password is 7391 and send location")
        assertTrue(single.unlockExplicitlyRequested)
        assertTrue(single.pinWasDetectedAndWiped)
        assertFalse(single.redactedCommand.contains("7391"))
        assertTrue(single.redactedCommand.contains("[PIN_REDACTED]"))

        val multi = PinRedactor.extractAndRedact("my pin is 1234 and backup passcode 5678")
        assertTrue(multi.unlockExplicitlyRequested)
        assertTrue(multi.pinWasDetectedAndWiped)
        assertFalse(multi.redactedCommand.contains("1234"))
        assertFalse(multi.redactedCommand.contains("5678"))
        assertEquals("my pin is [PIN_REDACTED] and backup passcode [PIN_REDACTED]", multi.redactedCommand)

        val alpha = PinRedactor.extractAndRedact("pass is A9x2K!")
        assertTrue(alpha.unlockExplicitlyRequested)
        assertTrue(alpha.pinWasDetectedAndWiped)
        assertFalse(alpha.redactedCommand.contains("A9x2K!"))

        val spaced = PinRedactor.extractAndRedact("pin: 4 8 2 9")
        assertTrue(spaced.unlockExplicitlyRequested)
        assertTrue(spaced.pinWasDetectedAndWiped)
        assertFalse(spaced.redactedCommand.contains("4 8 2 9"))

        val unlockDigits = PinRedactor.extractAndRedact("unlock 4829")
        assertTrue(unlockDigits.unlockExplicitlyRequested)
        assertTrue(unlockDigits.pinWasDetectedAndWiped)
        assertFalse(unlockDigits.redactedCommand.contains("4829"))

        val numericOnly = PinRedactor.extractAndRedact("4829")
        assertTrue(numericOnly.unlockExplicitlyRequested)
        assertTrue(numericOnly.pinWasDetectedAndWiped)
        assertEquals("[PIN_REDACTED]", numericOnly.redactedCommand)

        val suspiciousEmbedded = PinRedactor.extractAndRedact("turn on flashlight 4829")
        assertFalse(suspiciousEmbedded.redactedCommand.contains("4829"))
        assertTrue(suspiciousEmbedded.redactedCommand.contains("[PIN_REDACTED]"))
    }

    @Test
    fun pinRedactorPreservesLegitimatePhoneNumbersForAuthorizedCallRequests() {
        val callLocal = PinRedactor.extractAndRedact("call 9876543210", allowPhoneNumberForCall = true)
        assertFalse(callLocal.unlockExplicitlyRequested)
        assertEquals("call 9876543210", callLocal.redactedCommand)

        val callIntl = PinRedactor.extractAndRedact("dial +91 98765 43210", allowPhoneNumberForCall = true)
        assertFalse(callIntl.unlockExplicitlyRequested)
        assertEquals("dial +91 98765 43210", callIntl.redactedCommand)
    }

    @Test
    fun contactMatcherEnforcesCodeWordForEmailAndRejectsUnverifiedSenders() {
        val momEmail = TrustedContact(
            id = "c1",
            displayName = "Mother",
            phoneOrEmail = "mother@example.com",
            hasCodeWord = true,
            capabilities = setOf(ContactCapability.SHARE_LOCATION),
            enabled = true
        )
        val hash = Sha256Verifier.hashString("lotus")

        // Spoofed display name without email or code word MUST fail
        assertNull(
            ContactMatcher.match("Mother", null, "send location", listOf(momEmail to hash))
        )
        // Contradictory email in senderAddress MUST fail even if display embeds Mother email
        assertNull(
            ContactMatcher.match("Mother <mother@example.com>", "attacker@evil.com", "lotus send location", listOf(momEmail to hash))
        )
        // Right email, wrong code word MUST fail
        assertNull(
            ContactMatcher.match("mother@example.com", "mother@example.com", "wrong send location", listOf(momEmail to hash))
        )
        // Right email + right code word anywhere in message succeeds and strips code word
        val ok = ContactMatcher.match("Mother <mother@example.com>", "mother@example.com", "send location lotus pls", listOf(momEmail to hash))
        assertNotNull(ok)
        assertTrue(ok!!.codeWordMatched)
        assertTrue(ok.addressVerified)
        assertEquals("send location pls", ok.commandWithoutCodeWord)
    }

    @Test
    fun fuzzyContactMatcherResolvesPartialAndTypoNames() {
        val contacts = listOf(
            org.aegira.core.model.PhoneContact("k1", "Siddharth Rao", "+919999900001"),
            org.aegira.core.model.PhoneContact("k2", "Mother Home", "+919999900002"),
            org.aegira.core.model.PhoneContact("k3", "Rahul Sharma", "+919999900003")
        )
        assertEquals("Siddharth Rao", ContactFuzzyMatcher.findBestMatches("sid", contacts).first().displayName)
        assertEquals("Mother Home", ContactFuzzyMatcher.findBestMatches("mothr", contacts).first().displayName)
        assertEquals("Rahul Sharma", ContactFuzzyMatcher.findBestMatches("rahul", contacts).first().displayName)
        assertTrue(ContactFuzzyMatcher.findBestMatches("brother", contacts).isEmpty())
    }

    @Test
    fun contactMatcherStripsInvisibleUnicodeAndRequiresVerifiedIdentityOrCodeWord() {
        val hash = Sha256Verifier.hashString("lotus")
        val roshanNoCode = TrustedContact(
            id = "c2",
            contactLookupKey = "k9",
            displayName = "Roshan",
            phoneOrEmail = "+91 98765 43210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT),
            enabled = true
        )
        val roshanWithCode = roshanNoCode.copy(hasCodeWord = true)

        // Display name alone without senderAddress and without code word MUST fail authentication
        assertNull(
            ContactMatcher.match(
                senderDisplay = "\u200E\u202ARoshan\u00A0\u202C",
                senderAddress = null,
                commandAfterWake = "turn on flashlight",
                contactsWithCodeHashes = listOf(roshanNoCode to null)
            )
        )
        // Unverified display name (even with invisible Unicode) succeeds when verified by code word
        val unverifiedWithCode = ContactMatcher.match(
            senderDisplay = "\u200E\u202ARoshan\u00A0\u202C",
            senderAddress = null,
            commandAfterWake = "lotus turn on flashlight",
            contactsWithCodeHashes = listOf(roshanWithCode to hash)
        )
        assertNotNull(unverifiedWithCode)
        assertFalse(unverifiedWithCode!!.addressVerified)
        assertTrue(unverifiedWithCode.codeWordMatched)

        // Contradictory phone address MUST fail even when display name matches
        assertNull(
            ContactMatcher.match(
                senderDisplay = "Roshan",
                senderAddress = "+14155550199",
                commandAfterWake = "lotus turn on flashlight",
                contactsWithCodeHashes = listOf(roshanWithCode to hash)
            )
        )

        // Phone address match works even when push display name differs
        val phoneMatch = ContactMatcher.match(
            senderDisplay = "~Roshan K",
            senderAddress = "+91\u200E9876543210",
            commandAfterWake = "turn on flashlight",
            contactsWithCodeHashes = listOf(roshanNoCode to null)
        )
        assertNotNull(phoneMatch)
        assertTrue(phoneMatch!!.addressVerified)

        // Short numeric string must NOT falsely match trailing phone digit
        assertNull(
            ContactMatcher.match(
                senderDisplay = "Stranger",
                senderAddress = "0",
                commandAfterWake = "turn on flashlight",
                contactsWithCodeHashes = listOf(roshanNoCode to null)
            )
        )
    }

    @Test
    fun quotedAndForwardedMessagesAreRejected() {
        assertTrue(QuotedMessageGuard.isQuotedOrForwarded("> Hey AEGIRA flashlight", "> Hey AEGIRA flashlight"))
        assertTrue(QuotedMessageGuard.isQuotedOrForwarded("\"Hey AEGIRA turn on torch\"", "\"Hey AEGIRA turn on torch\""))
        assertTrue(QuotedMessageGuard.isQuotedOrForwarded("Forwarded:\nHey AEGIRA status", "Forwarded: Hey AEGIRA status"))
        assertTrue(QuotedMessageGuard.isQuotedOrForwarded("On Mon, Alice wrote: Hey AEGIRA status", "On Mon, Alice wrote: Hey AEGIRA status"))
        assertFalse(QuotedMessageGuard.isQuotedOrForwarded("Hey AEGIRA turn on flashlight", "Hey AEGIRA turn on flashlight"))
    }
}

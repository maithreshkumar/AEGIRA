package org.aegira.layer1.gate

import org.aegira.core.model.ActionType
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
    fun pinRedactorScrubsPasscodeBeforeAiAndMarksClearedAfterUse() {
        val res = PinRedactor.extractAndRedact("unlock phone with password is 7391 and send location")
        assertTrue(res.unlockExplicitlyRequested)
        assertFalse(res.redactedCommand.contains("7391"))
        assertTrue(res.redactedCommand.contains("[PIN_REDACTED]"))
        assertNotNull(res.ephemeralPin)
        val seen = res.ephemeralPin!!.useChars { String(it) }
        assertEquals("7391", seen)
        assertTrue(res.ephemeralPin.isCleared)
    }

    @Test
    fun contactMatcherEnforcesCodeWordForEmailAntiSpoof() {
        val momEmail = TrustedContact(
            id = "c1",
            displayName = "Mother",
            phoneOrEmail = "mother@example.com",
            hasCodeWord = true,
            allowedActions = setOf(ActionType.SHARE_LOCATION_TO_REQUESTER),
            enabled = true
        )
        val hash = Sha256Verifier.hashString("lotus")

        // Spoofed display name without email or code word MUST fail
        assertNull(
            ContactMatcher.match("Mother", null, "send location", listOf(momEmail to hash))
        )
        // Right email, wrong code word MUST fail
        assertNull(
            ContactMatcher.match("mother@example.com", "mother@example.com", "wrong send location", listOf(momEmail to hash))
        )
        // Right email + right code word anywhere in message succeeds and strips code word
        val ok = ContactMatcher.match("Mother <mother@example.com>", "mother@example.com", "send location lotus pls", listOf(momEmail to hash))
        assertNotNull(ok)
        assertTrue(ok!!.codeWordMatched)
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
    fun contactMatcherStripsInvisibleUnicodeAndMatchesPhoneSuffixSafely() {
        val roshan = TrustedContact(
            id = "c2",
            contactLookupKey = "k9",
            displayName = "Roshan",
            phoneOrEmail = "+91 98765 43210",
            hasCodeWord = false,
            allowedActions = setOf(ActionType.TOGGLE_FLASHLIGHT),
            enabled = true
        )
        // WhatsApp bidi marks + NBSP around sender display name
        val bidiMatch = ContactMatcher.match(
            senderDisplay = "\u200E\u202ARoshan\u00A0\u202C",
            senderAddress = null,
            commandAfterWake = "turn on flashlight",
            contactsWithCodeHashes = listOf(roshan to null)
        )
        assertNotNull(bidiMatch)
        // Phone address match works even when push display name differs
        val phoneMatch = ContactMatcher.match(
            senderDisplay = "~Roshan K",
            senderAddress = "+91\u200E9876543210",
            commandAfterWake = "turn on flashlight",
            contactsWithCodeHashes = listOf(roshan to null)
        )
        assertNotNull(phoneMatch)
        // Short numeric string must NOT falsely match trailing phone digit
        assertNull(
            ContactMatcher.match(
                senderDisplay = "Stranger",
                senderAddress = "0",
                commandAfterWake = "turn on flashlight",
                contactsWithCodeHashes = listOf(roshan to null)
            )
        )
    }
}

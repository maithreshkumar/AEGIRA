package org.aegira.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionPolicyTest {

    @Test
    fun newContactDefaultsAllCapabilitiesToDenied() {
        val contact = TrustedContact(
            id = "c1",
            displayName = "Alex",
            phoneOrEmail = "+15550001111",
            hasCodeWord = false
        )
        assertTrue(contact.capabilities.isEmpty())
        val auth = PermissionPolicy.authorize(
            contactCapabilities = contact.capabilities,
            globalCapabilities = SkillConfig().enabledCapabilities(),
            isDeviceLocked = false
        )
        assertTrue(auth.effectiveCapabilities.isEmpty())
        assertEquals(setOf(ActionType.ABORT), auth.allowedActions)
    }

    @Test
    fun globalDenialOverridesContactGrant() {
        val allGrantedToContact = ContactCapability.entries.toSet()
        val allDisabledGlobally = SkillConfig(
            flashlightEnabled = false,
            mobileDataEnabled = false,
            statusAndLocationEnabled = false,
            callingAndNavigationEnabled = false,
            messagingEnabled = false,
            emergencyAccessEnabled = false
        )
        val auth = PermissionPolicy.authorize(
            contactCapabilities = allGrantedToContact,
            globalCapabilities = allDisabledGlobally.enabledCapabilities(),
            isDeviceLocked = false
        )
        assertTrue(auth.effectiveCapabilities.isEmpty())
        assertEquals(setOf(ActionType.ABORT), auth.allowedActions)
    }

    @Test
    fun emergencyAccessAloneGrantsNoOtherCapabilitiesAndRequiresCodeWordWhileLocked() {
        val global = SkillConfig(
            flashlightEnabled = true,
            statusAndLocationEnabled = true,
            callingAndNavigationEnabled = true,
            emergencyAccessEnabled = true
        ).enabledCapabilities()

        // Emergency access ONLY -> no executable capabilities even when locked + code word verified
        val emergencyOnly = PermissionPolicy.authorize(
            contactCapabilities = setOf(ContactCapability.EMERGENCY_ACCESS),
            globalCapabilities = global,
            isDeviceLocked = true,
            emergencyCodeWordVerified = true
        )
        assertTrue(emergencyOnly.effectiveCapabilities.isEmpty())
        assertEquals(setOf(ActionType.ABORT), emergencyOnly.allowedActions)

        // Emergency access + flashlight + calls without code word -> denied while locked
        val noCode = PermissionPolicy.authorize(
            contactCapabilities = setOf(
                ContactCapability.EMERGENCY_ACCESS,
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.INITIATE_CALLS
            ),
            globalCapabilities = global,
            isDeviceLocked = true,
            emergencyCodeWordVerified = false
        )
        assertFalse(noCode.emergencyAccessAuthorized)
        assertTrue(noCode.effectiveCapabilities.isEmpty())

        // With code word while locked -> only lock-safe granted capability (flashlight), NOT calls or status/location
        val withCode = PermissionPolicy.authorize(
            contactCapabilities = setOf(
                ContactCapability.EMERGENCY_ACCESS,
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.INITIATE_CALLS
            ),
            globalCapabilities = global,
            isDeviceLocked = true,
            emergencyCodeWordVerified = true
        )
        assertTrue(withCode.emergencyAccessAuthorized)
        assertEquals(setOf(ContactCapability.TOGGLE_FLASHLIGHT), withCode.effectiveCapabilities)
        assertTrue(ActionType.TOGGLE_FLASHLIGHT in withCode.allowedActions)
        assertFalse(ActionType.CALL_CONTACT in withCode.allowedActions)
        assertFalse(ActionType.GET_STATUS_SNAPSHOT in withCode.allowedActions)
        assertFalse(ActionType.SHARE_LOCATION_TO_REQUESTER in withCode.allowedActions)
    }

    @Test
    fun helperActionsInheritProperCapabilitiesAndAbortIsAlwaysPermitted() {
        val global = SkillConfig(
            flashlightEnabled = true,
            mobileDataEnabled = true,
            statusAndLocationEnabled = true,
            callingAndNavigationEnabled = true
        ).enabledCapabilities()

        // Flashlight only: VERIFY_STATE allowed for flashlight, OPEN_QUICK_SETTINGS/TAP_ANCHOR denied
        val flashAuth = PermissionPolicy.authorize(
            contactCapabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT),
            globalCapabilities = global,
            isDeviceLocked = false
        )
        assertFalse(ActionType.OPEN_QUICK_SETTINGS in flashAuth.allowedActions)
        assertFalse(ActionType.TAP_ANCHOR in flashAuth.allowedActions)
        assertTrue(ActionType.VERIFY_STATE in flashAuth.allowedActions)
        assertTrue(ActionType.ABORT in flashAuth.allowedActions)

        // [TOGGLE_FLASHLIGHT, VERIFY_STATE] passes
        assertNull(
            PermissionPolicy.validatePlanSteps(
                steps = listOf(
                    ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Torch on"),
                    ActionStep(1, ActionType.VERIFY_STATE, "Verify torch")
                ),
                allowedActions = flashAuth.allowedActions,
                isDeviceLocked = false
            )
        )
        // Standalone [VERIFY_STATE] or targeting mobile data fails
        assertNotNull(
            PermissionPolicy.validatePlanSteps(
                steps = listOf(ActionStep(0, ActionType.VERIFY_STATE, "Verify something")),
                allowedActions = flashAuth.allowedActions,
                isDeviceLocked = false
            )
        )
        assertNotNull(
            PermissionPolicy.validatePlanSteps(
                steps = listOf(
                    ActionStep(0, ActionType.TOGGLE_FLASHLIGHT, "Torch on"),
                    ActionStep(1, ActionType.VERIFY_STATE, "Verify data", anchorRole = AnchorRole.MOBILE_DATA_TILE)
                ),
                allowedActions = flashAuth.allowedActions,
                isDeviceLocked = false
            )
        )
        // OPEN_QUICK_SETTINGS and TAP_ANCHOR pass only when TOGGLE_MOBILE_DATA is granted
        val dataAuth = PermissionPolicy.authorize(
            contactCapabilities = setOf(ContactCapability.TOGGLE_MOBILE_DATA),
            globalCapabilities = global,
            isDeviceLocked = false
        )
        assertNull(
            PermissionPolicy.validatePlanSteps(
                steps = listOf(
                    ActionStep(0, ActionType.OPEN_QUICK_SETTINGS, "Open QS"),
                    ActionStep(1, ActionType.TAP_ANCHOR, "Tap data", anchorRole = AnchorRole.MOBILE_DATA_TILE),
                    ActionStep(2, ActionType.VERIFY_STATE, "Verify data")
                ),
                allowedActions = dataAuth.allowedActions,
                isDeviceLocked = false
            )
        )
        // LOCK_PAD_CONTAINER is always rejected
        assertNotNull(
            PermissionPolicy.validatePlanSteps(
                steps = listOf(
                    ActionStep(0, ActionType.TAP_ANCHOR, "Tap lock", anchorRole = AnchorRole.LOCK_PAD_CONTAINER)
                ),
                allowedActions = dataAuth.allowedActions,
                isDeviceLocked = false
            )
        )
        // ABORT is always allowed even with zero capabilities
        assertNull(
            PermissionPolicy.validatePlanSteps(
                steps = listOf(ActionStep(0, ActionType.ABORT, "Abort safely")),
                allowedActions = setOf(ActionType.ABORT),
                isDeviceLocked = true
            )
        )
    }

    @Test
    fun noProgrammaticUnlockActionExistsInClosedVocabulary() {
        assertFalse(ActionType.entries.any { it.name.contains("UNLOCK", ignoreCase = true) })
        assertFalse(AegiraErrorCode.entries.any { it.name == "UNLOCK_COOLDOWN" || it.name == "UNLOCK_FAILED" })
        assertTrue(AegiraErrorCode.UNLOCK_DISABLED in AegiraErrorCode.entries)
        assertTrue(AegiraErrorCode.UNLOCK_OS_RESTRICTED in AegiraErrorCode.entries)
    }

    @Test
    fun statusAndLocationFormattingAreStrictlySeparated() {
        val snap = PhoneStatusSnapshot(
            batteryPercent = 82,
            isCharging = false,
            isScreenOn = false,
            isLocked = true,
            ringerMode = "Silent",
            minutesSinceLastActive = 5,
            latitude = 12.97160,
            longitude = 77.59460,
            locationAccuracyMeters = 14f,
            capturedAtEpochMs = 1000L
        )
        assertNull(snap.toAuthorizedText(includeStatus = false, includeLocation = false))

        val statusOnly = snap.toAuthorizedText(includeStatus = true, includeLocation = false)!!
        assertTrue(statusOnly.contains("Battery 82%"))
        assertTrue(statusOnly.contains("Screen Locked"))
        assertFalse(statusOnly.contains("Location", ignoreCase = true))
        assertFalse(statusOnly.contains("12.97160"))

        val locationOnly = snap.toAuthorizedText(includeStatus = false, includeLocation = true)!!
        assertTrue(locationOnly.contains("12.97160, 77.59460"))
        assertFalse(locationOnly.contains("Battery", ignoreCase = true))
        assertFalse(locationOnly.contains("Screen", ignoreCase = true))
        assertFalse(locationOnly.contains("Ringer", ignoreCase = true))
        assertFalse(locationOnly.contains("Last used", ignoreCase = true))

        val both = snap.toAuthorizedText(includeStatus = true, includeLocation = true)!!
        assertTrue(both.contains("Battery 82%"))
        assertTrue(both.contains("12.97160, 77.59460"))
    }

    @Test
    fun automatedRepliesAndSmsFallbackRequireExplicitAuthorization() {
        val contact = TrustedContact(
            id = "c1",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = true,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.EMERGENCY_ACCESS),
            allowSmsFallback = false
        )
        val globalMsgOn = SkillConfig(flashlightEnabled = true, messagingEnabled = true, emergencyAccessEnabled = true)
            .enabledCapabilities()
        val globalMsgOff = SkillConfig(flashlightEnabled = true, messagingEnabled = false, emergencyAccessEnabled = true)
            .enabledCapabilities()

        // Without SEND_MESSAGES capability on contact -> automated reply denied
        val noSendCap = PermissionPolicy.authorize(contact.capabilities, globalMsgOn, isDeviceLocked = false)
        assertFalse(noSendCap.automatedReplyAuthorized)
        assertFalse(noSendCap.smsFallbackAuthorized)
        assertEquals(
            ReplyTransport.NONE,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_SMS, hasOriginatingRemoteInput = true, noSendCap)
        )

        // Contact has SEND_MESSAGES but global messagingEnabled=false -> denied
        val withSendCap = contact.capabilities + ContactCapability.SEND_MESSAGES
        val noGlobalMsg = PermissionPolicy.authorize(withSendCap, globalMsgOff, isDeviceLocked = false)
        assertFalse(noGlobalMsg.automatedReplyAuthorized)

        // Both SEND_MESSAGES and messagingEnabled=true, locked without codeword -> denied
        val lockedNoCode = PermissionPolicy.authorize(
            withSendCap,
            globalMsgOn,
            isDeviceLocked = true,
            emergencyCodeWordVerified = false,
            contactAllowSmsFallback = true
        )
        assertFalse(lockedNoCode.automatedReplyAuthorized)
        assertFalse(lockedNoCode.smsFallbackAuthorized)

        // Both authorized, locked with codeword, allowSmsFallback=false -> RemoteInput only for chat, no SMS fallback
        val lockedRemoteOnly = PermissionPolicy.authorize(
            withSendCap,
            globalMsgOn,
            isDeviceLocked = true,
            emergencyCodeWordVerified = true,
            contactAllowSmsFallback = false
        )
        assertTrue(lockedRemoteOnly.automatedReplyAuthorized)
        assertFalse(lockedRemoteOnly.smsFallbackAuthorized)
        assertEquals(
            ReplyTransport.ORIGINATING_REMOTE_INPUT,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_CHAT, hasOriginatingRemoteInput = true, lockedRemoteOnly)
        )
        assertEquals(
            ReplyTransport.ORIGINATING_REMOTE_INPUT,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_SMS, hasOriginatingRemoteInput = true, lockedRemoteOnly)
        )
        assertEquals(
            ReplyTransport.NONE,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_CHAT, hasOriginatingRemoteInput = false, lockedRemoteOnly)
        )
        assertEquals(
            ReplyTransport.NONE,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_SMS, hasOriginatingRemoteInput = false, lockedRemoteOnly)
        )
        assertFalse(PermissionPolicy.canFallbackToCarrierSms(TriggerSourceType.NOTIFICATION_CHAT, lockedRemoteOnly))
        assertFalse(PermissionPolicy.canFallbackToCarrierSms(TriggerSourceType.NOTIFICATION_SMS, lockedRemoteOnly))

        // Explicit allowSmsFallback=true permits SMS fallback on chat and SMS channels when all checks hold
        val lockedWithSmsOptIn = PermissionPolicy.authorize(
            withSendCap,
            globalMsgOn,
            isDeviceLocked = true,
            emergencyCodeWordVerified = true,
            contactAllowSmsFallback = true
        )
        assertTrue(lockedWithSmsOptIn.smsFallbackAuthorized)
        assertEquals(
            ReplyTransport.CARRIER_SMS,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_CHAT, hasOriginatingRemoteInput = false, lockedWithSmsOptIn)
        )
        assertEquals(
            ReplyTransport.CARRIER_SMS,
            PermissionPolicy.resolveReplyTransport(TriggerSourceType.NOTIFICATION_SMS, hasOriginatingRemoteInput = false, lockedWithSmsOptIn)
        )
        assertTrue(PermissionPolicy.canFallbackToCarrierSms(TriggerSourceType.NOTIFICATION_CHAT, lockedWithSmsOptIn))
        assertTrue(PermissionPolicy.canFallbackToCarrierSms(TriggerSourceType.NOTIFICATION_SMS, lockedWithSmsOptIn))

        // Safe failure response formatting
        assertEquals(
            "AEGIRA: Blocked: Request ignored for your safety.",
            AegiraErrors.safeFailureReplyText(AegiraErrors.safetyBlocked("denied"))
        )
    }

    @Test
    fun skillConfigDefaultsAllCapabilitiesToDeniedAndSendMessageEnforcesSelfTarget() {
        val defaultCfg = SkillConfig()
        assertFalse(defaultCfg.flashlightEnabled)
        assertFalse(defaultCfg.mobileDataEnabled)
        assertFalse(defaultCfg.statusAndLocationEnabled)
        assertFalse(defaultCfg.callingAndNavigationEnabled)
        assertFalse(defaultCfg.messagingEnabled)
        assertFalse(defaultCfg.emergencyAccessEnabled)
        assertTrue(defaultCfg.enabledCapabilities().isEmpty())

        val auth = PermissionPolicy.authorize(
            contactCapabilities = setOf(ContactCapability.SEND_MESSAGES),
            globalCapabilities = SkillConfig(messagingEnabled = true).enabledCapabilities(),
            isDeviceLocked = false
        )
        assertTrue(ActionType.SEND_MESSAGE in auth.allowedActions)

        // Valid SELF_REQUESTER
        assertNull(
            PermissionPolicy.validateStep(
                step = ActionStep(
                    index = 0,
                    type = ActionType.SEND_MESSAGE,
                    label = "Reply self",
                    targetQuery = "SELF",
                    recipientType = MessageRecipientType.SELF_REQUESTER,
                    messageBody = "hi"
                ),
                precedingPrimaryAction = null,
                allowedActions = auth.allowedActions,
                isDeviceLocked = false
            )
        )

        // SELF_REQUESTER hijacked with non-SELF targetQuery -> blocked
        assertNotNull(
            PermissionPolicy.validateStep(
                step = ActionStep(
                    index = 0,
                    type = ActionType.SEND_MESSAGE,
                    label = "Hijack",
                    targetQuery = "Alice",
                    recipientType = MessageRecipientType.SELF_REQUESTER,
                    messageBody = "hi"
                ),
                precedingPrimaryAction = null,
                allowedActions = auth.allowedActions,
                isDeviceLocked = false
            )
        )

        // NAMED_CONTACT with "SELF" or empty query or blank body -> blocked
        assertNotNull(
            PermissionPolicy.validateStep(
                step = ActionStep(
                    index = 0,
                    type = ActionType.SEND_MESSAGE,
                    label = "Bad named",
                    targetQuery = "SELF",
                    recipientType = MessageRecipientType.NAMED_CONTACT,
                    messageBody = "hi"
                ),
                precedingPrimaryAction = null,
                allowedActions = auth.allowedActions,
                isDeviceLocked = false
            )
        )
        assertNotNull(
            PermissionPolicy.validateStep(
                step = ActionStep(
                    index = 0,
                    type = ActionType.SEND_MESSAGE,
                    label = "Missing body",
                    targetQuery = "Dad",
                    recipientType = MessageRecipientType.NAMED_CONTACT,
                    messageBody = "   "
                ),
                precedingPrimaryAction = null,
                allowedActions = auth.allowedActions,
                isDeviceLocked = false
            )
        )
        // Redacted credential placeholder must NEVER be allowed in outbound SEND_MESSAGE
        assertNotNull(
            PermissionPolicy.validateStep(
                step = ActionStep(
                    index = 0,
                    type = ActionType.SEND_MESSAGE,
                    label = "Leak pin",
                    targetQuery = "Dad",
                    recipientType = MessageRecipientType.NAMED_CONTACT,
                    messageBody = "pin is [PIN_REDACTED]"
                ),
                precedingPrimaryAction = null,
                allowedActions = auth.allowedActions,
                isDeviceLocked = false
            )
        )

        // Valid NAMED_CONTACT
        assertNull(
            PermissionPolicy.validateStep(
                step = ActionStep(
                    index = 0,
                    type = ActionType.SEND_MESSAGE,
                    label = "Msg Dad",
                    targetQuery = "Dad",
                    recipientType = MessageRecipientType.NAMED_CONTACT,
                    messageBody = "I am fine"
                ),
                precedingPrimaryAction = null,
                allowedActions = auth.allowedActions,
                isDeviceLocked = false
            )
        )
    }

    @Test
    fun messagingCommandParserStrictlyBindsIntentAndRejectsSubstitutions() {
        // Punctuation variations parse cleanly
        val commaParsed = MessagingCommandParser.parse("message Dad, hi") as MessagingIntentParseResult.Valid
        assertEquals(MessageRecipientType.NAMED_CONTACT, commaParsed.intent.recipientType)
        assertEquals("Dad", commaParsed.intent.targetQuery)
        assertEquals("hi", commaParsed.intent.messageBody)

        val colonParsed = MessagingCommandParser.parse("message Dad: hello") as MessagingIntentParseResult.Valid
        assertEquals("Dad", colonParsed.intent.targetQuery)
        assertEquals("hello", colonParsed.intent.messageBody)

        // Status/location queries stay NotMessaging
        assertTrue(MessagingCommandParser.parse("turn on flashlight") is MessagingIntentParseResult.NotMessaging)
        assertTrue(MessagingCommandParser.parse("send me your location") is MessagingIntentParseResult.NotMessaging)
        assertTrue(MessagingCommandParser.parse("sms me your location") is MessagingIntentParseResult.NotMessaging)
        assertTrue(MessagingCommandParser.parse("text me status") is MessagingIntentParseResult.NotMessaging)

        // Missing body, ambiguous recipients, or [PIN_REDACTED] -> Invalid
        assertTrue(MessagingCommandParser.parse("message me") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("message Dad") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("message someone hi") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("message mom or dad hi") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("message me or dad hi") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("send the message to me") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("message Dad [PIN_REDACTED]") is MessagingIntentParseResult.Invalid)
        assertTrue(MessagingCommandParser.parse("send [PIN_REDACTED] to me") is MessagingIntentParseResult.Invalid)

        // Case/whitespace normalization matches, similar/non-identical recipient rejects
        val dadStep = ActionStep(
            index = 0,
            type = ActionType.SEND_MESSAGE,
            label = "Msg Dad",
            targetQuery = "  dAd  ",
            recipientType = MessageRecipientType.NAMED_CONTACT,
            messageBody = "  hi  "
        )
        assertNull(MessagingCommandParser.validatePlanAgainstCommand("message Dad hi", listOf(dadStep)))
        assertNotNull(MessagingCommandParser.validatePlanAgainstCommand("message Dad hi", listOf(dadStep.copy(targetQuery = "Daddy"))))
        assertNotNull(MessagingCommandParser.validatePlanAgainstCommand("message Dad hi", listOf(dadStep.copy(targetQuery = "Dad 2"))))
        assertNotNull(MessagingCommandParser.validatePlanAgainstCommand("message Dad hi", listOf(dadStep.copy(targetQuery = "Mom"))))
        assertNotNull(MessagingCommandParser.validatePlanAgainstCommand("message Dad hi", listOf(dadStep.copy(recipientType = MessageRecipientType.SELF_REQUESTER, targetQuery = "SELF"))))
        assertNotNull(MessagingCommandParser.validatePlanAgainstCommand("message Dad hi", listOf(dadStep.copy(messageBody = "hello"))))
        assertNotNull(
            MessagingCommandParser.validatePlanAgainstCommand(
                "message Dad hi",
                listOf(dadStep, ActionStep(1, ActionType.CALL_CONTACT, "Call", targetQuery = "Dad"))
            )
        )
        assertNotNull(MessagingCommandParser.validatePlanAgainstCommand("turn on flashlight", listOf(dadStep)))
    }
}

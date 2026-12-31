package org.aegira.layer2.brain

import kotlinx.coroutines.launch
import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.NavOp
import org.aegira.core.model.PlannerSource
import org.aegira.core.model.TriggerSourceType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PlanJsonParserTest {

    private fun sampleEnvelope() = CommandEnvelope(
        requestId = "req-1",
        sourceType = TriggerSourceType.NOTIFICATION_SMS,
        trustedContactId = "mom",
        sanitizedCommand = "turn on flashlight",
        allowedActions = setOf(
            ActionType.TOGGLE_FLASHLIGHT,
            ActionType.GET_STATUS_SNAPSHOT,
            ActionType.VERIFY_STATE,
            ActionType.ABORT
        ),
        isPhoneCurrentlyLocked = true,
        timestampEpochMs = 1000L
    )

    @Test
    fun parsesValidClosedVocabularyPlan() {
        val raw = """
            {
              "summary": "Turn flashlight on",
              "confidence": 0.92,
              "steps": [
                {"index": 0, "type": "TOGGLE_FLASHLIGHT", "label": "Turn flashlight ON", "desiredState": "ON"}
              ]
            }
        """.trimIndent()
        val res = PlanJsonParser.parseAndValidate(raw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM)
        assertTrue(res.isSuccess)
        assertEquals(ActionType.TOGGLE_FLASHLIGHT, res.getOrThrow().steps.first().type)
    }

    @Test
    fun rejectsUnknownProgrammaticUnlockAction() {
        val raw = """
            {
              "summary": "Unlock",
              "confidence": 0.95,
              "steps": [
                {"index": 0, "type": "REQUEST_EMERGENCY_UNLOCK", "label": "Unlock phone"}
              ]
            }
        """.trimIndent()
        val res = PlanJsonParser.parseAndValidate(raw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM)
        assertTrue(res.isFailure)
        val err = (res.exceptionOrNull() as PlanValidationException).aegiraError
        assertEquals(AegiraErrorCode.MODEL_PARSE_FAILED, err.code)
    }

    @Test
    fun rejectsDisallowedActionInjectedByPrompt() {
        val raw = """
            {
              "summary": "Mobile data",
              "confidence": 0.95,
              "steps": [
                {"index": 0, "type": "TOGGLE_MOBILE_DATA", "label": "Turn on mobile data"}
              ]
            }
        """.trimIndent()
        val res = PlanJsonParser.parseAndValidate(raw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM)
        assertTrue(res.isFailure)
        val err = (res.exceptionOrNull() as PlanValidationException).aegiraError
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, err.code)
    }

    @Test
    fun rejectsLowConfidenceHallucinationPlan() {
        val raw = """
            {
              "summary": "Guessing",
              "confidence": 0.25,
              "steps": [
                {"index": 0, "type": "TOGGLE_FLASHLIGHT", "label": "Maybe torch"}
              ]
            }
        """.trimIndent()
        val res = PlanJsonParser.parseAndValidate(raw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM)
        assertTrue(res.isFailure)
        val err = (res.exceptionOrNull() as PlanValidationException).aegiraError
        assertEquals(AegiraErrorCode.HALLUCINATION_ABORT, err.code)
    }

    @Test
    fun rejectsUnknownHallucinatedActionType() {
        val raw = """
            {
              "summary": "Browse",
              "confidence": 0.99,
              "steps": [
                {"index": 0, "type": "OPEN_BROWSER_URL", "label": "Go online"}
              ]
            }
        """.trimIndent()
        val res = PlanJsonParser.parseAndValidate(raw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM)
        assertTrue(res.isFailure)
        val err = (res.exceptionOrNull() as PlanValidationException).aegiraError
        assertEquals(AegiraErrorCode.MODEL_PARSE_FAILED, err.code)
    }

    @Test
    fun enforcesVerifyStateInheritanceAcrossOperations() {
        // Allowed: VERIFY_STATE following authorized TOGGLE_FLASHLIGHT (no mobile data needed)
        val validVerifyRaw = """
            {
              "summary": "Flash and verify",
              "confidence": 0.95,
              "steps": [
                {"index": 0, "type": "TOGGLE_FLASHLIGHT", "label": "Flashlight ON", "desiredState": "ON"},
                {"index": 1, "type": "VERIFY_STATE", "label": "Confirm torch"}
              ]
            }
        """.trimIndent()
        assertTrue(
            PlanJsonParser.parseAndValidate(validVerifyRaw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess
        )

        // Rejected: standalone VERIFY_STATE with no parent operation
        val standaloneVerifyRaw = """
            {
              "summary": "Standalone verify",
              "confidence": 0.95,
              "steps": [
                {"index": 0, "type": "VERIFY_STATE", "label": "Verify"}
              ]
            }
        """.trimIndent()
        assertTrue(
            PlanJsonParser.parseAndValidate(standaloneVerifyRaw, sampleEnvelope(), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure
        )
    }

    @Test
    fun mockPlannerUnderstandsBrokenEnglishShortcutsAndEmojis() = kotlinx.coroutines.runBlocking {
        val planner = DeterministicMockPlanner()
        val env = CommandEnvelope(
            requestId = "req-shorthand",
            sourceType = TriggerSourceType.NOTIFICATION_SMS,
            trustedContactId = "mom",
            sanitizedCommand = "pls trn on flsh lgt 🔦 n whr r u 📍",
            allowedActions = setOf(
                ActionType.TOGGLE_FLASHLIGHT,
                ActionType.SHARE_LOCATION_TO_REQUESTER,
                ActionType.ABORT
            ),
            isPhoneCurrentlyLocked = true,
            timestampEpochMs = 1000L
        )
        val plan = planner.plan(env).getOrThrow()
        assertTrue(plan.steps.any { it.type == ActionType.TOGGLE_FLASHLIGHT && it.desiredState == org.aegira.core.model.DesiredToggleState.ON })
        assertTrue(plan.steps.any { it.type == ActionType.SHARE_LOCATION_TO_REQUESTER })
    }

    @Test
    fun mockPlannerEnforcesAllowedActionsWithoutNoteAuthority() = kotlinx.coroutines.runBlocking {
        val planner = DeterministicMockPlanner()
        val brotherEnv = CommandEnvelope(
            requestId = "req-brother",
            sourceType = TriggerSourceType.NOTIFICATION_SMS,
            trustedContactId = "bro",
            sanitizedCommand = "turn on flashlight",
            allowedActions = setOf(ActionType.SHARE_LOCATION_TO_REQUESTER, ActionType.ABORT),
            isPhoneCurrentlyLocked = true,
            timestampEpochMs = 1000L
        )
        val blocked = planner.plan(brotherEnv)
        assertTrue(blocked.isFailure)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (blocked.exceptionOrNull() as PlanValidationException).aegiraError.code)
        assertFalse(AegiraSystemPrompt.PLANNER_PROMPT.contains("REQUEST_EMERGENCY_UNLOCK"))
        assertFalse(AegiraSystemPrompt.PLANNER_PROMPT.contains("scope note", ignoreCase = true))
    }

    @Test
    fun parsesCompactNavigationDecisionAndPlansCallSearch() = kotlinx.coroutines.runBlocking {
        val nav = PlanJsonParser.parseNavDecision("""{"op":"TYPE","id":2,"text":"brother"}""").getOrThrow()
        assertEquals(org.aegira.core.model.NavOp.TYPE, nav.op)
        assertEquals(2, nav.id)
        assertEquals("brother", nav.text)

        val planner = DeterministicMockPlanner()
        val callEnv = CommandEnvelope(
            requestId = "req-call",
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            trustedContactId = "bro",
            sanitizedCommand = "call brother pls",
            allowedActions = setOf(ActionType.CALL_CONTACT, ActionType.SEARCH_CONTACT, ActionType.ABORT),
            isPhoneCurrentlyLocked = false,
            timestampEpochMs = 1000L
        )
        val plan = planner.plan(callEnv).getOrThrow()
        assertEquals(ActionType.CALL_CONTACT, plan.steps.first().type)
        assertEquals("brother", plan.steps.first().targetQuery)
    }

    @Test
    fun callMeResolvesToRequesterNameNeverLiteralMe() = kotlinx.coroutines.runBlocking {
        val planner = DeterministicMockPlanner()
        val env = CommandEnvelope(
            requestId = "req-call-me",
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            trustedContactId = "amma-id",
            requesterName = "AMMA",
            sanitizedCommand = "call me back pls",
            allowedActions = setOf(ActionType.CALL_CONTACT, ActionType.SEARCH_CONTACT, ActionType.ABORT),
            isPhoneCurrentlyLocked = false,
            timestampEpochMs = 1000L
        )
        val plan = planner.plan(env).getOrThrow()
        assertEquals(ActionType.CALL_CONTACT, plan.steps.first().type)
        assertEquals("AMMA", plan.steps.first().targetQuery)
    }

    @Test
    fun rejectsMalformedOutOfBoundsAmbiguousStaleAndLockPadAnchors() = kotlinx.coroutines.runBlocking {
        // 1. DeterministicMockPlanner rejects LOCK_PAD_CONTAINER
        val tmpFile = File.createTempFile("aegira_screen_", ".png")
        try {
            val mockRes = DeterministicMockPlanner().suggestAnchorBox(tmpFile, AnchorRole.LOCK_PAD_CONTAINER)
            assertTrue(mockRes.isFailure)
            assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (mockRes.exceptionOrNull() as PlanValidationException).aegiraError.code)

            // 2. LiteRtLmPlannerEngine rejects LOCK_PAD_CONTAINER immediately
            val engineRes = LiteRtLmPlannerEngine(tmpFile.absolutePath).suggestAnchorBox(tmpFile, AnchorRole.LOCK_PAD_CONTAINER)
            assertTrue(engineRes.isFailure)
            assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (engineRes.exceptionOrNull() as PlanValidationException).aegiraError.code)
        } finally {
            tmpFile.delete()
        }

        // 3. parseAnchorBox rejects out-of-bounds (no clamping!), low confidence, prohibited keypad labels, and LOCK_PAD_CONTAINER
        val outOfBounds = """{"xPct": 1.8, "yPct": 0.5, "wPct": 0.2, "hPct": 0.1, "confidence": 0.9, "suggestedLabel": "Mobile Data"}"""
        assertTrue(PlanJsonParser.parseAnchorBox(outOfBounds, AnchorRole.MOBILE_DATA_TILE).isFailure)

        val overflowEdge = """{"xPct": 0.95, "yPct": 0.5, "wPct": 0.4, "hPct": 0.1, "confidence": 0.9, "suggestedLabel": "Mobile Data"}"""
        assertTrue(PlanJsonParser.parseAnchorBox(overflowEdge, AnchorRole.MOBILE_DATA_TILE).isFailure)

        val lowConfidence = """{"xPct": 0.5, "yPct": 0.5, "wPct": 0.2, "hPct": 0.1, "confidence": 0.15, "suggestedLabel": "Mobile Data"}"""
        assertTrue(PlanJsonParser.parseAnchorBox(lowConfidence, AnchorRole.MOBILE_DATA_TILE).isFailure)

        val keypadLabel = """{"xPct": 0.5, "yPct": 0.7, "wPct": 0.2, "hPct": 0.1, "confidence": 0.95, "suggestedLabel": "PIN keypad"}"""
        assertTrue(PlanJsonParser.parseAnchorBox(keypadLabel, AnchorRole.MOBILE_DATA_TILE).isFailure)

        val validBox = """{"xPct": 0.3, "yPct": 0.3, "wPct": 0.2, "hPct": 0.1, "confidence": 0.9, "suggestedLabel": "Mobile Data"}"""
        assertTrue(PlanJsonParser.parseAnchorBox(validBox, AnchorRole.MOBILE_DATA_TILE).isSuccess)
        assertTrue(PlanJsonParser.parseAnchorBox(validBox, AnchorRole.LOCK_PAD_CONTAINER).isFailure)

        // 4. Plan validator rejects malformed anchorRole strings, inconsistent step anchors, ambiguous null TAP_ANCHOR, stale unavailable anchors, and blocked target packages
        val dataEnv = sampleEnvelope().copy(
            allowedActions = setOf(ActionType.TOGGLE_MOBILE_DATA, ActionType.TAP_ANCHOR, ActionType.OPEN_QUICK_SETTINGS, ActionType.TOGGLE_FLASHLIGHT, ActionType.VERIFY_STATE, ActionType.ABORT),
            availableAnchorRoles = setOf(AnchorRole.QUICK_SETTINGS_HANDLE),
            isPhoneCurrentlyLocked = false
        )
        val malformedRolePlan = """{"summary":"Test","confidence":0.9,"steps":[{"index":0,"type":"TAP_ANCHOR","label":"Tap","anchorRole":"SECRET_KEYPAD"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(malformedRolePlan, dataEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val ambiguousTapAnchor = """{"summary":"Test","confidence":0.9,"steps":[{"index":0,"type":"TAP_ANCHOR","label":"Tap"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(ambiguousTapAnchor, dataEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val inconsistentAnchor = """{"summary":"Test","confidence":0.9,"steps":[{"index":0,"type":"TOGGLE_FLASHLIGHT","label":"Torch","anchorRole":"MOBILE_DATA_TILE"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(inconsistentAnchor, dataEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val staleTapAnchor = """{"summary":"Test","confidence":0.9,"steps":[{"index":0,"type":"TAP_ANCHOR","label":"Tap data","anchorRole":"MOBILE_DATA_TILE"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(staleTapAnchor, dataEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val blockedPkgPlan = """{"summary":"Open bank","confidence":0.9,"steps":[{"index":0,"type":"OPEN_APP","label":"Open","expectedPackage":"com.google.android.apps.nbu.paisa.user"}]}"""
        val openEnv = dataEnv.copy(allowedActions = setOf(ActionType.OPEN_APP, ActionType.ABORT))
        assertTrue(PlanJsonParser.parseAndValidate(blockedPkgPlan, openEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 5. parseNavDecision rejects invalid TYPE/TAP/blocked text
        assertTrue(PlanJsonParser.parseNavDecision("""{"op":"TYPE","id":0,"text":"otp"}""").isFailure)
        assertTrue(PlanJsonParser.parseNavDecision("""{"op":"TAP","id":-1}""").isFailure)
        assertEquals(NavOp.DONE, PlanJsonParser.parseNavDecision("""{"op":"DONE"}""").getOrThrow().op)
    }

    @Test
    fun cancelledPlannerCoroutineDoesNotSwallowCancellationOrDeadlock() = kotlinx.coroutines.runBlocking {
        val modelFile = File.createTempFile("aegira_dummy_model_", ".litertlm")
        try {
            val engine = LiteRtLmPlannerEngine(modelFile.absolutePath)
            val job = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                val cancelledJob = kotlinx.coroutines.Job().apply { cancel() }
                kotlinx.coroutines.withContext(cancelledJob) {
                    engine.plan(sampleEnvelope())
                }
            }
            engine.wipeAndUnload()
            job.join()
            assertTrue(job.isCancelled)
        } finally {
            modelFile.delete()
        }
    }

    @Test
    fun senderRelativeMessagingPlannerAndValidatorEnforceSelfAndNamedRecipientInvariants() = kotlinx.coroutines.runBlocking {
        val msgEnv = sampleEnvelope().copy(
            allowedActions = setOf(
                ActionType.SEND_MESSAGE,
                ActionType.SEARCH_CONTACT,
                ActionType.SHARE_LOCATION_TO_REQUESTER,
                ActionType.GET_STATUS_SNAPSHOT,
                ActionType.ABORT
            ),
            isPhoneCurrentlyLocked = true
        )
        val planner = DeterministicMockPlanner()

        // 1. "message me hi" -> SEND_MESSAGE SELF_REQUESTER, zero SEARCH_CONTACT
        val selfPlan = planner.plan(msgEnv.copy(sanitizedCommand = "message me hi")).getOrThrow()
        assertEquals(1, selfPlan.steps.size)
        val selfStep = selfPlan.steps.single()
        assertEquals(ActionType.SEND_MESSAGE, selfStep.type)
        assertEquals(org.aegira.core.model.MessageRecipientType.SELF_REQUESTER, selfStep.recipientType)
        assertEquals("SELF", selfStep.targetQuery)
        assertEquals("hi", selfStep.messageBody)

        // 2. "message myself hello there" and "send this to me" -> SELF_REQUESTER
        val myselfStep = planner.plan(msgEnv.copy(sanitizedCommand = "message myself hello there")).getOrThrow().steps.single()
        assertEquals(org.aegira.core.model.MessageRecipientType.SELF_REQUESTER, myselfStep.recipientType)
        assertEquals("SELF", myselfStep.targetQuery)
        assertEquals("hello there", myselfStep.messageBody)

        val toMeStep = planner.plan(msgEnv.copy(sanitizedCommand = "send this to me")).getOrThrow().steps.single()
        assertEquals(org.aegira.core.model.MessageRecipientType.SELF_REQUESTER, toMeStep.recipientType)
        assertEquals("SELF", toMeStep.targetQuery)
        assertEquals("this", toMeStep.messageBody)

        // 3. "send me your location", "sms me your location", "text me status", "message me battery" keep status/location semantics
        val locPlan = planner.plan(msgEnv.copy(sanitizedCommand = "send me your location")).getOrThrow()
        assertEquals(ActionType.SHARE_LOCATION_TO_REQUESTER, locPlan.steps.single().type)
        assertEquals(ActionType.SHARE_LOCATION_TO_REQUESTER, planner.plan(msgEnv.copy(sanitizedCommand = "sms me your location")).getOrThrow().steps.single().type)
        assertEquals(ActionType.GET_STATUS_SNAPSHOT, planner.plan(msgEnv.copy(sanitizedCommand = "text me status")).getOrThrow().steps.single().type)
        assertEquals(ActionType.GET_STATUS_SNAPSHOT, planner.plan(msgEnv.copy(sanitizedCommand = "message me battery")).getOrThrow().steps.single().type)

        // 4. "message Dad hi" & "message my mom I am safe" -> NAMED_CONTACT; [PIN_REDACTED] blocked
        assertTrue(planner.plan(msgEnv.copy(sanitizedCommand = "message Dad [PIN_REDACTED]")).isFailure)
        val dadStep = planner.plan(msgEnv.copy(sanitizedCommand = "message Dad hi")).getOrThrow().steps.single()
        assertEquals(ActionType.SEND_MESSAGE, dadStep.type)
        assertEquals(org.aegira.core.model.MessageRecipientType.NAMED_CONTACT, dadStep.recipientType)
        assertEquals("Dad", dadStep.targetQuery)
        assertEquals("hi", dadStep.messageBody)

        val momStep = planner.plan(msgEnv.copy(sanitizedCommand = "message my mom I am safe")).getOrThrow().steps.single()
        assertEquals(org.aegira.core.model.MessageRecipientType.NAMED_CONTACT, momStep.recipientType)
        assertEquals("mom", momStep.targetQuery)
        assertEquals("I am safe", momStep.messageBody)

        // 5. Missing body or ambiguous pronoun/connector -> fail closed (PlanValidationException)
        assertTrue(planner.plan(msgEnv.copy(sanitizedCommand = "message me")).isFailure)
        assertTrue(planner.plan(msgEnv.copy(sanitizedCommand = "message Dad")).isFailure)
        assertTrue(planner.plan(msgEnv.copy(sanitizedCommand = "message someone hi")).isFailure)
        assertTrue(planner.plan(msgEnv.copy(sanitizedCommand = "message mom or dad hi")).isFailure)

        // 6. Adversarial LLM outputs overriding "message me hi" to NAMED_CONTACT / "Alice" / SEARCH_CONTACT are REJECTED
        val selfCmdEnv = msgEnv.copy(sanitizedCommand = "message me hi")
        val spoofedNamedJson = """{"summary":"Msg Alice","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","label":"Msg","recipientType":"NAMED_CONTACT","targetQuery":"Alice","messageBody":"hi"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(spoofedNamedJson, selfCmdEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val spoofedSearchJson = """{"summary":"Search","confidence":0.95,"steps":[{"index":0,"type":"SEARCH_CONTACT","label":"Search","targetQuery":"Mom"},{"index":1,"type":"SEND_MESSAGE","label":"Msg","recipientType":"SELF_REQUESTER","targetQuery":"SELF","messageBody":"hi"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(spoofedSearchJson, selfCmdEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
    }
}

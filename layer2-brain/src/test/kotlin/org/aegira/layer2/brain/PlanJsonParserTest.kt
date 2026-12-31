package org.aegira.layer2.brain

import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.PlannerSource
import org.aegira.core.model.TriggerSourceType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PlanJsonParserTest {

    private fun sampleEnvelope() = CommandEnvelope(
        requestId = "req-1",
        sourceType = TriggerSourceType.NOTIFICATION_SMS,
        trustedContactId = "mom",
        sanitizedCommand = "turn on flashlight",
        allowedActions = setOf(ActionType.TOGGLE_FLASHLIGHT, ActionType.GET_STATUS_SNAPSHOT, ActionType.ABORT),
        hasEphemeralUnlockToken = false,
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
    fun rejectsDisallowedActionInjectedByPrompt() {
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
            hasEphemeralUnlockToken = false,
            isPhoneCurrentlyLocked = true,
            timestampEpochMs = 1000L
        )
        val plan = planner.plan(env).getOrThrow()
        assertTrue(plan.steps.any { it.type == ActionType.TOGGLE_FLASHLIGHT && it.desiredState == org.aegira.core.model.DesiredToggleState.ON })
        assertTrue(plan.steps.any { it.type == ActionType.SHARE_LOCATION_TO_REQUESTER })
    }

    @Test
    fun mockPlannerRespectsNaturalLanguageScopeNote() = kotlinx.coroutines.runBlocking {
        val planner = DeterministicMockPlanner()
        val brotherEnv = CommandEnvelope(
            requestId = "req-brother",
            sourceType = TriggerSourceType.NOTIFICATION_SMS,
            trustedContactId = "bro",
            sanitizedCommand = "turn on flashlight",
            contactScopeNote = "can ask to make calls",
            allowedActions = setOf(ActionType.TOGGLE_FLASHLIGHT, ActionType.SHARE_LOCATION_TO_REQUESTER, ActionType.ABORT),
            hasEphemeralUnlockToken = false,
            isPhoneCurrentlyLocked = true,
            timestampEpochMs = 1000L
        )
        val blocked = planner.plan(brotherEnv)
        assertTrue(blocked.isFailure)
        assertEquals(AegiraErrorCode.SAFETY_POLICY_BLOCKED, (blocked.exceptionOrNull() as PlanValidationException).aegiraError.code)

        val motherEnv = brotherEnv.copy(requestId = "req-mom", contactScopeNote = "")
        assertTrue(planner.plan(motherEnv).isSuccess)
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
            contactScopeNote = "can ask to make calls",
            allowedActions = setOf(ActionType.CALL_CONTACT, ActionType.SEARCH_CONTACT, ActionType.ABORT),
            hasEphemeralUnlockToken = false,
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
            contactScopeNote = "",
            allowedActions = setOf(ActionType.CALL_CONTACT, ActionType.SEARCH_CONTACT, ActionType.ABORT),
            hasEphemeralUnlockToken = false,
            isPhoneCurrentlyLocked = false,
            timestampEpochMs = 1000L
        )
        val plan = planner.plan(env).getOrThrow()
        assertEquals(ActionType.CALL_CONTACT, plan.steps.first().type)
        assertEquals("AMMA", plan.steps.first().targetQuery)
    }
}

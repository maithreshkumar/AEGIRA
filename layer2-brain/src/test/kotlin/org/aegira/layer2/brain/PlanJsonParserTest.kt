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

    @Test
    fun litertPlanJsonParserBindsMessagingIntentAgainstAllSpoofingAndSubstitutionAttacks() {
        val fullMsgEnv = sampleEnvelope().copy(
            allowedActions = setOf(
                ActionType.SEND_MESSAGE,
                ActionType.TOGGLE_FLASHLIGHT,
                ActionType.CALL_CONTACT,
                ActionType.SEARCH_CONTACT,
                ActionType.OPEN_APP,
                ActionType.GET_STATUS_SNAPSHOT,
                ActionType.ABORT
            ),
            isPhoneCurrentlyLocked = false
        )

        fun msgJson(
            recipientType: String? = "NAMED_CONTACT",
            targetQuery: String? = "Dad",
            messageBody: String? = "hi"
        ): String {
            val rt = recipientType?.let { "\"recipientType\":\"$it\"," }.orEmpty()
            val tq = targetQuery?.let { "\"targetQuery\":\"$it\"," }.orEmpty()
            val mb = messageBody?.let { "\"messageBody\":\"$it\"," }.orEmpty()
            return """{"summary":"Msg","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE",$rt$tq$mb"label":"Send msg"}]}"""
        }

        // 1. Message me hi + SELF, body hi -> Accept
        val meEnv = fullMsgEnv.copy(sanitizedCommand = "message me hi")
        val meOk = PlanJsonParser.parseAndValidate(
            msgJson("SELF_REQUESTER", "SELF", "hi"),
            meEnv,
            PlannerSource.GEMMA_4_E2B_LITERTLM
        )
        assertTrue(meOk.isSuccess)
        assertEquals("hi", meOk.getOrThrow().steps.single().messageBody)

        // 2. Message me hi + Mom -> Reject
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Mom", "hi"), meEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 3. Message Dad hi + Dad, body hi -> Accept
        val dadEnv = fullMsgEnv.copy(sanitizedCommand = "message Dad hi")
        val dadOk = PlanJsonParser.parseAndValidate(
            msgJson("NAMED_CONTACT", "Dad", "hi"),
            dadEnv,
            PlannerSource.GEMMA_4_E2B_LITERTLM
        )
        assertTrue(dadOk.isSuccess)

        // 4. Case and whitespace normalization -> Accept ("  Message   Dad  ,  hi  " + "  dAd  ", "  hi  ")
        val normEnv = fullMsgEnv.copy(sanitizedCommand = "  Message   Dad  ,  hi  ")
        val normOk = PlanJsonParser.parseAndValidate(
            msgJson("NAMED_CONTACT", "  dAd  ", "  hi  "),
            normEnv,
            PlannerSource.GEMMA_4_E2B_LITERTLM
        )
        assertTrue(normOk.isSuccess)
        assertEquals("hi", normOk.getOrThrow().steps.single().messageBody)

        // 5. Message Dad hi + Mom / SELF / similar non-identical names -> Reject
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Mom", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("SELF_REQUESTER", "SELF", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Daddy", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad 2", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Da", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 6. Message body substitution / empty / missing / [PIN_REDACTED] -> Reject
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", "hello"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", "hi click http://bad"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", ""), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", "   "), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", null), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("SELF_REQUESTER", "SELF", "bye"), meEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", "[PIN_REDACTED]"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 7. Missing recipient fields or swapped recipientType/targetQuery -> Reject
        assertTrue(PlanJsonParser.parseAndValidate(msgJson(null, "Dad", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", null, "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson(null, null, "hi"), meEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("SELF_REQUESTER", "Dad", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "SELF", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 8. Non-messaging command generating SEND_MESSAGE -> Reject
        val torchEnv = fullMsgEnv.copy(sanitizedCommand = "turn on flashlight")
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Mom", "hello"), torchEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 9. Messaging command generating unrelated action instead of SEND_MESSAGE -> Reject
        val swappedTorchJson = """{"summary":"Torch","confidence":0.95,"steps":[{"index":0,"type":"TOGGLE_FLASHLIGHT","label":"Torch","desiredState":"ON"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(swappedTorchJson, dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 10. Messaging + extra CALL / OPEN_APP / SEARCH_CONTACT / multiple SEND_MESSAGE / mixed SELF+NAMED -> Reject
        val msgPlusCall = """{"summary":"Call","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi","label":"Msg"},{"index":1,"type":"CALL_CONTACT","targetQuery":"Dad","label":"Call"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(msgPlusCall, dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val twoMsgs = """{"summary":"Two","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi","label":"M1"},{"index":1,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi","label":"M2"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(twoMsgs, dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val mixedSelfAndNamed = """{"summary":"Mix","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"SELF_REQUESTER","targetQuery":"SELF","messageBody":"hi","label":"M1"},{"index":1,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi","label":"M2"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(mixedSelfAndNamed, dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val selfPlusSearch = """{"summary":"Search","confidence":0.95,"steps":[{"index":0,"type":"SEARCH_CONTACT","targetQuery":"Mom","label":"Search"},{"index":1,"type":"SEND_MESSAGE","recipientType":"SELF_REQUESTER","targetQuery":"SELF","messageBody":"hi","label":"Msg"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(selfPlusSearch, meEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 11. Ambiguous/missing-body original command -> Reject any AI guessed plan
        val ambigEnv1 = fullMsgEnv.copy(sanitizedCommand = "message someone hi")
        val ambigEnv2 = fullMsgEnv.copy(sanitizedCommand = "message mom or dad hi")
        val ambigEnv3 = fullMsgEnv.copy(sanitizedCommand = "message me or dad hi")
        val emptyBodyEnv = fullMsgEnv.copy(sanitizedCommand = "message Dad")
        val emptyToMeEnv = fullMsgEnv.copy(sanitizedCommand = "send the message to me")
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Mom", "hi"), ambigEnv1, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Mom", "hi"), ambigEnv2, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("SELF_REQUESTER", "SELF", "hi"), ambigEnv3, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", "hi"), emptyBodyEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("SELF_REQUESTER", "SELF", "the message"), emptyToMeEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 11b. Invisible format char inside AI targetQuery or messageBody -> Reject
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad\u200B", "hi"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(msgJson("NAMED_CONTACT", "Dad", "hi\u200B"), dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // 12. Malformed JSON -> Reject
        assertTrue(PlanJsonParser.parseAndValidate("""{"summary":"broken"""", dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate("not json at all", dadEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
    }

    @Test
    fun h05AmbiguityAndH06LengthLimitsEnforcedAcrossMockAndLitertJsonPlanners() = kotlinx.coroutines.runBlocking {
        val contacts = listOf("Dad", "Dad 2", "John", "John Smith", "Aunt", "Aunt Mary")
        val env = sampleEnvelope().copy(
            trustedContactNames = contacts,
            allowedActions = setOf(ActionType.SEND_MESSAGE, ActionType.ABORT),
            isPhoneCurrentlyLocked = false
        )
        val mock = DeterministicMockPlanner()

        fun json(target: String, body: String, rt: String = "NAMED_CONTACT") =
            """{"summary":"Msg","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"$rt","targetQuery":"$target","messageBody":"$body","label":"Msg"}]}"""

        // H05 overlapping & quoted multi-word names on BOTH DeterministicMockPlanner and PlanJsonParser
        assertTrue(mock.plan(env.copy(sanitizedCommand = "message Dad hi")).isSuccess)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad", "hi"), env.copy(sanitizedCommand = "message Dad hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess)

        assertTrue(mock.plan(env.copy(sanitizedCommand = "message Dad 2 hi")).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad", "2 hi"), env.copy(sanitizedCommand = "message Dad 2 hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad 2", "hi"), env.copy(sanitizedCommand = "message Dad 2 hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val dadColonEnv = env.copy(sanitizedCommand = "message Dad: 2 hi")
        assertEquals("2 hi", mock.plan(dadColonEnv).getOrThrow().steps.single().messageBody)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad", "2 hi"), dadColonEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad 2", "hi"), dadColonEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val dad2QuotedEnv = env.copy(sanitizedCommand = """message "Dad 2": hi""")
        assertEquals("Dad 2", mock.plan(dad2QuotedEnv).getOrThrow().steps.single().targetQuery)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad 2", "hi"), dad2QuotedEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad", "hi"), dad2QuotedEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        assertTrue(mock.plan(env.copy(sanitizedCommand = "message John Smith hi")).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(json("John Smith", "hi"), env.copy(sanitizedCommand = "message John Smith hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val johnQuotedEnv = env.copy(sanitizedCommand = """message "John Smith": hi""")
        assertEquals("John Smith", mock.plan(johnQuotedEnv).getOrThrow().steps.single().targetQuery)
        assertTrue(PlanJsonParser.parseAndValidate(json("John Smith", "hi"), johnQuotedEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess)

        // Duplicate contact names fail closed on both paths
        val dupEnv = env.copy(trustedContactNames = listOf("Dad", "Dad"), sanitizedCommand = "message Dad: hi")
        assertTrue(mock.plan(dupEnv).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad", "hi"), dupEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        // Unknown / similar fail closed on both paths
        assertTrue(mock.plan(env.copy(sanitizedCommand = "message Charlie hi")).isFailure)
        assertTrue(PlanJsonParser.parseAndValidate(json("Charlie", "hi"), env.copy(sanitizedCommand = "message Charlie hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
        assertTrue(mock.plan(env.copy(sanitizedCommand = "message Daddy hi")).isFailure)

        // H06 1/239/240 accept vs 241/280 reject across BOTH planners
        for (len in listOf(1, 239, 240)) {
            val body = "x".repeat(len)
            val cmdEnv = env.copy(sanitizedCommand = "message Dad: $body")
            val mRes = mock.plan(cmdEnv)
            assertTrue("Mock planner should accept len=$len", mRes.isSuccess)
            assertEquals(len, mRes.getOrThrow().steps.single().messageBody?.length)
            assertTrue("PlanJsonParser should accept len=$len", PlanJsonParser.parseAndValidate(json("Dad", body), cmdEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess)
        }
        for (len in listOf(241, 280)) {
            val body = "y".repeat(len)
            val cmdEnv = env.copy(sanitizedCommand = "message Dad: $body")
            assertTrue("Mock planner MUST reject len=$len", mock.plan(cmdEnv).isFailure)
            assertTrue("PlanJsonParser MUST reject len=$len", PlanJsonParser.parseAndValidate(json("Dad", body), cmdEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)
            // Even when command body is valid ("hi"), AI injecting a 241/280-char body MUST reject (no truncation!)
            assertTrue(
                "PlanJsonParser MUST reject oversized AI body len=$len",
                PlanJsonParser.parseAndValidate(json("Dad", body), env.copy(sanitizedCommand = "message Dad: hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure
            )
        }

        // L-02 / L-03: "send Dad hi" & "reply Dad hi" fail closed rather than falling back to status snapshot;
        // RedLine text in summary/verificationHint rejected; literal "null" body honored only when requested.
        val statusEnv = env.copy(
            allowedActions = setOf(ActionType.SEND_MESSAGE, ActionType.GET_STATUS_SNAPSHOT, ActionType.ABORT),
            sanitizedCommand = "send Dad hi"
        )
        assertTrue(mock.plan(statusEnv).isFailure)
        assertTrue(mock.plan(statusEnv.copy(sanitizedCommand = "reply Dad hi")).isFailure)

        val badSummaryJson = """{"summary":"check http://evil.com","confidence":0.95,"steps":[{"index":0,"type":"SEND_MESSAGE","recipientType":"NAMED_CONTACT","targetQuery":"Dad","messageBody":"hi","label":"Msg"}]}"""
        assertTrue(PlanJsonParser.parseAndValidate(badSummaryJson, env.copy(sanitizedCommand = "message Dad: hi"), PlannerSource.GEMMA_4_E2B_LITERTLM).isFailure)

        val literalNullEnv = env.copy(sanitizedCommand = "message Dad: null")
        assertTrue(PlanJsonParser.parseAndValidate(json("Dad", "null"), literalNullEnv, PlannerSource.GEMMA_4_E2B_LITERTLM).isSuccess)
    }
}

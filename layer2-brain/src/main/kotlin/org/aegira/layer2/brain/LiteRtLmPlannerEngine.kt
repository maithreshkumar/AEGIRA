package org.aegira.layer2.brain

import com.google.ai.edge.litertlm.Backend
import com.google.ai.edge.litertlm.Contents
import com.google.ai.edge.litertlm.Conversation
import com.google.ai.edge.litertlm.ConversationConfig
import com.google.ai.edge.litertlm.Engine
import com.google.ai.edge.litertlm.EngineConfig
import com.google.ai.edge.litertlm.LogSeverity
import com.google.ai.edge.litertlm.ThinkingConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.add
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.NavStepDecision
import org.aegira.core.model.NormalizedBox
import org.aegira.core.model.PlannerSource
import java.io.File

/**
 * High-speed Google LiteRT-LM wrapper for Gemma 4 E2B (.litertlm) on Android.
 *
 * Speed optimizations for mobile SoCs (e.g., MediaTek Dimensity 6300 / Snapdragon 6-series, 8 GB RAM):
 * 1. ThinkingConfig(enableThinking = false, thinkingTokenBudget = 0) -> skips slow hidden reasoning tokens.
 * 2. maxOutputToken = 200 & maxNumTokens = 512 -> compact KV cache and fast JSON-only generation.
 * 3. Tries Backend.GPU() first with automatic fallback to Backend.CPU(threadCount = 4).
 * 4. Persistent private cacheDir for compiled delegate graphs across runs.
 * 5. Ultra-compact prompt + payload (~60% fewer prefill tokens).
 * 6. Instant mid-token cancellation via conversation.cancelProcess() on Emergency STOP.
 */
class LiteRtLmPlannerEngine(
    private val modelPath: String
) : LocalPlannerEngine {

    override val source: PlannerSource = PlannerSource.GEMMA_4_E2B_LITERTLM
    @Volatile
    private var activeEngine: Engine? = null
    @Volatile
    private var activeConversation: Conversation? = null

    private fun buildCompactPayload(envelope: CommandEnvelope): String = buildJsonObject {
        put("cmd", envelope.sanitizedCommand)
        if (envelope.requesterName.isNotBlank()) put("from", envelope.requesterName)
        if (envelope.contactScopeNote.isNotBlank()) put("scope", envelope.contactScopeNote)
        putJsonArray("allowed") {
            envelope.allowedActions.forEach { add(it.name) }
        }
        put("locked", envelope.isPhoneCurrentlyLocked)
        if (envelope.hasEphemeralUnlockToken) put("pin", true)
    }.toString()

    private fun initFastEngine(): Pair<Engine, String> {
        val cacheDir = File(File(modelPath).parentFile ?: File("."), "litert_cache").apply { mkdirs() }.absolutePath
        Engine.setNativeMinLogSeverity(LogSeverity.ERROR)

        // Try GPU first for mobile speedup; fall back smoothly to 4-thread CPU if driver rejects it.
        val candidates = listOf(
            "GPU" to Backend.GPU(),
            "CPU-4T" to Backend.CPU(threadCount = 4)
        )
        var lastError: Throwable? = null
        for ((name, backend) in candidates) {
            try {
                val engine = Engine(
                    EngineConfig(
                        modelPath = modelPath,
                        backend = backend,
                        maxNumTokens = 512,
                        cacheDir = cacheDir
                    )
                )
                engine.initialize()
                return engine to name
            } catch (t: Throwable) {
                android.util.Log.w("AEGIRA_TRACE", "Backend $name unavailable (${t.message}), trying fallback")
                lastError = t
            }
        }
        throw lastError ?: IllegalStateException("No LiteRT-LM backend could initialize")
    }

    override suspend fun plan(envelope: CommandEnvelope): Result<ActionPlan> = withContext(Dispatchers.Default) {
        val file = File(modelPath)
        if (!file.exists()) {
            return@withContext Result.failure(PlanValidationException(AegiraErrors.modelNotLoaded()))
        }

        try {
            val tInit = System.currentTimeMillis()
            val (engine, backendName) = initFastEngine()
            activeEngine = engine
            android.util.Log.i(
                "AEGIRA_TRACE",
                "LiteRT-LM init ok backend=$backendName took=${System.currentTimeMillis() - tInit}ms"
            )

            val payloadJson = buildCompactPayload(envelope)
            val rawResponse = StringBuilder()
            val fastThinkingOff = ThinkingConfig(enableThinking = false, thinkingTokenBudget = 0)

            val conversation = engine.createConversation(
                ConversationConfig(
                    systemInstruction = Contents.of(AegiraSystemPrompt.PLANNER_PROMPT),
                    maxOutputToken = 200,
                    thinkingConfig = fastThinkingOff
                )
            )
            activeConversation = conversation
            val tGen = System.currentTimeMillis()
            conversation.use { conv ->
                conv.sendMessageStream(
                    text = payloadJson,
                    maxOutputToken = 200,
                    thinkingConfig = fastThinkingOff
                ).collect { chunk ->
                    rawResponse.append(chunk.toString())
                }
            }
            activeConversation = null
            android.util.Log.i(
                "AEGIRA_TRACE",
                "LiteRT-LM gen done backend=$backendName chars=${rawResponse.length} took=${System.currentTimeMillis() - tGen}ms"
            )

            PlanJsonParser.parseAndValidate(rawResponse.toString(), envelope, source)
        } catch (t: Throwable) {
            android.util.Log.e("AEGIRA_TRACE", "LiteRT-LM failure: ${t::class.java.simpleName}: ${t.message}")
            Result.failure(
                PlanValidationException(
                    AegiraErrors.hallucinationAbort(
                        t.message?.take(80) ?: "Offline model failed to run on this phone."
                    )
                )
            )
        } finally {
            wipeAndUnload()
        }
    }

    override suspend fun decideNextNavStep(
        goal: String,
        packageName: String,
        compactScreen: String,
        stepIndex: Int
    ): Result<NavStepDecision> = withContext(Dispatchers.Default) {
        val file = File(modelPath)
        if (!file.exists()) {
            return@withContext Result.failure(PlanValidationException(AegiraErrors.modelNotLoaded()))
        }
        try {
            // Keep engine warm across steps of THIS single navigation task (wiped in finally{} after task ends!).
            val engine = activeEngine ?: initFastEngine().first.also { activeEngine = it }
            val fastThinkingOff = ThinkingConfig(enableThinking = false, thinkingTokenBudget = 0)
            val prompt = buildJsonObject {
                put("goal", goal.take(120))
                put("app", packageName)
                put("step", stepIndex)
                put("ui", compactScreen.take(1200))
            }.toString()

            val rawResponse = StringBuilder()
            val conv = engine.createConversation(
                ConversationConfig(
                    systemInstruction = Contents.of(AegiraSystemPrompt.NAV_STEP_PROMPT),
                    maxOutputToken = 100,
                    thinkingConfig = fastThinkingOff
                )
            )
            activeConversation = conv
            conv.use { c ->
                c.sendMessageStream(
                    text = prompt,
                    maxOutputToken = 100,
                    thinkingConfig = fastThinkingOff
                ).collect { chunk -> rawResponse.append(chunk.toString()) }
            }
            activeConversation = null
            PlanJsonParser.parseNavDecision(rawResponse.toString())
        } catch (t: Throwable) {
            Result.failure(
                PlanValidationException(
                    AegiraErrors.hallucinationAbort(
                        t.message?.take(80) ?: "Navigation step failed safely."
                    )
                )
            )
        }
    }

    override suspend fun suggestAnchorBox(
        screenshotFile: File,
        targetRole: AnchorRole
    ): Result<NormalizedBox> = withContext(Dispatchers.Default) {
        if (!screenshotFile.exists()) {
            return@withContext Result.failure(IllegalArgumentException("Screenshot missing"))
        }
        val fallback = DeterministicMockPlanner().suggestAnchorBox(screenshotFile, targetRole)
        val modelFile = File(modelPath)
        if (!modelFile.exists()) return@withContext fallback

        try {
            val (engine, _) = initFastEngine()
            activeEngine = engine
            val rawResponse = StringBuilder()
            val fastThinkingOff = ThinkingConfig(enableThinking = false, thinkingTokenBudget = 0)
            val conv = engine.createConversation(
                ConversationConfig(
                    maxOutputToken = 120,
                    thinkingConfig = fastThinkingOff
                )
            )
            activeConversation = conv
            conv.use { c ->
                c.sendMessageStream(
                    text = AegiraSystemPrompt.screenshotPrompt(targetRole),
                    maxOutputToken = 120,
                    thinkingConfig = fastThinkingOff
                ).collect { chunk -> rawResponse.append(chunk.toString()) }
            }
            activeConversation = null
            PlanJsonParser.parseAnchorBox(rawResponse.toString()).recoverCatching {
                fallback.getOrThrow()
            }
        } catch (_: Throwable) {
            fallback
        } finally {
            wipeAndUnload()
        }
    }

    override fun wipeAndUnload() {
        val conv = activeConversation
        activeConversation = null
        runCatching { conv?.cancelProcess() }
        val engine = activeEngine
        activeEngine = null
        runCatching { engine?.close() }
    }
}

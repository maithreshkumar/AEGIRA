package org.aegira.app

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings
import android.text.TextUtils
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.NormalizedBox
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.layer1.gate.DeterministicResponder
import org.aegira.layer1.gate.GateDecision
import org.aegira.layer1.gate.Layer1GateProcessor
import org.aegira.layer1.gate.PhoneContactsRepository
import org.aegira.layer1.gate.StatusSnapshotCollector
import org.aegira.layer1.gate.TriggerEventBus
import org.aegira.layer2.brain.DeterministicMockPlanner
import org.aegira.layer2.brain.ImportedModelMeta
import org.aegira.layer2.brain.LiteRtLmPlannerEngine
import org.aegira.layer2.brain.LocalPlannerEngine
import org.aegira.layer2.brain.OfflineModelStore
import org.aegira.layer2.brain.PlanValidationException
import org.aegira.layer3.executor.AegiraAccessibilityBridge
import org.aegira.layer3.executor.EmergencyUnlockController
import org.aegira.layer3.executor.ExecutionResult
import org.aegira.layer3.executor.GroundedActionExecutor
import org.aegira.layer3.executor.TorchController
import java.io.File
import java.util.UUID

class AegiraApplication : Application() {
    lateinit var runtime: AegiraRuntime
        private set

    override fun onCreate() {
        super.onCreate()
        runtime = AegiraRuntime(this)
        runtime.startListening()
    }
}

class AegiraRuntime(private val context: Context) {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val database = AegiraDatabase.getInstance(context)
    val vault = AegiraVaultRepository(database)
    val contactsRepo = PhoneContactsRepository(context)
    val modelStore = OfflineModelStore(context)
    val gate = Layer1GateProcessor(context, vault)
    val statusCollector = StatusSnapshotCollector(context)
    val responder = DeterministicResponder(context)
    val torchController = TorchController(context)
    val unlockController = EmergencyUnlockController(context, gate.rateLimiter)
    val executor = GroundedActionExecutor(context, vault, statusCollector, torchController, unlockController)

    private val _lastError = MutableStateFlow<AegiraError?>(null)
    val lastError: StateFlow<AegiraError?> = _lastError.asStateFlow()

    private val _activeBanner = MutableStateFlow<String?>(null)
    val activeBanner: StateFlow<String?> = _activeBanner.asStateFlow()

    private val _importedModel = MutableStateFlow<ImportedModelMeta?>(modelStore.getImportedModel())
    val importedModel: StateFlow<ImportedModelMeta?> = _importedModel.asStateFlow()

    private val taskLock = Any()

    @Volatile
    private var started = false

    @Volatile
    private var activeTaskJob: Job? = null

    @Volatile
    private var activePlanner: LocalPlannerEngine? = null

    @Volatile
    private var lastActiveContactLabel: String = "Manual Stop"

    @Volatile
    private var lastActiveSourceType: TriggerSourceType = TriggerSourceType.DRY_RUN_TEST

    init {
        AegiraAccessibilityBridge.onEmergencyStopCallback = {
            forceCancelActiveTask()
        }
    }

    fun forceCancelActiveTask() {
        val job = activeTaskJob
        activeTaskJob = null
        val planner = activePlanner
        activePlanner = null
        runCatching { planner?.wipeAndUnload() }
        job?.cancel()
        _activeBanner.value = null
        val stopErr = AegiraErrors.userEmergencyStop()
        _lastError.value = stopErr
        appScope.launch {
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = lastActiveSourceType,
                    contactLabel = lastActiveContactLabel,
                    planSummary = "Cancelled by Emergency STOP",
                    stepsCompleted = 0,
                    totalSteps = 0,
                    outcome = ActivityOutcome.STOPPED_ERROR,
                    error = stopErr
                )
            )
        }
    }

    fun startListening() {
        if (started) return
        started = true
        appScope.launch {
            TriggerEventBus.incomingEvents().collect { event ->
                launchTrackedEvent(event, bypassIdleCheck = false)
            }
        }
    }

    fun clearLastError() {
        _lastError.value = null
    }

    fun refreshModelMeta() {
        _importedModel.value = modelStore.getImportedModel()
    }

    suspend fun runDryRun(senderName: String, message: String, bypassIdleCheck: Boolean = true) {
        val event = RawTriggerEvent(
            eventId = "dryrun-${UUID.randomUUID()}",
            packageName = "org.aegira.dryrun",
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            senderDisplay = senderName,
            senderAddress = null,
            messageText = message,
            receivedAtMs = System.currentTimeMillis()
        )
        launchTrackedEvent(event, bypassIdleCheck = bypassIdleCheck)
    }

    /**
     * Explicit 1-tap offline SMS + live GPS status test ONLY to a saved Trusted Contact.
     * Uses Layer 1 SmsManager directly — works even with ZERO internet / Wi-Fi / mobile data.
     */
    suspend fun sendTestStatusSmsToTrustedContact(senderName: String) {
        val contacts = vault.getEnabledContactsWithHashes()
        val match = contacts.firstOrNull { (c, _) ->
            c.displayName.equals(senderName.trim(), ignoreCase = true)
        }?.first
        if (match == null) {
            _lastError.value = AegiraError(
                code = org.aegira.core.model.AegiraErrorCode.UNTRUSTED_SENDER,
                line1 = "Stopped: Could not send test SMS.",
                line2 = "Cause: \"$senderName\" is not saved in your Trusted People list."
            )
            return
        }
        val snap = statusCollector.capture(includeLocation = true)
        val ok = responder.sendReply(
            replyTokenId = null,
            fallbackPhoneNumber = match.phoneOrEmail,
            messageText = snap.toPlainReassuranceText()
        )
        if (ok) {
            _lastError.value = null
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = TriggerSourceType.NOTIFICATION_SMS,
                    contactLabel = match.displayName,
                    planSummary = "Sent offline SMS status + location test",
                    stepsCompleted = 1,
                    totalSteps = 1,
                    outcome = ActivityOutcome.SUCCEEDED,
                    error = null
                )
            )
        } else {
            _lastError.value = AegiraError(
                code = org.aegira.core.model.AegiraErrorCode.PERMISSION_MISSING,
                line1 = "Stopped: Test SMS was not sent.",
                line2 = "Cause: SMS permission may be off, or no valid SIM/phone number was available."
            )
        }
    }

    private fun launchTrackedEvent(event: RawTriggerEvent, bypassIdleCheck: Boolean) {
        // Evaluate Layer 1 FIRST without cancelling any active trusted task!
        // Prevents WhatsApp summary/duplicate or unrelated notifications from killing running jobs.
        appScope.launch {
            processEvent(event, bypassIdleCheck = bypassIdleCheck)
        }
    }

    suspend fun suggestAnchorBoxOffline(screenshotFile: File, role: AnchorRole): Result<NormalizedBox> {
        val meta = modelStore.getImportedModel()
        val engine: LocalPlannerEngine = if (meta != null) {
            LiteRtLmPlannerEngine(meta.absolutePath)
        } else {
            DeterministicMockPlanner()
        }
        return try {
            engine.suggestAnchorBox(screenshotFile, role)
        } finally {
            engine.wipeAndUnload()
        }
    }

    private suspend fun processEvent(event: RawTriggerEvent, bypassIdleCheck: Boolean) {
        android.util.Log.i("AEGIRA_TRACE", "processEvent source=${event.sourceType} bypassIdle=$bypassIdleCheck")
        when (val decision = gate.evaluate(event, bypassIdleCheck = bypassIdleCheck)) {
            is GateDecision.SilentDrop -> {
                android.util.Log.w("AEGIRA_TRACE", "Gate returned SilentDrop reason=${decision.reason}")
                if (event.sourceType == TriggerSourceType.DRY_RUN_TEST) {
                    _activeBanner.value = null
                    _lastError.value = AegiraError(
                        code = org.aegira.core.model.AegiraErrorCode.UNTRUSTED_SENDER,
                        line1 = "Skipped: Safe test did not trigger.",
                        line2 = "Cause: Sender must match People tab and message must start with \"Hey AEGIRA\" (plus code word for email)."
                    )
                }
            }

            is GateDecision.Rejected -> {
                android.util.Log.w("AEGIRA_TRACE", "Gate returned Rejected code=${decision.error.code}")
                if (event.sourceType == TriggerSourceType.DRY_RUN_TEST || activeTaskJob?.isActive != true) {
                    _lastError.value = decision.error
                    _activeBanner.value = null
                }
                if (decision.error.code != org.aegira.core.model.AegiraErrorCode.USER_ACTIVE_SKIPPED) {
                    vault.logActivity(
                        ActivityEntry(
                            id = UUID.randomUUID().toString(),
                            timestampEpochMs = System.currentTimeMillis(),
                            sourceType = event.sourceType,
                            contactLabel = decision.contactLabel,
                            planSummary = "Request stopped by Layer 1 gate",
                            stepsCompleted = 0,
                            totalSteps = 0,
                            outcome = ActivityOutcome.BLOCKED_SAFETY,
                            error = decision.error
                        )
                    )
                }
            }

            is GateDecision.Passed -> {
                synchronized(taskLock) {
                    activeTaskJob?.cancel()
                    lastActiveSourceType = event.sourceType
                    lastActiveContactLabel = decision.contact.displayName
                    val job = appScope.launch {
                        try {
                            executePassedDecision(event, decision)
                        } catch (_: CancellationException) {
                            runCatching { activePlanner?.wipeAndUnload() }
                            activePlanner = null
                            decision.ephemeralPin?.close()
                            _activeBanner.value = null
                        } finally {
                            synchronized(taskLock) {
                                if (activeTaskJob === kotlin.coroutines.coroutineContext[Job]) {
                                    activeTaskJob = null
                                }
                            }
                        }
                    }
                    activeTaskJob = job
                }
            }
        }
    }

    private suspend fun executePassedDecision(
        event: RawTriggerEvent,
        decision: GateDecision.Passed
    ) {
        val config = vault.getSkillConfig()
        val imported = modelStore.getImportedModel()
        android.util.Log.i(
            "AEGIRA_TRACE",
            "Gate Passed! modelLoaded=${imported != null} sizeMB=${(imported?.sizeBytes ?: 0L) / (1024 * 1024)}"
        )
        _activeBanner.value = if (imported != null) {
            "Loading offline Gemma 4 E2B for ${decision.contact.displayName}…"
        } else {
            "Planning request from ${decision.contact.displayName}…"
        }

        val planner: LocalPlannerEngine = when {
            imported != null -> LiteRtLmPlannerEngine(imported.absolutePath)
            config.useMockPlannerUntilModelImported -> DeterministicMockPlanner()
            else -> {
                decision.ephemeralPin?.close()
                val err = AegiraErrors.modelNotLoaded()
                _lastError.value = err
                _activeBanner.value = null
                return
            }
        }

        activePlanner = planner
        val planResult = planner.plan(decision.envelope)

        val plan = planResult.getOrElse { throwable ->
            planner.wipeAndUnload()
            if (activePlanner === planner) activePlanner = null
            decision.ephemeralPin?.close()
            val err = (throwable as? PlanValidationException)?.aegiraError
                ?: AegiraErrors.modelParseFailed()
            _lastError.value = err
            _activeBanner.value = null
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = event.sourceType,
                    contactLabel = decision.contact.displayName,
                    planSummary = "Planning aborted",
                    stepsCompleted = 0,
                    totalSteps = 0,
                    outcome = ActivityOutcome.STOPPED_ERROR,
                    error = err
                )
            )
            return
        }

        // Deterministic safety guardrail: if the AI ever literally emitted "me"/"myself"/"back"
        // as targetQuery for CALL_CONTACT/SEARCH_CONTACT, resolve it to the requester's own contact name!
        var redirectedSelfCall = false
        val resolvedSteps = plan.steps.map { step ->
            val q = step.targetQuery?.trim()?.lowercase().orEmpty()
            if ((step.type == org.aegira.core.model.ActionType.CALL_CONTACT ||
                    step.type == org.aegira.core.model.ActionType.SEARCH_CONTACT) &&
                q in setOf("me", "myself", "back", "us", "sender", "requester", "this number")
            ) {
                redirectedSelfCall = true
                step.copy(
                    targetQuery = decision.contact.displayName,
                    label = "Locate & call ${decision.contact.displayName}"
                )
            } else step
        }
        val cleanSummary = if (redirectedSelfCall) {
            "Locate & call ${decision.contact.displayName}"
        } else {
            plan.summary
        }
        val safePlan = plan.copy(summary = cleanSummary, steps = resolvedSteps)

        // Keep planner warm ONLY if this plan uses multi-step NAVIGATE_PHONE; otherwise wipe immediately!
        val needsWarmNav = safePlan.steps.any { it.type == org.aegira.core.model.ActionType.NAVIGATE_PHONE }
        if (!needsWarmNav) {
            planner.wipeAndUnload()
            if (activePlanner === planner) activePlanner = null
        }

        _activeBanner.value = "Running: ${safePlan.summary}"
        val unlockAllowed = config.emergencyUnlockEnabled && decision.contact.canRequestEmergencyUnlock
        val result = try {
            executor.executePlan(
                plan = safePlan,
                sourceType = event.sourceType,
                contactLabel = decision.contact.displayName,
                ephemeralPin = decision.ephemeralPin,
                unlockAllowed = unlockAllowed,
                navStepDecider = if (needsWarmNav) {
                    { goal, pkg, screen, idx -> planner.decideNextNavStep(goal, pkg, screen, idx) }
                } else null
            )
        } finally {
            // Amnesiac AI guarantee: wipe & unload engine immediately after task finishes or aborts!
            planner.wipeAndUnload()
            if (activePlanner === planner) activePlanner = null
        }
        _activeBanner.value = null

        when (result) {
            is ExecutionResult.Success -> {
                _lastError.value = null
                result.statusSnapshot?.let { snap ->
                    if (event.sourceType != TriggerSourceType.DRY_RUN_TEST) {
                        responder.sendReply(
                            replyTokenId = decision.replyTokenId,
                            fallbackPhoneNumber = decision.contact.phoneOrEmail,
                            messageText = snap.toPlainReassuranceText()
                        )
                    }
                }
            }

            is ExecutionResult.Stopped -> {
                _lastError.value = result.error
                // Even when a touch step (like PIN unlock / Mobile Data) is OS-blocked,
                // still send a reassuring status reply to the trusted contact when allowed!
                if (config.statusAndLocationEnabled && event.sourceType != TriggerSourceType.DRY_RUN_TEST) {
                    val fallbackSnap = result.statusSnapshot ?: statusCollector.capture(includeLocation = true)
                    responder.sendReply(
                        replyTokenId = decision.replyTokenId,
                        fallbackPhoneNumber = decision.contact.phoneOrEmail,
                        messageText = "${fallbackSnap.toPlainReassuranceText()} | Note: ${result.error.line1}"
                    )
                }
            }
        }
    }

    fun hasContactsPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED

    fun isNotificationAccessEnabled(): Boolean {
        val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")
            ?: return false
        val expected = ComponentName(context, "org.aegira.layer1.gate.AegiraNotificationListenerService")
        return flat.split(':').any { entry ->
            val cn = ComponentName.unflattenFromString(entry)
            cn == expected || entry.contains(context.packageName) && entry.contains("NotificationListener")
        }
    }

    fun isAccessibilityEnabled(): Boolean {
        if (AegiraAccessibilityBridge.isEnabled) return true
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return false
        val splitter = TextUtils.SimpleStringSplitter(':')
        splitter.setString(enabled)
        while (splitter.hasNext()) {
            val s = splitter.next()
            if (s.contains(context.packageName) && s.contains("AegiraAccessibilityService")) return true
        }
        return false
    }
}

package org.aegira.app

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings
import android.text.TextUtils
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import org.aegira.core.model.ActionPlan
import org.aegira.core.model.ActionStep
import org.aegira.core.model.ActionType
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.MessageRecipientType
import org.aegira.core.model.MessagingCommandParser
import org.aegira.core.model.NormalizedBox
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraDatabase
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.KeystoreCipher
import org.aegira.core.security.KeystoreSecurityStatus
import org.aegira.core.security.PermissionChangeEvent
import org.aegira.layer1.gate.DeterministicResponder
import org.aegira.layer1.gate.GateDecision
import org.aegira.layer1.gate.Layer1GateProcessor
import org.aegira.layer1.gate.PhoneContactsRepository
import org.aegira.layer1.gate.PresenceMonitor
import org.aegira.layer1.gate.ReplyDispatchResult
import org.aegira.layer1.gate.StatusSnapshotCollector
import org.aegira.layer1.gate.TriggerEventBus
import org.aegira.layer2.brain.DeterministicMockPlanner
import org.aegira.layer2.brain.ImportedModelMeta
import org.aegira.layer2.brain.LiteRtLmPlannerEngine
import org.aegira.layer2.brain.LocalPlannerEngine
import org.aegira.layer2.brain.OfflineModelStore
import org.aegira.layer2.brain.PlanValidationException
import org.aegira.layer3.executor.AccessibilityActionDriver
import org.aegira.layer3.executor.AegiraAccessibilityBridge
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

class AegiraRuntime(
    private val context: Context,
    val database: AegiraDatabase = AegiraDatabase.getInstance(context),
    private val keystoreCipher: KeystoreCipher = KeystoreCipher(),
    val contactsRepo: PhoneContactsRepository = PhoneContactsRepository(context),
    val modelStore: OfflineModelStore = OfflineModelStore(context),
    val responder: DeterministicResponder = DeterministicResponder(context),
    val torchController: TorchController = TorchController(context),
    private val isLockedProvider: () -> Boolean = { PresenceMonitor.isCurrentlyLocked(context) },
    private val mobileDataStateProvider: (() -> Boolean?)? = null,
    private val driverProvider: (() -> AccessibilityActionDriver?)? = null,
    private val plannerProvider: ((SkillConfig, ImportedModelMeta?) -> LocalPlannerEngine?)? = null,
    private val defaultDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val onBeforePreLaunchAuthHook: (suspend () -> Unit)? = null,
    private val onBeforeTaskRegistrationHook: (suspend () -> Unit)? = null,
    private val onTaskRegisteredHook: (suspend () -> Unit)? = null
) {
    private data class ActiveTaskState(
        val id: String = UUID.randomUUID().toString(),
        val job: Job,
        val contactId: String,
        val contactLabel: String,
        val sourceType: TriggerSourceType,
        val replyTokenId: String?,
        val policyRevision: Long,
        @Volatile var planner: LocalPlannerEngine? = null,
        @Volatile var revokedByPolicy: Boolean = false,
        @Volatile var emergencyStopped: Boolean = false,
        @Volatile var superseded: Boolean = false
    )

    private val appScope = CoroutineScope(SupervisorJob() + defaultDispatcher)

    val vault = AegiraVaultRepository(database, keystoreCipher)
    val gate = Layer1GateProcessor(context, vault)
    val statusCollector = StatusSnapshotCollector(context)
    val executor = GroundedActionExecutor(
        context = context,
        vault = vault,
        statusCollector = statusCollector,
        torchController = torchController,
        isLockedProvider = isLockedProvider,
        mobileDataStateProvider = mobileDataStateProvider,
        driverProvider = driverProvider
    )

    private val _lastError = MutableStateFlow<AegiraError?>(null)
    val lastError: StateFlow<AegiraError?> = _lastError.asStateFlow()

    private val _activeBanner = MutableStateFlow<String?>(null)
    val activeBanner: StateFlow<String?> = _activeBanner.asStateFlow()

    private val _importedModel = MutableStateFlow<ImportedModelMeta?>(modelStore.getImportedModel())
    val importedModel: StateFlow<ImportedModelMeta?> = _importedModel.asStateFlow()

    private val _keystoreStatus = MutableStateFlow(keystoreCipher.inspectKeySecurity())
    val keystoreStatus: StateFlow<KeystoreSecurityStatus> = _keystoreStatus.asStateFlow()

    private val _emergencyStopLatched = MutableStateFlow(AegiraAccessibilityBridge.emergencyStopRequested.get())
    val emergencyStopLatched: StateFlow<Boolean> = _emergencyStopLatched.asStateFlow()

    private val taskLock = Any()
    private val taskLifecycleMutex = Mutex()

    @Volatile
    private var started = false

    @Volatile
    private var activeTask: ActiveTaskState? = null

    @Volatile
    private var lastTrackedTask: ActiveTaskState? = null

    @Volatile
    private var listenerJob: Job? = null

    init {
        AegiraAccessibilityBridge.onEmergencyStopCallback = {
            forceCancelActiveTask()
        }
        appScope.launch {
            vault.permissionChanges.collect { change ->
                try {
                    val targetToStop: ActiveTaskState? = synchronized(taskLock) {
                        val current = activeTask ?: return@synchronized null
                        val matches = when (change) {
                            is PermissionChangeEvent.ContactRemoved -> change.contactId == current.contactId
                            is PermissionChangeEvent.ContactUpdated -> change.contactId == current.contactId
                            PermissionChangeEvent.GlobalConfigUpdated -> true
                        }
                        if (matches) {
                            current.revokedByPolicy = true
                            activeTask = null
                            current
                        } else null
                    }

                    if (change is PermissionChangeEvent.GlobalConfigUpdated) {
                        TriggerEventBus.invalidateHandlesUpToSeq(vault.lastPolicyChangeSeq.value)
                    }
                    if (targetToStop != null) {
                        cancelTaskForRevocation(targetToStop)
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    android.util.Log.e("AEGIRA_TRACE", "Error processing permission change event", t)
                }
            }
        }
    }

    fun refreshKeystoreStatus() {
        _keystoreStatus.value = keystoreCipher.inspectKeySecurity()
        _emergencyStopLatched.value = AegiraAccessibilityBridge.emergencyStopRequested.get()
    }

    /**
     * Explicit owner-initiated resume after an Emergency STOP in UI.
     * Clears the active STOP latch while preserving monotonic `stopEpoch` so any pre-STOP
     * queued events remain permanently blocked.
     */
    fun resumeAfterEmergencyStop() {
        AegiraAccessibilityBridge.resumeAfterEmergencyStopByOwner()
        _emergencyStopLatched.value = false
        if (_lastError.value?.code == AegiraErrorCode.USER_EMERGENCY_STOP) {
            _lastError.value = null
        }
    }

    private suspend fun cancelTaskForRevocation(task: ActiveTaskState) {
        AegiraAccessibilityBridge.requestRevocationStop()
        TriggerEventBus.invalidateReplyHandle(task.replyTokenId)
        val planner = task.planner
        task.planner = null
        appScope.launch { runCatching { planner?.wipeAndUnload() } }
        // Safe cancelAndJoin outside taskLock with bounded timeout so native close can never deadlock revocation.
        withTimeoutOrNull(1_500L) {
            task.job.cancelAndJoin()
        } ?: task.job.cancel()

        _activeBanner.value = null
        val revokedErr = AegiraErrors.safetyBlocked("Permissions changed while task was running.")
        _lastError.value = revokedErr
        try {
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = task.sourceType,
                    contactLabel = task.contactLabel,
                    planSummary = "Stopped after permission revocation",
                    stepsCompleted = 0,
                    totalSteps = 0,
                    outcome = ActivityOutcome.BLOCKED_SAFETY,
                    error = revokedErr
                )
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            android.util.Log.e("AEGIRA_TRACE", "Failed to log revocation activity", t)
        }
    }

    fun forceCancelActiveTask() {
        // Atomically set stop flag & advance bridge stopEpoch BEFORE checking activeTask, preventing
        // any concurrent startup from clearing this stop request.
        AegiraAccessibilityBridge.requestEmergencyStop(invokeCallback = false)
        _emergencyStopLatched.value = true
        val current: ActiveTaskState? = synchronized(taskLock) {
            val existing = activeTask
            if (existing != null) {
                existing.emergencyStopped = true
                activeTask = null
            }
            existing
        }
        val planner = current?.planner
        current?.planner = null
        appScope.launch { runCatching { planner?.wipeAndUnload() } }
        TriggerEventBus.invalidateReplyHandle(current?.replyTokenId)
        current?.job?.cancel()
        _activeBanner.value = null
        val stopErr = AegiraErrors.userEmergencyStop()
        _lastError.value = stopErr
        appScope.launch {
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = current?.sourceType ?: TriggerSourceType.DRY_RUN_TEST,
                    contactLabel = current?.contactLabel ?: "Manual Stop",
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
        listenerJob = appScope.launch {
            TriggerEventBus.incomingEvents().collect { event ->
                // Strictly bind to the event's ingress epoch captured at emission; NEVER re-sample
                // currentStopEpoch() after collection.
                launchTrackedEvent(event, bypassIdleCheck = false, initialStopEpoch = event.ingressStopEpoch)
            }
        }
    }

    fun stopListening() {
        started = false
        listenerJob?.cancel()
        listenerJob = null
    }

    fun shutdown() {
        stopListening()
        appScope.cancel()
    }

    fun clearLastError() {
        _lastError.value = null
    }

    fun refreshModelMeta() {
        _importedModel.value = modelStore.getImportedModel()
    }

    suspend fun runDryRun(senderName: String, message: String, bypassIdleCheck: Boolean = true): Job {
        val event = RawTriggerEvent(
            eventId = "dryrun-${UUID.randomUUID()}",
            packageName = "org.aegira.dryrun",
            sourceType = TriggerSourceType.DRY_RUN_TEST,
            senderDisplay = senderName,
            senderAddress = null,
            messageText = message,
            receivedAtMs = System.currentTimeMillis()
        )
        return launchTrackedEvent(event, bypassIdleCheck = bypassIdleCheck)
    }

    suspend fun resolveDiagnosticSmsRecipient(senderName: String): TrustedContact? {
        val trimmed = senderName.trim()
        if (trimmed.isEmpty()) return null
        return vault.getEnabledContactsWithHashes()
            .firstOrNull { (c, _) -> c.displayName.equals(trimmed, ignoreCase = true) }
            ?.first
    }

    /**
     * Explicit owner-initiated offline diagnostic SMS test ONLY to a confirmed saved Trusted Contact.
     * Completely separate from automated notification replies; requires visible phone number and confirmation in UI.
     */
    suspend fun sendTestStatusSmsToTrustedContact(senderName: String, confirmedContactId: String? = null) {
        val match = resolveDiagnosticSmsRecipient(senderName)
        if (match == null || (confirmedContactId != null && match.id != confirmedContactId)) {
            _lastError.value = AegiraError(
                code = AegiraErrorCode.UNTRUSTED_SENDER,
                line1 = "Stopped: Could not send test SMS.",
                line2 = "Cause: \"$senderName\" is not an active saved contact in Trusted People."
            )
            return
        }
        val targetAddress = match.phoneOrEmail.trim()
        if (targetAddress.isEmpty() || targetAddress.contains('@')) {
            _lastError.value = AegiraError(
                code = AegiraErrorCode.PERMISSION_MISSING,
                line1 = "Stopped: Diagnostic SMS was not sent.",
                line2 = "Cause: Contact has no phone number (email addresses cannot receive SMS)."
            )
            return
        }
        val snap = statusCollector.capture(includeStatus = true, includeLocation = true)
        val text = snap.toAuthorizedText(includeStatus = true, includeLocation = true)
            ?: return
        val ok = responder.sendDiagnosticSms(
            phoneNumber = match.phoneOrEmail,
            messageText = text
        )
        if (ok) {
            _lastError.value = null
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = TriggerSourceType.NOTIFICATION_SMS,
                    contactLabel = match.displayName,
                    planSummary = "Sent owner diagnostic SMS (status + location)",
                    stepsCompleted = 1,
                    totalSteps = 1,
                    outcome = ActivityOutcome.SUCCEEDED,
                    error = null
                )
            )
        } else {
            _lastError.value = AegiraError(
                code = AegiraErrorCode.PERMISSION_MISSING,
                line1 = "Stopped: Diagnostic SMS was not sent.",
                line2 = "Cause: SMS permission may be off, email address cannot receive SMS, or SIM unavailable."
            )
        }
    }

    suspend fun suggestAnchorBoxOffline(screenshotFile: File, role: AnchorRole): Result<NormalizedBox> {
        val meta = modelStore.getImportedModel()
        val engine: LocalPlannerEngine = plannerProvider?.invoke(vault.getSkillConfig(), meta) ?: if (meta != null) {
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

    fun launchTrackedEvent(
        event: RawTriggerEvent,
        bypassIdleCheck: Boolean,
        initialStopEpoch: Long = event.ingressStopEpoch
    ): Job =
        appScope.launch {
            processEvent(event, bypassIdleCheck = bypassIdleCheck, initialStopEpoch = initialStopEpoch)
        }

    internal suspend fun processEvent(
        event: RawTriggerEvent,
        bypassIdleCheck: Boolean,
        initialStopEpoch: Long = event.ingressStopEpoch
    ) {
        android.util.Log.i("AEGIRA_TRACE", "processEvent source=${event.sourceType} bypassIdle=$bypassIdleCheck")
        val stopLatched = AegiraAccessibilityBridge.emergencyStopRequested.get()
        val epochMismatch = initialStopEpoch < 0L || initialStopEpoch != AegiraAccessibilityBridge.currentStopEpoch()
        if (stopLatched || epochMismatch) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            _activeBanner.value = null
            _emergencyStopLatched.value = stopLatched
            if (stopLatched) {
                _lastError.value = AegiraErrors.userEmergencyStop()
            }
            return
        }
        val lockedNow = isLockedProvider()
        when (val decision = gate.evaluate(event, bypassIdleCheck = bypassIdleCheck, isLockedOverride = lockedNow)) {
            is GateDecision.SilentDrop -> {
                android.util.Log.w("AEGIRA_TRACE", "Gate returned SilentDrop reason=${decision.reason}")
                TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
                if (event.sourceType == TriggerSourceType.DRY_RUN_TEST) {
                    _activeBanner.value = null
                    _lastError.value = AegiraError(
                        code = AegiraErrorCode.UNTRUSTED_SENDER,
                        line1 = "Skipped: Safe test did not trigger.",
                        line2 = "Cause: Sender must match People tab and message must start with \"Hey AEGIRA\" (plus code word for email)."
                    )
                }
            }

            is GateDecision.Rejected -> {
                android.util.Log.w("AEGIRA_TRACE", "Gate returned Rejected code=${decision.error.code}")
                TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
                val hasActiveTask = synchronized(taskLock) { activeTask?.job?.isActive == true }
                if (event.sourceType == TriggerSourceType.DRY_RUN_TEST || !hasActiveTask) {
                    _lastError.value = decision.error
                    _activeBanner.value = null
                }
                if (decision.error.code != AegiraErrorCode.USER_ACTIVE_SKIPPED) {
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
                val entryStopEpoch = initialStopEpoch
                val launchedState: ActiveTaskState? = taskLifecycleMutex.withLock {
                    val previousTask: ActiveTaskState? = synchronized(taskLock) {
                        val existing = activeTask ?: lastTrackedTask
                        if (existing != null) {
                            if (!existing.revokedByPolicy && !existing.emergencyStopped) {
                                existing.superseded = true
                            }
                            if (activeTask?.id == existing.id) {
                                activeTask = null
                            }
                        }
                        existing
                    }
                    if (previousTask != null) {
                        TriggerEventBus.invalidateReplyHandle(previousTask.replyTokenId)
                        val oldPlanner = previousTask.planner
                        previousTask.planner = null
                        if (oldPlanner != null) {
                            appScope.launch { runCatching { oldPlanner.wipeAndUnload() } }
                        }
                        withTimeoutOrNull(1_000L) {
                            previousTask.job.cancelAndJoin()
                        } ?: previousTask.job.cancel()
                    }

                    if (AegiraAccessibilityBridge.currentStopEpoch() != entryStopEpoch) {
                        TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                        _activeBanner.value = null
                        if (_lastError.value?.code != AegiraErrorCode.USER_EMERGENCY_STOP) {
                            _lastError.value = AegiraErrors.userEmergencyStop()
                        }
                        return@withLock null
                    }

                    onBeforePreLaunchAuthHook?.invoke()

                    val preAuthRevocationEpoch = AegiraAccessibilityBridge.currentRevocationEpoch()

                    // Authoritative check after queuing/drain: never launch execution if policyRevision or stopEpoch drifted.
                    val preLaunchAuth = vault.resolveLiveAuthorization(
                        contactId = decision.contact.id,
                        isDeviceLocked = isLockedProvider(),
                        emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
                        expectedCodeWordHash = decision.codeWordHashSnapshot,
                        enforceCodeWordSnapshot = true,
                        expectedPolicyRevision = decision.policyRevision
                    )
                    if (preLaunchAuth == null) {
                        AegiraAccessibilityBridge.requestRevocationStop()
                        TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                        val staleErr = AegiraErrors.safetyBlocked("Authorization changed before task started.")
                        _activeBanner.value = null
                        _lastError.value = staleErr
                        vault.logActivity(
                            ActivityEntry(
                                id = UUID.randomUUID().toString(),
                                timestampEpochMs = System.currentTimeMillis(),
                                sourceType = event.sourceType,
                                contactLabel = decision.contact.displayName,
                                planSummary = "Blocked due to policy revision change",
                                stepsCompleted = 0,
                                totalSteps = 0,
                                outcome = ActivityOutcome.BLOCKED_SAFETY,
                                error = staleErr
                            )
                        )
                        return@withLock null
                    }

                    onBeforeTaskRegistrationHook?.invoke()

                    val taskRef = arrayOfNulls<ActiveTaskState>(1)
                    val job = appScope.launch(start = kotlinx.coroutines.CoroutineStart.LAZY) {
                        val state = taskRef[0]!!
                        try {
                            executePassedDecision(event, decision, state, entryStopEpoch)
                        } catch (ce: CancellationException) {
                            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                            runCatching { state.planner?.wipeAndUnload() }
                            state.planner = null
                            _activeBanner.value = null
                            throw ce
                        } catch (_: Throwable) {
                            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                            runCatching { state.planner?.wipeAndUnload() }
                            state.planner = null
                            _activeBanner.value = null
                            val err = AegiraError(
                                code = AegiraErrorCode.INTERNAL_ERROR,
                                line1 = "Stopped: Unexpected runtime error.",
                                line2 = "Cause: Execution halted safely without sending external replies."
                            )
                            _lastError.value = err
                            vault.logActivity(
                                ActivityEntry(
                                    id = UUID.randomUUID().toString(),
                                    timestampEpochMs = System.currentTimeMillis(),
                                    sourceType = event.sourceType,
                                    contactLabel = decision.contact.displayName,
                                    planSummary = "Stopped due to unexpected error",
                                    stepsCompleted = 0,
                                    totalSteps = 0,
                                    outcome = ActivityOutcome.STOPPED_ERROR,
                                    error = err
                                )
                            )
                        } finally {
                            synchronized(taskLock) {
                                if (activeTask?.id == state.id) {
                                    activeTask = null
                                }
                                if (lastTrackedTask?.id == state.id) {
                                    lastTrackedTask = null
                                }
                            }
                        }
                    }
                    val newState = ActiveTaskState(
                        job = job,
                        contactId = decision.contact.id,
                        contactLabel = decision.contact.displayName,
                        sourceType = event.sourceType,
                        replyTokenId = decision.replyTokenId,
                        policyRevision = decision.policyRevision
                    )
                    taskRef[0] = newState

                    // Atomic check-revision-epoch-clear-and-register under taskLock + bridge.stateLock (strictly acyclic).
                    val registered = synchronized(taskLock) {
                        if (vault.policyRevision.value != decision.policyRevision) {
                            false
                        } else if (!AegiraAccessibilityBridge.clearPriorStopIfEpochMatches(
                                expectedStopEpoch = entryStopEpoch,
                                expectedRevocationEpoch = preAuthRevocationEpoch
                            )
                        ) {
                            false
                        } else {
                            activeTask = newState
                            lastTrackedTask = newState
                            true
                        }
                    }
                    if (!registered) {
                        TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                        job.cancel()
                        _activeBanner.value = null
                        if (AegiraAccessibilityBridge.emergencyStopRequested.get() ||
                            AegiraAccessibilityBridge.currentStopEpoch() != entryStopEpoch
                        ) {
                            if (_lastError.value?.code != AegiraErrorCode.USER_EMERGENCY_STOP) {
                                _lastError.value = AegiraErrors.userEmergencyStop()
                            }
                        } else {
                            AegiraAccessibilityBridge.requestRevocationStop()
                            _lastError.value = AegiraErrors.safetyBlocked("Authorization changed before task started.")
                        }
                        return@withLock null
                    }
                    if (!job.start()) {
                        synchronized(taskLock) {
                            if (activeTask?.id == newState.id) activeTask = null
                            if (lastTrackedTask?.id == newState.id) lastTrackedTask = null
                        }
                        TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                        return@withLock null
                    }
                    newState
                }
                launchedState?.job?.join()
            }
        }
    }

    private suspend fun executePassedDecision(
        event: RawTriggerEvent,
        decision: GateDecision.Passed,
        taskState: ActiveTaskState,
        entryStopEpoch: Long
    ) {
        onTaskRegisteredHook?.invoke()

        fun isTaskInvalidated(): Boolean =
            taskState.revokedByPolicy ||
                taskState.emergencyStopped ||
                taskState.superseded ||
                AegiraAccessibilityBridge.isStopOrRevoked() ||
                AegiraAccessibilityBridge.currentStopEpoch() != entryStopEpoch ||
                vault.policyRevision.value != decision.policyRevision

        if (isTaskInvalidated()) {
            if (taskState.revokedByPolicy || vault.policyRevision.value != decision.policyRevision) {
                AegiraAccessibilityBridge.requestRevocationStop()
            }
            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
            return
        }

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

        val planner: LocalPlannerEngine = plannerProvider?.invoke(config, imported) ?: when {
            imported != null -> LiteRtLmPlannerEngine(imported.absolutePath)
            config.useMockPlannerUntilModelImported -> DeterministicMockPlanner()
            else -> {
                val err = AegiraErrors.modelNotLoaded()
                _lastError.value = err
                _activeBanner.value = null
                dispatchFailureIfPermitted(event, decision, taskState, err, entryStopEpoch)
                return
            }
        }

        taskState.planner = planner
        if (isTaskInvalidated()) {
            planner.wipeAndUnload()
            if (taskState.planner === planner) taskState.planner = null
            if (taskState.revokedByPolicy || vault.policyRevision.value != decision.policyRevision) {
                AegiraAccessibilityBridge.requestRevocationStop()
            }
            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
            return
        }
        val planResult = planner.plan(decision.envelope)

        val plan = planResult.getOrElse { throwable ->
            planner.wipeAndUnload()
            if (taskState.planner === planner) taskState.planner = null
            if (throwable is CancellationException) throw throwable
            if (isTaskInvalidated()) {
                if (taskState.revokedByPolicy || vault.policyRevision.value != decision.policyRevision) {
                    AegiraAccessibilityBridge.requestRevocationStop()
                }
                TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                return
            }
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
            dispatchFailureIfPermitted(event, decision, taskState, err, entryStopEpoch)
            return
        }

        // Resolve self-referential "me"/"myself"/"back" call targets to requester's verified displayName.
        // SEND_MESSAGE SELF_REQUESTER targets intentionally keep canonical "SELF" and resolve by contactId.
        var redirectedSelfCall = false
        val resolvedSteps = plan.steps.map { step ->
            val q = step.targetQuery?.trim()?.lowercase().orEmpty()
            if ((step.type == ActionType.CALL_CONTACT ||
                    step.type == ActionType.SEARCH_CONTACT) &&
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

        // Pre-execution live re-authorization check against persisted vault state & authoritative policyRevision.
        val livePreAuth = if (isTaskInvalidated()) null else vault.resolveLiveAuthorization(
            contactId = decision.contact.id,
            isDeviceLocked = isLockedProvider(),
            emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
            expectedCodeWordHash = decision.codeWordHashSnapshot,
            enforceCodeWordSnapshot = true,
            expectedPolicyRevision = decision.policyRevision
        )
        val liveTrustedNamesPre = if (livePreAuth != null) {
            vault.getEnabledContactsWithHashes()
                .filter { it.first.enabled }
                .map { org.aegira.core.security.InputSanitizer.sanitize(it.first.displayName, maxLength = 120) }
        } else null
        val oversizedMessageStep = safePlan.steps.any { step ->
            step.type == ActionType.SEND_MESSAGE &&
                (step.messageBody?.trim()?.length ?: 0) > MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH
        }
        val unsafePlanContent = org.aegira.core.security.InputSanitizer.containsProhibitedRawChars(safePlan.summary) ||
            org.aegira.core.security.RedLinePolicy.findBlockedPhraseInCommand(safePlan.summary) != null ||
            safePlan.steps.any { step ->
                val q = step.targetQuery
                val b = step.messageBody
                org.aegira.core.security.InputSanitizer.containsProhibitedRawChars(step.label) ||
                    org.aegira.core.security.RedLinePolicy.findBlockedPhraseInCommand(step.label) != null ||
                    (q != null && (
                        org.aegira.core.security.InputSanitizer.containsProhibitedRawChars(q) ||
                            org.aegira.core.security.RedLinePolicy.findBlockedPhraseInCommand(q) != null
                        )) ||
                    (b != null && (
                        org.aegira.core.security.InputSanitizer.containsProhibitedRawChars(b) ||
                            org.aegira.core.security.RedLinePolicy.findBlockedPhraseInCommand(b) != null
                        ))
            }
        val preValidationErr = when {
            livePreAuth == null -> AegiraErrors.safetyBlocked("Authorization was revoked before execution started.")
            oversizedMessageStep -> AegiraErrors.safetyBlocked(
                "Message body exceeds maximum allowed length (${MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH} characters)."
            )
            unsafePlanContent -> AegiraErrors.safetyBlocked("Planned output contained unsafe or blocked text.")
            else -> {
                val snapshotNames = decision.envelope.trustedContactNames ?: liveTrustedNamesPre
                MessagingCommandParser.validatePlanAgainstCommand(
                    sanitizedCommand = decision.envelope.sanitizedCommand,
                    steps = safePlan.steps,
                    trustedContactNames = snapshotNames
                ) ?: MessagingCommandParser.validatePlanAgainstCommand(
                    sanitizedCommand = decision.envelope.sanitizedCommand,
                    steps = safePlan.steps,
                    trustedContactNames = liveTrustedNamesPre
                ) ?: PermissionPolicy.validatePlanSteps(
                    steps = safePlan.steps,
                    allowedActions = livePreAuth.authorization.allowedActions,
                    isDeviceLocked = livePreAuth.authorization.isDeviceLocked
                )
            }
        }
        if (preValidationErr != null || livePreAuth == null) {
            planner.wipeAndUnload()
            if (taskState.planner === planner) taskState.planner = null
            if (livePreAuth == null || vault.policyRevision.value != decision.policyRevision) {
                AegiraAccessibilityBridge.requestRevocationStop()
            }
            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
            val err = preValidationErr ?: AegiraErrors.safetyBlocked("Authorization was revoked before execution started.")
            _lastError.value = err
            _activeBanner.value = null
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = event.sourceType,
                    contactLabel = decision.contact.displayName,
                    planSummary = "Blocked after permission check",
                    stepsCompleted = 0,
                    totalSteps = 0,
                    outcome = ActivityOutcome.BLOCKED_SAFETY,
                    error = err
                )
            )
            return
        }

        // Keep planner warm ONLY if this plan uses multi-step NAVIGATE_PHONE; otherwise wipe immediately!
        val needsWarmNav = safePlan.steps.any { it.type == ActionType.NAVIGATE_PHONE }
        if (!needsWarmNav) {
            planner.wipeAndUnload()
            if (taskState.planner === planner) taskState.planner = null
        }

        _activeBanner.value = "Running: ${safePlan.summary}"
        val result = try {
            executor.executePlan(
                plan = safePlan,
                sourceType = event.sourceType,
                contactId = decision.contact.id,
                contactLabel = decision.contact.displayName,
                initialAllowedActions = livePreAuth.authorization.allowedActions,
                emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
                expectedCodeWordHash = decision.codeWordHashSnapshot,
                expectedPolicyRevision = decision.policyRevision,
                expectedStopEpoch = entryStopEpoch,
                navStepDecider = if (needsWarmNav) {
                    { goal, pkg, screen, idx -> planner.decideNextNavStep(goal, pkg, screen, idx) }
                } else null,
                outboundMessageSender = { step ->
                    dispatchOutboundMessage(event, decision, taskState, step, entryStopEpoch)
                }
            )
        } finally {
            planner.wipeAndUnload()
            if (taskState.planner === planner) taskState.planner = null
            _activeBanner.value = null
        }

        if (isTaskInvalidated()) {
            if (taskState.revokedByPolicy || vault.policyRevision.value != decision.policyRevision) {
                AegiraAccessibilityBridge.requestRevocationStop()
            }
            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
            return
        }

        val livePostAuth = vault.resolveLiveAuthorization(
            contactId = decision.contact.id,
            isDeviceLocked = isLockedProvider(),
            emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
            expectedCodeWordHash = decision.codeWordHashSnapshot,
            enforceCodeWordSnapshot = true,
            expectedPolicyRevision = decision.policyRevision
        )

        when (result) {
            is ExecutionResult.Success -> {
                _lastError.value = null
                val snap = result.statusSnapshot
                if (snap == null || event.sourceType == TriggerSourceType.DRY_RUN_TEST || livePostAuth == null) {
                    TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                    return
                }

                val requestedStatus = safePlan.steps.any { it.type == ActionType.GET_STATUS_SNAPSHOT }
                val requestedLocation = safePlan.steps.any { it.type == ActionType.SHARE_LOCATION_TO_REQUESTER }
                val allowed = livePostAuth.authorization.allowedActions
                val includeStatus = requestedStatus && (ActionType.GET_STATUS_SNAPSHOT in allowed)
                val includeLocation = requestedLocation && (ActionType.SHARE_LOCATION_TO_REQUESTER in allowed)
                val replyText = snap.toAuthorizedText(includeStatus = includeStatus, includeLocation = includeLocation)

                if (replyText == null) {
                    TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
                    return
                }

                responder.sendAuthorizedReply(
                    sourceType = event.sourceType,
                    replyTokenId = decision.replyTokenId,
                    fallbackPhoneNumber = livePostAuth.contact.phoneOrEmail,
                    messageText = replyText,
                    isGroupConversation = event.isGroupConversation,
                    senderIdentityVerified = decision.senderIdentityVerified,
                    liveAuthCheck = {
                        if (isTaskInvalidated()) {
                            null
                        } else {
                            vault.resolveLiveAuthorization(
                                contactId = decision.contact.id,
                                isDeviceLocked = isLockedProvider(),
                                emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
                                expectedCodeWordHash = decision.codeWordHashSnapshot,
                                enforceCodeWordSnapshot = true,
                                expectedPolicyRevision = decision.policyRevision
                            )?.authorization
                        }
                    },
                    failureError = null
                )
            }

            is ExecutionResult.Stopped -> {
                _lastError.value = result.error
                dispatchFailureIfPermitted(event, decision, taskState, result.error, entryStopEpoch)
            }
        }
    }

    private suspend fun dispatchOutboundMessage(
        event: RawTriggerEvent,
        decision: GateDecision.Passed,
        taskState: ActiveTaskState,
        step: ActionStep,
        entryStopEpoch: Long
    ): AegiraError? {
        fun isAborted(): Boolean =
            taskState.revokedByPolicy ||
                taskState.emergencyStopped ||
                taskState.superseded ||
                AegiraAccessibilityBridge.isStopOrRevoked() ||
                AegiraAccessibilityBridge.currentStopEpoch() != entryStopEpoch ||
                vault.policyRevision.value != decision.policyRevision

        if (isAborted()) {
            return AegiraErrors.safetyBlocked("Authorization was revoked or task was stopped.")
        }

        val liveAuth = vault.resolveLiveAuthorization(
            contactId = decision.contact.id,
            isDeviceLocked = isLockedProvider(),
            emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
            expectedCodeWordHash = decision.codeWordHashSnapshot,
            enforceCodeWordSnapshot = true,
            expectedPolicyRevision = decision.policyRevision
        ) ?: return AegiraErrors.safetyBlocked("Authorization was revoked before sending message.")

        if (ActionType.SEND_MESSAGE !in liveAuth.authorization.allowedActions ||
            !liveAuth.authorization.automatedReplyAuthorized
        ) {
            return AegiraErrors.safetyBlocked("Messaging permission is disabled or unauthorized.")
        }

        val body = step.messageBody?.trim()?.takeIf { it.isNotEmpty() }
            ?: return AegiraErrors.hallucinationAbort("Message body was missing.")
        if (body.length > MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH) {
            return AegiraErrors.safetyBlocked(
                "Message body exceeds maximum allowed length (${MessagingCommandParser.MAX_MESSAGE_BODY_LENGTH} characters)."
            )
        }
        if (org.aegira.core.security.InputSanitizer.containsProhibitedRawChars(body) ||
            org.aegira.core.security.RedLinePolicy.findBlockedPhraseInCommand(body) != null
        ) {
            return AegiraErrors.safetyBlocked("Message body contains unsafe or blocked content.")
        }
        if (body.contains("[PIN_REDACTED]", ignoreCase = true)) {
            return AegiraErrors.safetyBlocked("Redacted credential placeholders cannot be sent externally.")
        }
        val recipientType = step.recipientType
            ?: return AegiraErrors.safetyBlocked("Recipient type was missing.")

        val liveEnabledContacts = vault.getEnabledContactsWithHashes()
            .filter { it.first.enabled }
            .map { it.first }
        val liveTrustedNamesDispatch = liveEnabledContacts.map {
            org.aegira.core.security.InputSanitizer.sanitize(it.displayName, maxLength = 120)
        }
        MessagingCommandParser.validatePlanAgainstCommand(
            sanitizedCommand = decision.envelope.sanitizedCommand,
            steps = listOf(step.copy(messageBody = body)),
            trustedContactNames = liveTrustedNamesDispatch
        )?.let { return it }

        return when (recipientType) {
            MessageRecipientType.SELF_REQUESTER -> {
                // Directly resolve ONLY the authenticated sender via decision.contact.id (zero global search!).
                if (step.targetQuery != null && !step.targetQuery.equals("SELF", ignoreCase = true)) {
                    return AegiraErrors.safetyBlocked("SELF_REQUESTER message target mismatch.")
                }
                if (event.sourceType == TriggerSourceType.DRY_RUN_TEST) {
                    return null
                }
                val res = responder.sendAuthorizedReply(
                    sourceType = event.sourceType,
                    replyTokenId = decision.replyTokenId,
                    fallbackPhoneNumber = liveAuth.contact.phoneOrEmail,
                    messageText = body,
                    isGroupConversation = event.isGroupConversation,
                    senderIdentityVerified = decision.senderIdentityVerified,
                    liveAuthCheck = {
                        if (isAborted()) null else vault.resolveLiveAuthorization(
                            contactId = decision.contact.id,
                            isDeviceLocked = isLockedProvider(),
                            emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
                            expectedCodeWordHash = decision.codeWordHashSnapshot,
                            enforceCodeWordSnapshot = true,
                            expectedPolicyRevision = decision.policyRevision
                        )?.authorization
                    },
                    failureError = null
                )
                when (res) {
                    ReplyDispatchResult.SentRemoteInput, ReplyDispatchResult.SentCarrierSms -> null
                    is ReplyDispatchResult.Withheld -> AegiraErrors.safetyBlocked(res.reason)
                    is ReplyDispatchResult.SendFailed -> AegiraErrors.postConditionFailed(res.reason)
                }
            }

            MessageRecipientType.NAMED_CONTACT -> {
                // Never hijack requester's RemoteInput thread to message a different person.
                val rawQuery = step.targetQuery?.trim().orEmpty()
                if (rawQuery.isEmpty() || rawQuery.equals("SELF", ignoreCase = true)) {
                    return AegiraErrors.hallucinationAbort("Named recipient was missing.")
                }
                val matches = liveEnabledContacts.filter { c ->
                    MessagingCommandParser.normalizeForNameMatch(c.displayName) ==
                        MessagingCommandParser.normalizeForNameMatch(rawQuery)
                }
                if (matches.isEmpty()) {
                    return AegiraErrors.safetyBlocked("Recipient \"$rawQuery\" is not an enabled trusted contact.")
                }
                if (matches.size > 1) {
                    return AegiraErrors.safetyBlocked("Multiple trusted contacts named \"$rawQuery\"; refusing ambiguous recipient.")
                }
                val recipient = matches.single()
                if (recipient.phoneOrEmail.contains('@') || recipient.phoneOrEmail.filter { it.isDigit() || it == '+' }.length < 7) {
                    return AegiraErrors.safetyBlocked("Trusted contact \"${recipient.displayName}\" has no verified SMS phone number.")
                }
                if (event.sourceType == TriggerSourceType.DRY_RUN_TEST) {
                    return null
                }
                val res = responder.sendAuthorizedOutboundSms(
                    phoneNumber = recipient.phoneOrEmail,
                    messageText = body,
                    senderIdentityVerified = decision.senderIdentityVerified,
                    sourceType = event.sourceType,
                    liveAuthCheck = {
                        if (isAborted()) null else vault.resolveLiveAuthorization(
                            contactId = decision.contact.id,
                            isDeviceLocked = isLockedProvider(),
                            emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
                            expectedCodeWordHash = decision.codeWordHashSnapshot,
                            enforceCodeWordSnapshot = true,
                            expectedPolicyRevision = decision.policyRevision
                        )?.authorization
                    }
                )
                when (res) {
                    ReplyDispatchResult.SentRemoteInput, ReplyDispatchResult.SentCarrierSms -> null
                    is ReplyDispatchResult.Withheld -> AegiraErrors.safetyBlocked(res.reason)
                    is ReplyDispatchResult.SendFailed -> AegiraErrors.postConditionFailed(res.reason)
                }
            }
        }
    }

    private suspend fun dispatchFailureIfPermitted(
        event: RawTriggerEvent,
        decision: GateDecision.Passed,
        taskState: ActiveTaskState,
        error: AegiraError,
        entryStopEpoch: Long
    ) {
        val rejectedMessagingIntent = org.aegira.core.model.MessagingCommandParser.parse(
            sanitizedCommand = decision.envelope.sanitizedCommand,
            trustedContactNames = decision.envelope.trustedContactNames
        ) is org.aegira.core.model.MessagingIntentParseResult.Invalid
        val suppressedFailureCode = error.code in setOf(
            AegiraErrorCode.USER_EMERGENCY_STOP,
            AegiraErrorCode.SAFETY_POLICY_BLOCKED,
            AegiraErrorCode.HALLUCINATION_ABORT,
            AegiraErrorCode.MODEL_PARSE_FAILED,
            AegiraErrorCode.MODEL_NOT_LOADED,
            AegiraErrorCode.MODEL_INTEGRITY_FAILED
        )
        val revokedOrCancelled =
            taskState.revokedByPolicy ||
                taskState.emergencyStopped ||
                taskState.superseded ||
                AegiraAccessibilityBridge.isStopOrRevoked() ||
                AegiraAccessibilityBridge.currentStopEpoch() != entryStopEpoch ||
                vault.policyRevision.value != decision.policyRevision ||
                suppressedFailureCode ||
                rejectedMessagingIntent

        if (revokedOrCancelled || event.sourceType == TriggerSourceType.DRY_RUN_TEST) {
            TriggerEventBus.invalidateReplyHandle(decision.replyTokenId)
            return
        }

        // Failure containment: NEVER capture or attach phone status/location to any failure response.
        responder.sendAuthorizedReply(
            sourceType = event.sourceType,
            replyTokenId = decision.replyTokenId,
            fallbackPhoneNumber = decision.contact.phoneOrEmail,
            messageText = AegiraErrors.safeFailureReplyText(error),
            isGroupConversation = event.isGroupConversation,
            senderIdentityVerified = decision.senderIdentityVerified,
            liveAuthCheck = {
                if (taskState.revokedByPolicy ||
                    taskState.emergencyStopped ||
                    taskState.superseded ||
                    AegiraAccessibilityBridge.isStopOrRevoked() ||
                    AegiraAccessibilityBridge.currentStopEpoch() != entryStopEpoch ||
                    vault.policyRevision.value != decision.policyRevision
                ) {
                    null
                } else {
                    vault.resolveLiveAuthorization(
                        contactId = decision.contact.id,
                        isDeviceLocked = isLockedProvider(),
                        emergencyCodeWordVerified = decision.emergencyCodeWordVerified,
                        expectedCodeWordHash = decision.codeWordHashSnapshot,
                        enforceCodeWordSnapshot = true,
                        expectedPolicyRevision = decision.policyRevision
                    )?.authorization
                }
            },
            failureError = error
        )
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

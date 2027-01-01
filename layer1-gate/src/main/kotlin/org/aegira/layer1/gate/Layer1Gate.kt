package org.aegira.layer1.gate

import android.app.KeyguardManager
import android.app.Notification
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.location.Location
import android.location.LocationManager
import android.media.AudioManager
import android.os.BatteryManager
import android.os.PowerManager
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.telephony.SmsManager
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import org.aegira.core.model.ActionType
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.CommandInputSource
import org.aegira.core.model.EffectiveAuthorization
import org.aegira.core.model.EmergencyStopRegistry
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.PhoneStatusSnapshot
import org.aegira.core.model.PresenceState
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.ReplyTransport
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.EphemeralPin
import org.aegira.core.security.InputSanitizer
import org.aegira.core.security.MonotonicSequenceClock
import org.aegira.core.security.RedLinePolicy
import org.aegira.core.security.Sha256Verifier
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * In-memory event bus connecting NotificationListenerService (and future v2 OfflineVoiceTrigger)
 * to the Layer 1 coordinator. Zero disk persistence of raw notifications.
 */
object TriggerEventBus : CommandInputSource {
    override val sourceName: String = "NotificationGateV1"
    private val _events = MutableSharedFlow<RawTriggerEvent>(extraBufferCapacity = 32)
    override fun incomingEvents(): Flow<RawTriggerEvent> = _events.asSharedFlow()

    /** Volatile cache of Notification Reply Actions (in-memory only, auto-expiring). */
    private val replyHandles = ConcurrentHashMap<String, ReplyHandle>()

    data class ReplyHandle(
        val action: Notification.Action,
        val createdAtMs: Long,
        val senderAddress: String?,
        val senderDisplay: String = "",
        val sourceType: TriggerSourceType = TriggerSourceType.NOTIFICATION_OTHER,
        val isGroupConversation: Boolean = false,
        val createdSeq: Long = MonotonicSequenceClock.next(),
        val createdStopEpoch: Long = 0L
    )

    init {
        EmergencyStopRegistry.onStopEpochAdvanced = { newEpoch ->
            invalidateHandlesBeforeStopEpoch(newEpoch)
        }
    }

    fun emit(event: RawTriggerEvent, replyAction: Notification.Action? = null): Boolean {
        val tokenId = event.replyTokenId
        val epochAtEmit = EmergencyStopRegistry.currentStopEpoch()
        if (EmergencyStopRegistry.emergencyStopRequested.get() ||
            event.ingressStopEpoch < 0L ||
            event.ingressStopEpoch != epochAtEmit
        ) {
            invalidateReplyHandle(tokenId)
            return false
        }
        val canStoreHandle = replyAction != null && tokenId != null && !event.isGroupConversation
        if (canStoreHandle) {
            pruneOldReplies()
            replyHandles[tokenId] = ReplyHandle(
                action = replyAction,
                createdAtMs = event.receivedAtMs,
                senderAddress = event.senderAddress,
                senderDisplay = event.senderDisplay,
                sourceType = event.sourceType,
                isGroupConversation = false,
                createdSeq = MonotonicSequenceClock.next(),
                createdStopEpoch = event.ingressStopEpoch
            )
        }
        val emitted = _events.tryEmit(event)
        if (!emitted && canStoreHandle) {
            replyHandles.remove(tokenId)
        }
        val epochAfterEmit = EmergencyStopRegistry.currentStopEpoch()
        if (epochAfterEmit != event.ingressStopEpoch) {
            invalidateReplyHandle(tokenId)
            return false
        }
        return emitted
    }

    fun invalidateHandlesBeforeStopEpoch(cutoffStopEpoch: Long) {
        replyHandles.entries.removeIf { it.value.createdStopEpoch < cutoffStopEpoch }
    }

    fun consumeReplyHandle(tokenId: String): ReplyHandle? {
        pruneOldReplies()
        return replyHandles.remove(tokenId)
    }

    fun invalidateReplyHandle(tokenId: String?) {
        if (tokenId != null) {
            replyHandles.remove(tokenId)
        }
    }

    fun invalidateHandlesUpToSeq(cutoffSeq: Long) {
        if (cutoffSeq <= 0L) return
        replyHandles.entries.removeIf { it.value.createdSeq <= cutoffSeq }
    }

    fun hasReplyHandle(tokenId: String?): Boolean {
        if (tokenId == null) return false
        pruneOldReplies()
        return replyHandles.containsKey(tokenId)
    }

    fun clearAllReplyHandles() {
        replyHandles.clear()
    }

    private fun pruneOldReplies(nowMs: Long = System.currentTimeMillis()) {
        replyHandles.entries.removeIf { nowMs - it.value.createdAtMs > 5 * 60_000L }
    }
}

/**
 * Human-Active / "Do Not Interrupt" monitor.
 * Layer 3's AccessibilityService calls [recordOwnerInteraction] whenever the human touches the phone.
 */
object PresenceMonitor {
    @Volatile
    private var lastOwnerInteractionMs: Long = 0L

    fun recordOwnerInteraction(timestampMs: Long = System.currentTimeMillis()) {
        lastOwnerInteractionMs = timestampMs
    }

    fun minutesSinceLastActive(nowMs: Long = System.currentTimeMillis()): Long {
        if (lastOwnerInteractionMs == 0L) return 999L
        return ((nowMs - lastOwnerInteractionMs).coerceAtLeast(0L)) / 60_000L
    }

    fun evaluate(context: Context, idleGraceSeconds: Int): PresenceState {
        val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager

        val isInteractive = powerManager.isInteractive
        val isLocked = keyguardManager.isKeyguardLocked

        // Screen off or locked -> phone is aside / not actively unlocked by owner
        if (!isInteractive || isLocked) return PresenceState.PHONE_IDLE_OR_ASIDE

        // Screen is ON and unlocked: check if owner recently interacted
        val idleMs = System.currentTimeMillis() - lastOwnerInteractionMs
        return if (lastOwnerInteractionMs > 0L && idleMs < idleGraceSeconds * 1000L) {
            PresenceState.OWNER_ACTIVE
        } else {
            PresenceState.PHONE_IDLE_OR_ASIDE
        }
    }

    fun isCurrentlyLocked(context: Context): Boolean {
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        return keyguardManager.isKeyguardLocked
    }
}

/**
 * Defensive PIN / Passcode Scrubber.
 * Detects and redacts explicit credentials, multiple PINs, spaced/alphanumeric passcodes,
 * numeric-only commands, and suspicious 4-8 digit tokens (preserving legitimate call phone numbers),
 * wiping temporary mutable [CharArray] working buffers immediately inside Layer 1 via [EphemeralPin].
 *
 * Platform limitation: Android notification IPC and Kotlin/JVM Strings allocate immutable String
 * instances upstream that cannot be reliably erased in-place before GC; this scrubber prevents
 * sensitive content from entering CommandEnvelope, Layer 2 prompts, Layer 3 actions, logs, or UI.
 */
object PinRedactor {
    data class RedactionResult(
        val redactedCommand: String,
        val pinWasDetectedAndWiped: Boolean,
        val unlockExplicitlyRequested: Boolean
    )

    private val keywordCredentialRegex = Regex(
        "(?:password|passphrase|passcode|pass\\s*code|pass\\s*key|pin|unlock\\s+(?:with|code|pin)|pass)\\s*(?:is|:|=)?\\s*([0-9](?:[\\s-]*[0-9]){3,11}|[A-Za-z0-9@#\$%^&*!._-]*\\d[A-Za-z0-9@#\$%^&*!._-]{2,23}|[A-Za-z0-9@#\$%^&*!._-]{4,24})",
        RegexOption.IGNORE_CASE
    )
    private val plainPasswordOnlyWordCheck = Regex("^[a-z]{4,}$", RegexOption.IGNORE_CASE)
    private val explicitPassLabelRegex = Regex("^pass$", RegexOption.IGNORE_CASE)
    private val unlockKeywordRegex = Regex(
        "\\b(unlock|open\\s+(?:the\\s+)?phone|open\\s+(?:the\\s+)?lock\\s*screen|open\\s+screen)\\b",
        RegexOption.IGNORE_CASE
    )
    private val numericOnlyCommandRegex = Regex("^[\\s-]*[0-9](?:[\\s-]*[0-9]){3,11}[\\s,.!?]*$")
    private val suspiciousDigitRunRegex = Regex("(?<!\\+)\\b([0-9](?:[\\s-]*[0-9]){3,7})\\b")
    private val formattedPhoneRegex = Regex("(\\+?[0-9][0-9\\s-]{6,}[0-9])")
    private val callContextRegex = Regex("\\b(?:call|dial|ring|phone|number)\\b", RegexOption.IGNORE_CASE)

    fun extractAndRedact(
        sanitizedCommand: String,
        allowPhoneNumberForCall: Boolean = true
    ): RedactionResult {
        val trimmed = sanitizedCommand.trim()
        val unlockRequested = unlockKeywordRegex.containsMatchIn(trimmed)
        val numericOnly = numericOnlyCommandRegex.matches(trimmed)

        val spansToRedact = mutableListOf<IntRange>()

        // 1. Collect ALL keyworded PIN / password / passcode matches (multiple allowed).
        for (match in keywordCredentialRegex.findAll(trimmed)) {
            val group = match.groups[1] ?: continue
            val matchedKeyword = trimmed.substring(match.range.first, group.range.first).trim()
            val candidateLen = group.range.last - group.range.first + 1
            if (candidateLen < 4) continue
            // Avoid false-positive on casual English "pass <word>" when there are no digits/symbols.
            val candidateSlice = trimmed.subSequence(group.range.first, group.range.last + 1)
            val isBareLetters = plainPasswordOnlyWordCheck.matches(candidateSlice)
            if (isBareLetters && explicitPassLabelRegex.matches(matchedKeyword.substringBefore(' ').trim())) {
                continue
            }
            if (group.range !in spansToRedact) {
                spansToRedact += group.range
            }
        }

        // 2. Numeric-only command (e.g. "4829" or "4 8 2 9") is treated as suspected PIN -> reject & wipe.
        if (numericOnly) {
            val fullSpan = 0 until trimmed.length
            if (spansToRedact.isEmpty()) spansToRedact += fullSpan
        }

        // 3. Identify legitimate phone numbers in authorized call requests so we don't corrupt them.
        val callCommand = allowPhoneNumberForCall && callContextRegex.containsMatchIn(trimmed)
        val exemptPhoneRanges = mutableListOf<IntRange>()
        if (!unlockRequested && !numericOnly) {
            for (phoneMatch in formattedPhoneRegex.findAll(trimmed)) {
                val range = phoneMatch.range
                var digitCount = 0
                for (idx in range) {
                    if (trimmed[idx].isDigit()) digitCount++
                }
                val startsWithPlus = trimmed[range.first] == '+'
                if (digitCount >= 9 || startsWithPlus || (callCommand && digitCount in 7..15)) {
                    exemptPhoneRanges += range
                }
            }
        }

        // 4. Collect suspicious standalone 4-8 digit tokens (or all digit runs if unlock requested).
        var suspiciousDigitScrubbed = false
        for (digitMatch in suspiciousDigitRunRegex.findAll(trimmed)) {
            val range = digitMatch.groups[1]?.range ?: digitMatch.range
            val insideExemptPhone = exemptPhoneRanges.any { exempt ->
                range.first >= exempt.first && range.last <= exempt.last
            }
            val alreadyCovered = spansToRedact.any { existing ->
                !(range.last < existing.first || range.first > existing.last)
            }
            if (!insideExemptPhone && !alreadyCovered) {
                var digitsOnly = 0
                for (idx in range) if (trimmed[idx].isDigit()) digitsOnly++
                if (digitsOnly in 4..8) {
                    spansToRedact += range
                    suspiciousDigitScrubbed = true
                }
            }
        }

        val mergedSpans = mergeOverlappingRanges(spansToRedact)
        val explicitCredentialDetected = numericOnly || mergedSpans.any { span ->
            keywordCredentialRegex.findAll(trimmed).any { kw ->
                val g = kw.groups[1]?.range ?: return@any false
                span.first == g.first && span.last == g.last
            }
        } || (unlockRequested && suspiciousDigitScrubbed)

        if (mergedSpans.isEmpty()) {
            return RedactionResult(
                redactedCommand = trimmed,
                pinWasDetectedAndWiped = false,
                unlockExplicitlyRequested = unlockRequested
            )
        }

        // Copy each extracted segment directly into a mutable CharArray without allocating
        // intermediate MatchGroup String values, then wipe immediately via EphemeralPin ownership.
        var anyWiped = false
        for (span in mergedSpans) {
            val len = (span.last - span.first + 1).coerceAtLeast(0)
            if (len > 0) {
                val buf = CharArray(len)
                for (i in 0 until len) {
                    buf[i] = trimmed[span.first + i]
                }
                val ephemeral = EphemeralPin(buf)
                try {
                    ephemeral.close()
                    if (ephemeral.isCleared) anyWiped = true
                } finally {
                    ephemeral.close()
                }
            }
        }

        val scrubbed = buildString {
            var cursor = 0
            for (span in mergedSpans) {
                if (span.first > cursor) append(trimmed, cursor, span.first)
                append("[PIN_REDACTED]")
                cursor = span.last + 1
            }
            if (cursor < trimmed.length) append(trimmed, cursor, trimmed.length)
        }.replace(Regex("\\s+"), " ").trim()

        return RedactionResult(
            redactedCommand = scrubbed,
            pinWasDetectedAndWiped = anyWiped || explicitCredentialDetected,
            unlockExplicitlyRequested = unlockRequested || explicitCredentialDetected
        )
    }

    private fun mergeOverlappingRanges(ranges: List<IntRange>): List<IntRange> {
        if (ranges.isEmpty()) return emptyList()
        val sorted = ranges.sortedWith(compareBy<IntRange> { it.first }.thenBy { it.last })
        val merged = mutableListOf<IntRange>()
        var current = sorted.first()
        for (next in sorted.drop(1)) {
            if (next.first <= current.last + 1) {
                current = current.first..maxOf(current.last, next.last)
            } else {
                merged += current
                current = next
            }
        }
        merged += current
        return merged
    }
}

/**
 * Checks quoted or forwarded message wrappers that must NEVER activate wake-phrase execution.
 */
object QuotedMessageGuard {
    private val quotedStartRegex = Regex(
        "^[\\s]*([>\"'«»“”‘’|]|(?:fwd|fw|forwarded|begin\\s+forwarded\\s+message|---+\\s*forwarded\\s+message|re\\s*:))",
        RegexOption.IGNORE_CASE
    )
    private val wroteReplyRegex = Regex("^\\s*on\\s+.{3,60}\\s+wrote\\s*:", RegexOption.IGNORE_CASE)

    fun isQuotedOrForwarded(rawText: String, sanitizedText: String): Boolean {
        val rawFirstLine = rawText.trimStart().lineSequence().firstOrNull().orEmpty()
        return quotedStartRegex.containsMatchIn(rawFirstLine) ||
            quotedStartRegex.containsMatchIn(sanitizedText.trimStart()) ||
            wroteReplyRegex.containsMatchIn(rawFirstLine) ||
            wroteReplyRegex.containsMatchIn(sanitizedText.trimStart())
    }
}

/**
 * Matches incoming notification sender against Trusted People Allowlist + optional code word.
 * Strict sender identity verification:
 * - Never trusts a display name alone for external notifications without verified address metadata
 *   OR a verified secret code word.
 * - Rejects contradictory sender address vs. display metadata.
 * - Enforces code word for email contacts and unverified addresses.
 */
object ContactMatcher {
    data class MatchResult(
        val contact: TrustedContact,
        val commandWithoutCodeWord: String,
        val codeWordMatched: Boolean,
        val addressVerified: Boolean
    )

    private val embeddedEmailRegex = Regex("[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}", RegexOption.IGNORE_CASE)

    fun match(
        senderDisplay: String,
        senderAddress: String?,
        commandAfterWake: String,
        contactsWithCodeHashes: List<Pair<TrustedContact, String?>>,
        allowUnverifiedDisplayForDryRun: Boolean = false
    ): MatchResult? {
        val normalizedDisplay = InputSanitizer.sanitize(senderDisplay).lowercase()
        val cleanAddr = InputSanitizer.sanitize(senderAddress.orEmpty()).lowercase()
        val normalizedAddr = cleanAddr.replace(Regex("[\\s()-]"), "")
        val addrDigits = normalizedAddr.filter { it.isDigit() }
        val embeddedEmailInDisplay = embeddedEmailRegex.find(normalizedDisplay)?.value?.lowercase()

        var matchedEntry: Pair<TrustedContact, String?>? = null
        var matchedAddressVerified = false

        for (entry in contactsWithCodeHashes) {
            val (contact, _) = entry
            if (!contact.enabled) continue
            val target = contact.phoneOrEmail.trim().lowercase()
            val normalizedTarget = target.replace(Regex("[\\s()-]"), "")
            val targetDigits = normalizedTarget.filter { it.isDigit() }
            val isEmailContact = target.contains("@")

            val nameMatch = contact.displayName.trim().lowercase() == normalizedDisplay && normalizedDisplay.isNotEmpty()
            val emailAddrMatch = isEmailContact && normalizedAddr == normalizedTarget && normalizedAddr.isNotEmpty()
            val phoneAddrMatch = !isEmailContact && isPhoneMatch(cleanAddr, addrDigits, target, targetDigits)

            // Reject contradictory identity metadata (e.g. senderAddress belongs to a different person,
            // or display name embeds a conflicting email address).
            val addressContradicts = normalizedAddr.isNotEmpty() && !(emailAddrMatch || phoneAddrMatch)
            val embeddedEmailContradicts = embeddedEmailInDisplay != null &&
                (!isEmailContact || embeddedEmailInDisplay != target)
            if (addressContradicts || embeddedEmailContradicts) {
                continue
            }

            if (isEmailContact) {
                if (emailAddrMatch) {
                    matchedEntry = entry
                    matchedAddressVerified = true
                    break
                }
            } else {
                if (phoneAddrMatch) {
                    matchedEntry = entry
                    matchedAddressVerified = true
                    break
                } else if (normalizedAddr.isEmpty() && nameMatch) {
                    matchedEntry = entry
                    matchedAddressVerified = false
                    break
                }
            }
        }

        val (contact, codeHash) = matchedEntry ?: return null

        // If external sender address is absent/unverified, display name alone is NEVER sufficient unless
        // a secret code word is configured and verified (except explicit local dry-run test mode).
        val unverifiedExternalSender = !matchedAddressVerified && !allowUnverifiedDisplayForDryRun
        if (unverifiedExternalSender && codeHash.isNullOrEmpty()) {
            return null
        }

        if (codeHash.isNullOrEmpty()) {
            return MatchResult(
                contact = contact,
                commandWithoutCodeWord = commandAfterWake,
                codeWordMatched = false,
                addressVerified = matchedAddressVerified
            )
        }

        // Look for the secret code word ANYWHERE inside the message (whole word, case-insensitive)
        // and strip it out before passing the text to the AI so the AI never learns the secret word.
        val tokenRegex = Regex("[^\\s,.:;!?()\\[\\]{}\"']+")
        var foundRange: IntRange? = null
        for (tokenMatch in tokenRegex.findAll(commandAfterWake)) {
            val candidateHash = Sha256Verifier.hashString(tokenMatch.value.lowercase())
            if (Sha256Verifier.constantTimeEquals(candidateHash, codeHash)) {
                foundRange = tokenMatch.range
                break
            }
        }

        val cleanedCommand = if (foundRange != null) {
            (commandAfterWake.substring(0, foundRange.first) + " " + commandAfterWake.substring(foundRange.last + 1))
                .replace(Regex("\\s+"), " ")
                .trim()
                .ifEmpty { "status" }
        } else {
            commandAfterWake
        }

        // Email contacts and any unverified sender metadata MUST provide valid code word.
        val isEmailContact = contact.phoneOrEmail.contains("@")
        if ((isEmailContact || unverifiedExternalSender) && foundRange == null) {
            return null
        }

        return MatchResult(
            contact = contact,
            commandWithoutCodeWord = cleanedCommand,
            codeWordMatched = foundRange != null,
            addressVerified = matchedAddressVerified
        )
    }

    private fun isPhoneMatch(
        cleanAddr: String,
        addrDigits: String,
        rawTarget: String,
        targetDigits: String
    ): Boolean {
        if (addrDigits.length < 7 || targetDigits.length < 7) return false
        if (addrDigits == targetDigits) return true
        // If both include '+' country code prefixes and lengths differ with mismatched prefix, reject.
        if (cleanAddr.startsWith("+") && rawTarget.trim().startsWith("+")) {
            return false
        }
        val tailLen = minOf(addrDigits.length, targetDigits.length).coerceAtMost(10)
        return addrDigits.takeLast(tailLen) == targetDigits.takeLast(tailLen)
    }
}

/**
 * Collects safe, read-only phone status snapshot (works while locked!).
 */
class StatusSnapshotCollector(private val context: Context) {
    @Suppress("MissingPermission")
    fun capture(includeStatus: Boolean, includeLocation: Boolean): PhoneStatusSnapshot {
        val batteryIntent = if (includeStatus) {
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        } else null
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val batteryPct = if (includeStatus && level >= 0 && scale > 0) (level * 100) / scale else 0
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = includeStatus && (
            status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
            )

        val powerManager = if (includeStatus) context.getSystemService(Context.POWER_SERVICE) as PowerManager else null
        val keyguardManager = if (includeStatus) context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager else null
        val audioManager = if (includeStatus) context.getSystemService(Context.AUDIO_SERVICE) as AudioManager else null

        val ringerMode = if (includeStatus && audioManager != null) {
            when (audioManager.ringerMode) {
                AudioManager.RINGER_MODE_SILENT -> "Silent"
                AudioManager.RINGER_MODE_VIBRATE -> "Vibrate"
                else -> "Ring"
            }
        } else "Unknown"

        val loc: Location? = if (includeLocation) readBestLastKnownLocation() else null

        return PhoneStatusSnapshot(
            batteryPercent = batteryPct,
            isCharging = isCharging,
            isScreenOn = powerManager?.isInteractive ?: false,
            isLocked = keyguardManager?.isKeyguardLocked ?: false,
            ringerMode = ringerMode,
            minutesSinceLastActive = if (includeStatus) PresenceMonitor.minutesSinceLastActive() else 0L,
            latitude = loc?.latitude,
            longitude = loc?.longitude,
            locationAccuracyMeters = loc?.accuracy,
            capturedAtEpochMs = System.currentTimeMillis()
        )
    }

    fun capture(includeLocation: Boolean): PhoneStatusSnapshot =
        capture(includeStatus = true, includeLocation = includeLocation)

    @Suppress("MissingPermission")
    private fun readBestLastKnownLocation(): Location? {
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return null
        val providers = listOf(
            LocationManager.GPS_PROVIDER,
            LocationManager.NETWORK_PROVIDER,
            LocationManager.PASSIVE_PROVIDER
        )
        return providers.mapNotNull { provider ->
            runCatching { lm.getLastKnownLocation(provider) }.getOrNull()
        }.maxByOrNull { it.time }
    }
}

sealed class ReplyDispatchResult {
    data object SentRemoteInput : ReplyDispatchResult()
    data object SentCarrierSms : ReplyDispatchResult()
    data class Withheld(val reason: String) : ReplyDispatchResult()
    data class SendFailed(val reason: String) : ReplyDispatchResult()
}

/**
 * Layer 1 Deterministic Responder.
 * Enforces [PermissionPolicy.resolveReplyTransport] and live authorization checks right before
 * dispatching RemoteInput or carrier SMS. Never falls back silently to SMS without opt-in,
 * never sends replies to group conversations, and withholds unverified/unauthorized replies.
 * The AI (Layer 2) never has access to this class, SMS, or network paths.
 */
class DeterministicResponder(
    private val context: Context,
    private val remoteInputDispatcher: (Notification.Action, String) -> Boolean = { action, messageText ->
        defaultSendRemoteInput(context, action, messageText)
    },
    private val smsDispatcher: (String, String) -> Boolean = { digits, messageText ->
        defaultSendSms(context, digits, messageText)
    }
) {

    suspend fun sendAuthorizedReply(
        sourceType: TriggerSourceType,
        replyTokenId: String?,
        fallbackPhoneNumber: String?,
        messageText: String,
        isGroupConversation: Boolean = false,
        senderIdentityVerified: Boolean = true,
        liveAuthCheck: suspend () -> EffectiveAuthorization?,
        failureError: AegiraError? = null
    ): ReplyDispatchResult {
        if (isGroupConversation) {
            TriggerEventBus.invalidateReplyHandle(replyTokenId)
            return ReplyDispatchResult.Withheld("Group conversation replies are permanently disabled.")
        }
        if (sourceType == TriggerSourceType.DRY_RUN_TEST) {
            TriggerEventBus.invalidateReplyHandle(replyTokenId)
            return ReplyDispatchResult.Withheld("Dry-run test never dispatches external replies.")
        }

        val initialAuth = liveAuthCheck()
        if (initialAuth == null || !initialAuth.automatedReplyAuthorized) {
            TriggerEventBus.invalidateReplyHandle(replyTokenId)
            return ReplyDispatchResult.Withheld("Automated messaging authorization missing or revoked.")
        }

        // Failure containment: never attach cached phone status or location to failure replies.
        val payloadText = if (failureError != null) {
            AegiraErrors.safeFailureReplyText(failureError)
        } else {
            messageText
        }

        val handle = replyTokenId?.let { TriggerEventBus.consumeReplyHandle(it) }
        if (handle != null && (handle.isGroupConversation || handle.sourceType != sourceType)) {
            return ReplyDispatchResult.Withheld("Originating RemoteInput handle mismatched or invalid for this channel.")
        }

        val validRemoteInput = handle != null &&
            !handle.action.remoteInputs.isNullOrEmpty() &&
            handle.action.actionIntent != null

        val transport = PermissionPolicy.resolveReplyTransport(
            sourceType = sourceType,
            hasOriginatingRemoteInput = validRemoteInput,
            authorization = initialAuth
        )

        return when (transport) {
            ReplyTransport.NONE -> ReplyDispatchResult.Withheld("No safe authorized private reply channel available.")
            ReplyTransport.ORIGINATING_REMOTE_INPUT -> {
                val preSendAuth = liveAuthCheck()
                if (preSendAuth == null || !preSendAuth.automatedReplyAuthorized) {
                    return ReplyDispatchResult.Withheld("Authorization revoked before RemoteInput dispatch.")
                }
                val ok = handle != null && remoteInputDispatcher(handle.action, payloadText)
                if (ok) {
                    ReplyDispatchResult.SentRemoteInput
                } else {
                    // Never fall back silently to SMS when RemoteInput fails unless ALL SMS fallback
                    // requirements hold AND sender identity is verified AND auth revalidates live.
                    if (!senderIdentityVerified) {
                        return ReplyDispatchResult.Withheld("RemoteInput failed and SMS fallback requires verified sender identity.")
                    }
                    val preSmsAuth = liveAuthCheck()
                    if (preSmsAuth == null || !PermissionPolicy.canFallbackToCarrierSms(sourceType, preSmsAuth)) {
                        return ReplyDispatchResult.Withheld("RemoteInput failed and carrier SMS fallback is not authorized.")
                    }
                    dispatchAuthorizedSms(fallbackPhoneNumber, payloadText, senderIdentityVerified, liveAuthCheck)
                }
            }
            ReplyTransport.CARRIER_SMS -> {
                dispatchAuthorizedSms(fallbackPhoneNumber, payloadText, senderIdentityVerified, liveAuthCheck)
            }
        }
    }

    suspend fun sendAuthorizedOutboundSms(
        phoneNumber: String?,
        messageText: String,
        senderIdentityVerified: Boolean,
        sourceType: TriggerSourceType = TriggerSourceType.NOTIFICATION_SMS,
        liveAuthCheck: suspend () -> EffectiveAuthorization?
    ): ReplyDispatchResult {
        if (sourceType == TriggerSourceType.DRY_RUN_TEST) {
            return ReplyDispatchResult.Withheld("Dry-run test never dispatches external SMS.")
        }
        val preAuth = liveAuthCheck()
        if (preAuth == null || !PermissionPolicy.canFallbackToCarrierSms(sourceType, preAuth)) {
            return ReplyDispatchResult.Withheld("Outbound carrier SMS is not authorized.")
        }
        return dispatchAuthorizedSms(phoneNumber, messageText, senderIdentityVerified, liveAuthCheck)
    }

    private suspend fun dispatchAuthorizedSms(
        phoneNumber: String?,
        messageText: String,
        senderIdentityVerified: Boolean,
        liveAuthCheck: suspend () -> EffectiveAuthorization?
    ): ReplyDispatchResult {
        if (!senderIdentityVerified) {
            return ReplyDispatchResult.Withheld("Carrier SMS requires verified sender identity.")
        }
        val raw = phoneNumber.orEmpty()
        if (raw.contains("@")) {
            return ReplyDispatchResult.Withheld("Email target cannot receive carrier SMS fallback.")
        }
        val digitsOnly = raw.filter { it.isDigit() || it == '+' }
        if (digitsOnly.length < 7) {
            return ReplyDispatchResult.Withheld("No valid phone number available for SMS.")
        }
        val liveAuth = liveAuthCheck()
        if (liveAuth == null || !liveAuth.automatedReplyAuthorized || !liveAuth.smsFallbackAuthorized) {
            return ReplyDispatchResult.Withheld("Authorization revoked or SMS opt-in missing before SMS dispatch.")
        }
        return if (smsDispatcher(digitsOnly, messageText)) {
            ReplyDispatchResult.SentCarrierSms
        } else {
            ReplyDispatchResult.SendFailed("SMS dispatch failed.")
        }
    }

    /**
     * Explicit owner-initiated diagnostic SMS sender (Shield tab confirmation dialog).
     */
    fun sendDiagnosticSms(phoneNumber: String?, messageText: String): Boolean {
        val raw = phoneNumber.orEmpty()
        if (raw.contains("@")) return false
        val digitsOnly = raw.filter { it.isDigit() || it == '+' }
        if (digitsOnly.length < 7) return false
        return smsDispatcher(digitsOnly, messageText)
    }

    companion object {
        private fun defaultSendRemoteInput(context: Context, action: Notification.Action, messageText: String): Boolean =
            runCatching {
                val remoteInput = action.remoteInputs?.firstOrNull() ?: return false
                val pending = action.actionIntent ?: return false
                val intent = Intent()
                val bundle = android.os.Bundle().apply {
                    putCharSequence(remoteInput.resultKey, messageText)
                }
                android.app.RemoteInput.addResultsToIntent(
                    action.remoteInputs,
                    intent,
                    bundle
                )
                pending.send(context, 0, intent)
                true
            }.getOrDefault(false)

        private fun defaultSendSms(context: Context, digitsOnly: String, messageText: String): Boolean =
            runCatching {
                val smsManager = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
                    context.getSystemService(SmsManager::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    SmsManager.getDefault()
                }
                val parts = smsManager.divideMessage(messageText)
                smsManager.sendMultipartTextMessage(digitsOnly, null, parts, null, null)
                true
            }.getOrDefault(false)
    }
}

/**
 * Event-driven low-power NotificationListenerService.
 * Sleeps at near-zero battery; Android wakes it only when a notification arrives.
 * Watches SMS, chat apps, Gmail/Email apps, and any user-relevant notification.
 */
open class AegiraNotificationListenerService : NotificationListenerService() {

    protected open fun resolveDefaultSmsPackage(): String? =
        runCatching { Telephony.Sms.getDefaultSmsPackage(applicationContext) }.getOrNull()

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val posted = sbn ?: return
        val pkg = posted.packageName ?: return
        // Never trigger on ourselves, ongoing progress bars, or WhatsApp/SMS group summary shells
        if (pkg == applicationContext.packageName) return
        if (posted.isOngoing) return
        if ((posted.notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

        val extras = posted.notification.extras ?: return
        val titleRaw = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
            .replace(Regex("\\s*\\(\\d+\\s+(?:new\\s+)?messages?\\)\\s*$", RegexOption.IGNORE_CASE), "")
            .trim()
        val subText = extras.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()
        val extraIsGroup = extras.getBoolean(Notification.EXTRA_IS_GROUP_CONVERSATION, false)
        val conversationTitle = extras.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE)?.toString()?.trim().orEmpty()

        // Prefer the LATEST message inside MessagingStyle (WhatsApp, WhatsApp Business, Google Messages)
        // so bundled notifications ("2 new messages") still reveal the real command!
        var latestSender = titleRaw
        var latestSenderAddress = subText
        var latestBody = ""
        val messagesArr = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            extras.getParcelableArray(Notification.EXTRA_MESSAGES, android.os.Bundle::class.java)
        } else {
            @Suppress("DEPRECATION")
            extras.getParcelableArray(Notification.EXTRA_MESSAGES)?.filterIsInstance<android.os.Bundle>()?.toTypedArray()
        }
        val lastBundle = messagesArr?.lastOrNull()
        if (lastBundle != null) {
            latestBody = lastBundle.getCharSequence("text")?.toString().orEmpty()
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                val senderPerson = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                    lastBundle.getParcelable("sender_person", android.app.Person::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    lastBundle.getParcelable<android.app.Person>("sender_person")
                }
                val personName = senderPerson?.name?.toString()
                if (!personName.isNullOrBlank()) latestSender = personName
                val personUri = senderPerson?.uri
                if (!personUri.isNullOrBlank() && personUri.startsWith("tel:", ignoreCase = true)) {
                    latestSenderAddress = personUri.substringAfter(':')
                }
            }
            if (latestSender == titleRaw) {
                val legacySender = lastBundle.getCharSequence("sender")?.toString()
                if (!legacySender.isNullOrBlank()) latestSender = legacySender
            }
        }
        if (latestSenderAddress.isNullOrBlank() && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            val people = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                extras.getParcelableArrayList(Notification.EXTRA_PEOPLE_LIST, android.app.Person::class.java)
            } else {
                @Suppress("DEPRECATION")
                extras.getParcelableArrayList<android.app.Person>(Notification.EXTRA_PEOPLE_LIST)
            }
            val telUri = people?.firstOrNull { !it.uri.isNullOrBlank() && it.uri!!.startsWith("tel:", ignoreCase = true) }?.uri
            if (!telUri.isNullOrBlank()) {
                latestSenderAddress = telUri.substringAfter(':')
            }
        }

        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
        val text = latestBody.ifBlank { bigText ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty() }
        if (text.isBlank()) return

        // Skip Android 15/16 masked sensitive content notifications immediately
        if (text.contains("Sensitive notification content hidden", ignoreCase = true)) return

        val distinctBundleSenders = messagesArr?.mapNotNull { b ->
            val pName = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                val person = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                    b.getParcelable("sender_person", android.app.Person::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    b.getParcelable<android.app.Person>("sender_person")
                }
                person?.name?.toString()?.trim()
            } else null
            (pName ?: b.getCharSequence("sender")?.toString()?.trim()).takeIf { !it.isNullOrBlank() }
        }?.toSet().orEmpty()

        val isGroupChat = extraIsGroup ||
            (conversationTitle.isNotEmpty() && latestSender.isNotEmpty() && !conversationTitle.equals(latestSender, ignoreCase = true)) ||
            distinctBundleSenders.size > 1

        val sourceType = classifyNotificationSource(
            pkg = pkg,
            defaultSmsPackage = resolveDefaultSmsPackage(),
            notificationCategory = posted.notification.category
        )
        val replyAction = if (isGroupChat) {
            null
        } else {
            posted.notification.actions?.firstOrNull { action ->
                !action.remoteInputs.isNullOrEmpty()
            }
        }
        val replyTokenId = if (replyAction != null) UUID.randomUUID().toString() else null

        val ingressEpoch = EmergencyStopRegistry.currentStopEpoch()
        val event = RawTriggerEvent(
            eventId = "${posted.key}:${posted.postTime}",
            packageName = pkg,
            sourceType = sourceType,
            senderDisplay = InputSanitizer.sanitize(latestSender),
            senderAddress = latestSenderAddress?.let { InputSanitizer.sanitize(it) },
            messageText = text,
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = replyTokenId,
            isGroupConversation = isGroupChat,
            ingressStopEpoch = ingressEpoch
        )
        TriggerEventBus.emit(event, replyAction)
    }

    companion object {
        /**
         * Classifies notification source conservatively:
         * - Only exact match with Android's authoritative default SMS handler produces [TriggerSourceType.NOTIFICATION_SMS].
         * - Never infers carrier SMS from package-name substrings ("sms", "mms", "messaging").
         */
        fun classifyNotificationSource(
            pkg: String,
            defaultSmsPackage: String?,
            notificationCategory: String? = null
        ): TriggerSourceType {
            val authoritativeSmsPkg = defaultSmsPackage?.trim()?.takeIf { it.isNotEmpty() }
            if (authoritativeSmsPkg != null && pkg == authoritativeSmsPkg) {
                return TriggerSourceType.NOTIFICATION_SMS
            }
            if (notificationCategory == Notification.CATEGORY_EMAIL) {
                return TriggerSourceType.NOTIFICATION_EMAIL
            }
            if (pkg == "com.google.android.gm" || pkg == "com.microsoft.office.outlook") {
                return TriggerSourceType.NOTIFICATION_EMAIL
            }
            if (notificationCategory == Notification.CATEGORY_MESSAGE) {
                return TriggerSourceType.NOTIFICATION_CHAT
            }
            if (pkg == "org.thoughtcrime.securesms" ||
                pkg == "com.whatsapp" ||
                pkg == "com.whatsapp.w4b" ||
                pkg == "org.telegram.messenger"
            ) {
                return TriggerSourceType.NOTIFICATION_CHAT
            }
            return TriggerSourceType.NOTIFICATION_OTHER
        }
    }
}

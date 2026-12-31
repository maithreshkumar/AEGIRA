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
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.telephony.SmsManager
import androidx.core.app.RemoteInput
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import org.aegira.core.model.ActionType
import org.aegira.core.model.CommandInputSource
import org.aegira.core.model.PhoneStatusSnapshot
import org.aegira.core.model.PresenceState
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.EphemeralPin
import org.aegira.core.security.InputSanitizer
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
        val senderAddress: String?
    )

    fun emit(event: RawTriggerEvent, replyAction: Notification.Action? = null) {
        if (replyAction != null && event.replyTokenId != null) {
            pruneOldReplies()
            replyHandles[event.replyTokenId!!] = ReplyHandle(
                action = replyAction,
                createdAtMs = event.receivedAtMs,
                senderAddress = event.senderAddress
            )
        }
        _events.tryEmit(event)
    }

    fun consumeReplyHandle(tokenId: String): ReplyHandle? {
        pruneOldReplies()
        return replyHandles.remove(tokenId)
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
 * Zero-Knowledge PIN / Passcode Extractor.
 * Extracts any explicit one-time passcode from a trusted message into a volatile [EphemeralPin]
 * and replaces it with "[PIN_REDACTED]" BEFORE Layer 2 (the AI) ever sees the string.
 */
object PinRedactor {
    data class RedactionResult(
        val redactedCommand: String,
        val ephemeralPin: EphemeralPin?,
        val unlockExplicitlyRequested: Boolean
    )

    private val pinRegex = Regex(
        "(?:password|passcode|pin|code|unlock\\s+with|pass)\\s*(?:is|:|=)?\\s*([0-9]{4,12})",
        RegexOption.IGNORE_CASE
    )
    private val unlockKeywordRegex = Regex(
        "\\b(unlock|open\\s+(?:the\\s+)?phone|open\\s+screen)\\b",
        RegexOption.IGNORE_CASE
    )

    fun extractAndRedact(sanitizedCommand: String): RedactionResult {
        val unlockRequested = unlockKeywordRegex.containsMatchIn(sanitizedCommand)
        val pinMatch = pinRegex.find(sanitizedCommand) ?: return RedactionResult(
            redactedCommand = sanitizedCommand,
            ephemeralPin = null,
            unlockExplicitlyRequested = unlockRequested
        )

        val pinGroup = pinMatch.groups[1] ?: return RedactionResult(
            redactedCommand = sanitizedCommand,
            ephemeralPin = null,
            unlockExplicitlyRequested = unlockRequested
        )

        val pinChars = pinGroup.value.toCharArray()
        val scrubbed = buildString {
            append(sanitizedCommand.substring(0, pinGroup.range.first))
            append("[PIN_REDACTED]")
            append(sanitizedCommand.substring(pinGroup.range.last + 1))
        }
        return RedactionResult(
            redactedCommand = scrubbed,
            ephemeralPin = EphemeralPin(pinChars),
            unlockExplicitlyRequested = true
        )
    }
}

/**
 * Matches incoming notification sender against Trusted People Allowlist + optional code word.
 * Defends against spoofed email / chat display names.
 */
object ContactMatcher {
    data class MatchResult(
        val contact: TrustedContact,
        val commandWithoutCodeWord: String,
        val codeWordMatched: Boolean
    )

    fun match(
        senderDisplay: String,
        senderAddress: String?,
        commandAfterWake: String,
        contactsWithCodeHashes: List<Pair<TrustedContact, String?>>
    ): MatchResult? {
        val normalizedDisplay = InputSanitizer.sanitize(senderDisplay).lowercase()
        val cleanAddr = InputSanitizer.sanitize(senderAddress.orEmpty()).lowercase()
        val normalizedAddr = cleanAddr.replace(Regex("[\\s()-]"), "")
        val addrDigits = normalizedAddr.filter { it.isDigit() }

        val matched = contactsWithCodeHashes.firstOrNull { (contact, _) ->
            val target = contact.phoneOrEmail.trim().lowercase()
            val normalizedTarget = target.replace(Regex("[\\s()-]"), "")
            val targetDigits = normalizedTarget.filter { it.isDigit() }
            val nameMatch = contact.displayName.trim().lowercase() == normalizedDisplay && normalizedDisplay.isNotEmpty()
            val emailAddrMatch = target.contains("@") && normalizedAddr == normalizedTarget && normalizedAddr.isNotEmpty()
            val phoneAddrMatch = !target.contains("@") && addrDigits.length >= 7 && targetDigits.length >= 7 &&
                (addrDigits.endsWith(targetDigits) || targetDigits.endsWith(addrDigits))
            val displayContainsEmail = target.contains("@") && normalizedDisplay.contains(target)
            emailAddrMatch || phoneAddrMatch || displayContainsEmail || (nameMatch && !target.contains("@"))
        } ?: return null

        val (contact, codeHash) = matched
        if (codeHash.isNullOrEmpty()) {
            return MatchResult(
                contact = contact,
                commandWithoutCodeWord = commandAfterWake,
                codeWordMatched = false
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

        // Email contacts are easy to spoof by display name, so always enforce code word when configured for email.
        val isEmailContact = contact.phoneOrEmail.contains("@")
        if (isEmailContact && foundRange == null) {
            return null
        }

        return MatchResult(
            contact = contact,
            commandWithoutCodeWord = cleanedCommand,
            codeWordMatched = foundRange != null
        )
    }
}

/**
 * Collects safe, read-only phone status snapshot (works while locked!).
 */
class StatusSnapshotCollector(private val context: Context) {
    @Suppress("MissingPermission")
    fun capture(includeLocation: Boolean): PhoneStatusSnapshot {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val batteryPct = if (level >= 0 && scale > 0) (level * 100) / scale else 0
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL

        val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager

        val ringerMode = when (audioManager.ringerMode) {
            AudioManager.RINGER_MODE_SILENT -> "Silent"
            AudioManager.RINGER_MODE_VIBRATE -> "Vibrate"
            else -> "Ring"
        }

        val loc: Location? = if (includeLocation) readBestLastKnownLocation() else null

        return PhoneStatusSnapshot(
            batteryPercent = batteryPct,
            isCharging = isCharging,
            isScreenOn = powerManager.isInteractive,
            isLocked = keyguardManager.isKeyguardLocked,
            ringerMode = ringerMode,
            minutesSinceLastActive = PresenceMonitor.minutesSinceLastActive(),
            latitude = loc?.latitude,
            longitude = loc?.longitude,
            locationAccuracyMeters = loc?.accuracy,
            capturedAtEpochMs = System.currentTimeMillis()
        )
    }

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

/**
 * Layer 1 Deterministic Responder.
 * Dispatches status/location replies via notification RemoteInput or SMS.
 * The AI (Layer 2) never has access to this class, SMS, or network paths.
 */
class DeterministicResponder(private val context: Context) {

    fun sendReply(
        replyTokenId: String?,
        fallbackPhoneNumber: String?,
        messageText: String
    ): Boolean {
        // 1. Try replying directly via notification inline RemoteInput (works for WhatsApp, SMS, Email apps that support reply)
        if (replyTokenId != null) {
            val handle = TriggerEventBus.consumeReplyHandle(replyTokenId)
            if (handle != null) {
                val remoteInput = handle.action.remoteInputs?.firstOrNull()
                if (remoteInput != null && handle.action.actionIntent != null) {
                    val sent = runCatching {
                        val intent = Intent()
                        val bundle = android.os.Bundle().apply {
                            putCharSequence(remoteInput.resultKey, messageText)
                        }
                        android.app.RemoteInput.addResultsToIntent(
                            handle.action.remoteInputs,
                            intent,
                            bundle
                        )
                        handle.action.actionIntent.send(context, 0, intent)
                        true
                    }.getOrDefault(false)
                    if (sent) return true
                }
            }
        }

        // 2. Normal SMS fallback (CRITICAL when phone has NO internet / Wi-Fi / mobile data!)
        val digitsOnly = fallbackPhoneNumber?.filter { it.isDigit() || it == '+' }.orEmpty()
        if (digitsOnly.length >= 7 && !fallbackPhoneNumber.orEmpty().contains("@")) {
            return runCatching {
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
        return false
    }
}

/**
 * Event-driven low-power NotificationListenerService.
 * Sleeps at near-zero battery; Android wakes it only when a notification arrives.
 * Watches SMS, chat apps, Gmail/Email apps, and any user-relevant notification.
 */
class AegiraNotificationListenerService : NotificationListenerService() {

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

        val sourceType = classifyPackage(pkg)
        val replyAction = posted.notification.actions?.firstOrNull { action ->
            !action.remoteInputs.isNullOrEmpty()
        }
        val replyTokenId = if (replyAction != null) UUID.randomUUID().toString() else null

        val event = RawTriggerEvent(
            eventId = "${posted.key}:${posted.postTime}",
            packageName = pkg,
            sourceType = sourceType,
            senderDisplay = InputSanitizer.sanitize(latestSender),
            senderAddress = latestSenderAddress?.let { InputSanitizer.sanitize(it) },
            messageText = text,
            receivedAtMs = System.currentTimeMillis(),
            replyTokenId = replyTokenId
        )
        TriggerEventBus.emit(event, replyAction)
    }

    private fun classifyPackage(pkg: String): TriggerSourceType {
        val lower = pkg.lowercase()
        return when {
            lower.contains("messaging") || lower.contains("mms") || lower.contains("sms") ->
                TriggerSourceType.NOTIFICATION_SMS
            lower.contains("whatsapp") || lower.contains("telegram") || lower.contains("signal") ->
                TriggerSourceType.NOTIFICATION_CHAT
            lower.contains("gm") || lower.contains("mail") || lower.contains("outlook") ->
                TriggerSourceType.NOTIFICATION_EMAIL
            else -> TriggerSourceType.NOTIFICATION_OTHER
        }
    }
}

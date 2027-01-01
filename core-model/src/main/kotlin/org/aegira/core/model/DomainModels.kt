package org.aegira.core.model

import kotlinx.coroutines.flow.Flow
import kotlinx.serialization.Serializable

/**
 * Source channel for incoming commands.
 * v1 uses NOTIFICATION (SMS, WhatsApp, Telegram, Gmail/Email).
 * v2 plugs in OFFLINE_VOICE without changing Layer 2 or Layer 3.
 */
@Serializable
enum class TriggerSourceType {
    NOTIFICATION_SMS,
    NOTIFICATION_CHAT,
    NOTIFICATION_EMAIL,
    NOTIFICATION_OTHER,
    DRY_RUN_TEST,
    OFFLINE_VOICE_V2
}

/**
 * Sanitized command envelope handed to Layer 2 (air-gapped AI).
 * - Never contains raw notification extras, unrelated message history, authorization notes, or PINs.
 * - Any detected passcode is scrubbed to "[PIN_REDACTED]" before this object is constructed
 *   (Android notification IPC allocates immutable JVM Strings before arrival; see Layer 1 docs).
 */
@Serializable
data class CommandEnvelope(
    val requestId: String,
    val sourceType: TriggerSourceType,
    val trustedContactId: String,
    val requesterName: String = "",
    val sanitizedCommand: String,
    val allowedActions: Set<ActionType>,
    val isPhoneCurrentlyLocked: Boolean,
    val availableAnchorRoles: Set<AnchorRole> = emptySet(),
    val trustedContactNames: List<String>? = null,
    val timestampEpochMs: Long
)

/**
 * Clean pluggable input interface for v1 notifications and future v2 offline voice triggers.
 */
interface CommandInputSource {
    val sourceName: String
    fun incomingEvents(): Flow<RawTriggerEvent>
}

data class RawTriggerEvent(
    val eventId: String,
    val packageName: String,
    val sourceType: TriggerSourceType,
    val senderDisplay: String,
    val senderAddress: String?,
    val messageText: String,
    val receivedAtMs: Long,
    val replyTokenId: String? = null,
    val isGroupConversation: Boolean = false,
    val ingressStopEpoch: Long = EmergencyStopRegistry.currentStopEpoch()
)

@Serializable
data class TrustedContact(
    val id: String,
    val contactLookupKey: String = "",
    val displayName: String,
    val phoneOrEmail: String,
    val hasCodeWord: Boolean,
    /** Human-readable memo ONLY. Never enforced as an authorization policy or sent to Layer 2. */
    val permissionNote: String = "",
    /** Granular capabilities; every capability defaults to DENIED for newly created contacts. */
    val capabilities: Set<ContactCapability> = emptySet(),
    /** Explicit opt-in for carrier SMS fallback when non-SMS originating RemoteInput is unavailable. */
    val allowSmsFallback: Boolean = false,
    val needsPermissionReview: Boolean = false,
    val enabled: Boolean = true
)

/**
 * Local phone contact entry read offline via READ_CONTACTS.
 * NEVER sent as a bulk list to the AI — used only for:
 * 1) Selecting Trusted People (contacts-only enforcement)
 * 2) Layer 1 fuzzy matching for future voice / call requests
 */
@Serializable
data class PhoneContact(
    val lookupKey: String,
    val displayName: String,
    val phoneNumber: String
)

/**
 * Single ultra-compact navigation decision returned by the warm AI brain
 * during open-ended multi-screen phone navigation (~15-25 tokens per step).
 */
@Serializable
enum class NavOp {
    TAP,
    TYPE,
    SCROLL_DOWN,
    SCROLL_UP,
    BACK,
    DONE,
    ABORT
}

@Serializable
data class NavStepDecision(
    val op: NavOp,
    val id: Int? = null,
    val text: String? = null,
    val why: String? = null
)

/**
 * The ONLY persistent memory associated with AI screen awareness:
 * normalized icon/control coordinates (% of screen width/height).
 * Stores zero screenshots, zero messages, zero contacts, zero personal data.
 */
@Serializable
data class IconAnchor(
    val id: String,
    val screenFingerprint: String,
    val role: AnchorRole,
    val label: String,
    val xPct: Float,
    val yPct: Float,
    val wPct: Float,
    val hPct: Float,
    val verifiedByUser: Boolean = true
) {
    init {
        require(xPct in 0f..1f && yPct in 0f..1f) { "Anchor center must be normalized 0..1" }
        require(wPct in 0.01f..1f && hPct in 0.01f..1f) { "Anchor size must be normalized 0.01..1" }
    }
}

@Serializable
data class NormalizedBox(
    val xPct: Float,
    val yPct: Float,
    val wPct: Float,
    val hPct: Float,
    val confidence: Float = 0.5f,
    val suggestedLabel: String = ""
)

@Serializable
data class PhoneStatusSnapshot(
    val batteryPercent: Int,
    val isCharging: Boolean,
    val isScreenOn: Boolean,
    val isLocked: Boolean,
    val ringerMode: String,
    val minutesSinceLastActive: Long,
    val latitude: Double? = null,
    val longitude: Double? = null,
    val locationAccuracyMeters: Float? = null,
    val capturedAtEpochMs: Long
) {
    fun toStatusText(): String {
        val batteryPart = if (isCharging) "$batteryPercent% (charging)" else "$batteryPercent%"
        val activePart = when {
            minutesSinceLastActive <= 0L -> "just now"
            minutesSinceLastActive == 1L -> "1 min ago"
            else -> "$minutesSinceLastActive mins ago"
        }
        val lockPart = if (isLocked) "Locked" else "Unlocked"
        return "Battery $batteryPart | Last used $activePart | Screen $lockPart | Ringer $ringerMode"
    }

    fun toLocationText(): String =
        if (latitude != null && longitude != null) {
            val acc = locationAccuracyMeters?.toInt()?.let { " (±${it}m)" } ?: ""
            "Location: %.5f, %.5f%s".format(latitude, longitude, acc)
        } else {
            "Location: unavailable right now"
        }

    fun toAuthorizedText(includeStatus: Boolean, includeLocation: Boolean): String? {
        if (!includeStatus && !includeLocation) return null
        return when {
            includeStatus && includeLocation -> "AEGIRA status: ${toStatusText()} | ${toLocationText()}"
            includeStatus -> "AEGIRA status: ${toStatusText()}"
            else -> "AEGIRA ${toLocationText().replaceFirstChar { it.lowercase() }}"
        }
    }
}

@Serializable
enum class PresenceState {
    OWNER_ACTIVE,
    PHONE_IDLE_OR_ASIDE
}

@Serializable
enum class ActivityOutcome {
    SUCCEEDED,
    SKIPPED_USER_ACTIVE,
    BLOCKED_SAFETY,
    STOPPED_ERROR
}

/**
 * Privacy-safe activity log entry.
 * NEVER stores message bodies, emails, sender addresses, or unlock PINs.
 */
@Serializable
data class ActivityEntry(
    val id: String,
    val timestampEpochMs: Long,
    val sourceType: TriggerSourceType,
    val contactLabel: String,
    val planSummary: String,
    val stepsCompleted: Int,
    val totalSteps: Int,
    val outcome: ActivityOutcome,
    val error: AegiraError? = null
)

@Serializable
data class SkillConfig(
    val flashlightEnabled: Boolean = false,
    val mobileDataEnabled: Boolean = false,
    val statusAndLocationEnabled: Boolean = false,
    val callingAndNavigationEnabled: Boolean = false,
    val messagingEnabled: Boolean = false,
    val emergencyAccessEnabled: Boolean = false,
    val idleGraceSeconds: Int = 45,
    val useMockPlannerUntilModelImported: Boolean = true,
    val darkThemeEnabled: Boolean = false
) {
    fun enabledCapabilities(): Set<ContactCapability> = buildSet {
        if (flashlightEnabled) add(ContactCapability.TOGGLE_FLASHLIGHT)
        if (mobileDataEnabled) add(ContactCapability.TOGGLE_MOBILE_DATA)
        if (statusAndLocationEnabled) {
            add(ContactCapability.READ_PHONE_STATUS)
            add(ContactCapability.SHARE_LOCATION)
        }
        if (callingAndNavigationEnabled) {
            add(ContactCapability.OPEN_APPLICATIONS)
            add(ContactCapability.NAVIGATE_APPLICATIONS)
            add(ContactCapability.SEARCH_CONTACTS)
            add(ContactCapability.INITIATE_CALLS)
        }
        if (messagingEnabled) add(ContactCapability.SEND_MESSAGES)
        if (emergencyAccessEnabled) add(ContactCapability.EMERGENCY_ACCESS)
    }
}

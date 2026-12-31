package org.aegira.layer1.gate

import android.content.Context
import org.aegira.core.model.ActionType
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.PresenceState
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.EphemeralPin
import org.aegira.core.security.InputSanitizer
import org.aegira.core.security.RedLinePolicy
import org.aegira.core.security.ReplayAndRateLimiter
import org.aegira.core.security.Sha256Verifier
import org.aegira.core.security.WakePhraseMatcher
import java.util.UUID

/**
 * Result of Layer 1 deterministic gating.
 * Either dropped silently, blocked with a 2-line error, skipped because owner is active,
 * or passed to Layer 2 as a sanitized envelope (+ optional volatile EphemeralPin bypassing AI).
 */
enum class SilentDropReason {
    BLOCKED_PACKAGE,
    EMPTY_TEXT,
    WAKE_PHRASE_MISS,
    CONTACT_MISMATCH
}

sealed class GateDecision {
    data class SilentDrop(val reason: SilentDropReason) : GateDecision()
    data class Rejected(val error: AegiraError, val contactLabel: String) : GateDecision()
    data class Passed(
        val envelope: CommandEnvelope,
        val contact: TrustedContact,
        val replyTokenId: String?,
        val ephemeralPin: EphemeralPin?,
        val unlockExplicitlyRequested: Boolean
    ) : GateDecision()
}

class Layer1GateProcessor(
    private val context: Context,
    private val vault: AegiraVaultRepository,
    val rateLimiter: ReplayAndRateLimiter = ReplayAndRateLimiter()
) {
    suspend fun evaluate(event: RawTriggerEvent, bypassIdleCheck: Boolean = false): GateDecision {
        // 1. Package safety check
        if (RedLinePolicy.isPackageBlocked(event.packageName)) {
            return GateDecision.SilentDrop(SilentDropReason.BLOCKED_PACKAGE)
        }

        // 2. Sanitize input (strips invisible Unicode / bidi / control chars)
        val sanitized = InputSanitizer.sanitize(event.messageText)
        if (sanitized.isEmpty()) {
            return GateDecision.SilentDrop(SilentDropReason.EMPTY_TEXT)
        }

        val config: SkillConfig = vault.getSkillConfig()

        // 3. Deterministic wake-phrase check ("Hey AEGIRA", "Ajeera", etc.)
        val afterWake = WakePhraseMatcher.extractCommandIfInvoked(sanitized, config.wakeAliases)
            ?: return GateDecision.SilentDrop(SilentDropReason.WAKE_PHRASE_MISS)

        // 4. Match Trusted People Allowlist + optional secret code word
        val contacts = vault.getEnabledContactsWithHashes()
        val match = ContactMatcher.match(
            senderDisplay = event.senderDisplay,
            senderAddress = event.senderAddress,
            commandAfterWake = afterWake,
            contactsWithCodeHashes = contacts
        ) ?: return GateDecision.SilentDrop(SilentDropReason.CONTACT_MISMATCH)

        // 5. Anti-replay & rate limit
        val fingerprint = Sha256Verifier.hashString("${event.eventId}:${match.contact.id}:${match.commandWithoutCodeWord}")
        if (!rateLimiter.allowCommand(fingerprint)) {
            return GateDecision.Rejected(
                error = AegiraError(
                    code = org.aegira.core.model.AegiraErrorCode.REPLAY_OR_RATE_LIMITED,
                    line1 = "Blocked: Duplicate or rapid request ignored.",
                    line2 = "Cause: AEGIRA limits repeated messages to keep your phone safe."
                ),
                contactLabel = match.contact.displayName
            )
        }

        // 6. Hardcoded red-line phrase block (OTP, banking, URLs, uninstall)
        val blockedPhrase = RedLinePolicy.findBlockedPhraseInCommand(match.commandWithoutCodeWord)
        if (blockedPhrase != null) {
            return GateDecision.Rejected(
                error = AegiraErrors.safetyBlocked("The message requested a forbidden action (\"$blockedPhrase\")."),
                contactLabel = match.contact.displayName
            )
        }

        // 7. Human-Active / "Do Not Interrupt" gate
        if (!bypassIdleCheck && PresenceMonitor.evaluate(context, config.idleGraceSeconds) == PresenceState.OWNER_ACTIVE) {
            vault.logActivity(
                ActivityEntry(
                    id = UUID.randomUUID().toString(),
                    timestampEpochMs = System.currentTimeMillis(),
                    sourceType = event.sourceType,
                    contactLabel = match.contact.displayName,
                    planSummary = "Owner active — stayed silent",
                    stepsCompleted = 0,
                    totalSteps = 0,
                    outcome = ActivityOutcome.SKIPPED_USER_ACTIVE,
                    error = AegiraErrors.userActiveSkipped()
                )
            )
            return GateDecision.Rejected(AegiraErrors.userActiveSkipped(), match.contact.displayName)
        }

        // 8. Zero-Knowledge PIN redaction: AI NEVER sees any passcode.
        // Emergency unlock REQUIRES:
        // - global toggle ON + per-contact checkbox ON
        // - secret code word saved for this contact AND present ANYWHERE in this message!
        val redaction = PinRedactor.extractAndRedact(match.commandWithoutCodeWord)
        val unlockCheckboxOn = config.emergencyUnlockEnabled && match.contact.canRequestEmergencyUnlock
        if (redaction.unlockExplicitlyRequested && unlockCheckboxOn && (!match.contact.hasCodeWord || !match.codeWordMatched)) {
            redaction.ephemeralPin?.close()
            return GateDecision.Rejected(
                error = AegiraError(
                    code = org.aegira.core.model.AegiraErrorCode.INVALID_CODE_WORD,
                    line1 = "Blocked: Emergency unlock denied.",
                    line2 = "Cause: The required secret code word was missing from the message."
                ),
                contactLabel = match.contact.displayName
            )
        }

        val unlockAllowed = unlockCheckboxOn && match.contact.hasCodeWord && match.codeWordMatched
        val effectivePin = if (unlockAllowed) redaction.ephemeralPin else {
            redaction.ephemeralPin?.close()
            null
        }

        // 9. Allowed actions come from global skills intersected with contact's scope.
        // (Empty permissionNote = any enabled safe skill; non-empty note is enforced by intent in Layer 2!)
        val globalAllowed = buildSet {
            if (config.flashlightEnabled) add(ActionType.TOGGLE_FLASHLIGHT)
            if (config.mobileDataEnabled) {
                add(ActionType.TOGGLE_MOBILE_DATA)
                add(ActionType.OPEN_QUICK_SETTINGS)
                add(ActionType.TAP_ANCHOR)
                add(ActionType.VERIFY_STATE)
            }
            if (config.statusAndLocationEnabled) {
                add(ActionType.GET_STATUS_SNAPSHOT)
                add(ActionType.SHARE_LOCATION_TO_REQUESTER)
            }
            if (config.callingAndNavigationEnabled) {
                add(ActionType.OPEN_APP)
                add(ActionType.SEARCH_CONTACT)
                add(ActionType.CALL_CONTACT)
                add(ActionType.NAVIGATE_PHONE)
            }
            if (unlockAllowed) add(ActionType.REQUEST_EMERGENCY_UNLOCK)
            add(ActionType.ABORT)
        }
        val finalAllowed = match.contact.allowedActions.intersect(globalAllowed) + ActionType.ABORT
        val anchors = vault.getAllAnchors().map { it.role }.toSet()

        val envelope = CommandEnvelope(
            requestId = UUID.randomUUID().toString(),
            sourceType = event.sourceType,
            trustedContactId = match.contact.id,
            requesterName = match.contact.displayName,
            sanitizedCommand = redaction.redactedCommand,
            contactScopeNote = match.contact.permissionNote.trim(),
            allowedActions = finalAllowed,
            hasEphemeralUnlockToken = effectivePin != null,
            isPhoneCurrentlyLocked = PresenceMonitor.isCurrentlyLocked(context),
            availableAnchorRoles = anchors,
            timestampEpochMs = System.currentTimeMillis()
        )
        return GateDecision.Passed(
            envelope = envelope,
            contact = match.contact,
            replyTokenId = event.replyTokenId,
            ephemeralPin = effectivePin,
            unlockExplicitlyRequested = redaction.unlockExplicitlyRequested
        )
    }
}

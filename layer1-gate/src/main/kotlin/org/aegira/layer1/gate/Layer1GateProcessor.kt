package org.aegira.layer1.gate

import android.content.Context
import org.aegira.core.model.ActionType
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AegiraErrorCode
import org.aegira.core.model.AegiraErrors
import org.aegira.core.model.CommandEnvelope
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.PresenceState
import org.aegira.core.model.RawTriggerEvent
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import org.aegira.core.security.AegiraVaultRepository
import org.aegira.core.security.InputSanitizer
import org.aegira.core.security.RedLinePolicy
import org.aegira.core.security.ReplayAndRateLimiter
import org.aegira.core.security.Sha256Verifier
import org.aegira.core.security.WakePhraseMatcher
import java.util.UUID

/**
 * Result of Layer 1 deterministic gating.
 * Either dropped silently, blocked with a 2-line error, skipped because owner is active,
 * or passed to Layer 2 as a sanitized envelope (never containing PINs or permission memos).
 */
enum class SilentDropReason {
    BLOCKED_PACKAGE,
    GROUP_CONVERSATION,
    EMPTY_TEXT,
    QUOTED_OR_FORWARDED,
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
        val emergencyCodeWordVerified: Boolean,
        val codeWordHashSnapshot: String?,
        val policyRevision: Long = 0L,
        val senderIdentityVerified: Boolean = true
    ) : GateDecision()
}

class Layer1GateProcessor(
    private val context: Context,
    private val vault: AegiraVaultRepository,
    val rateLimiter: ReplayAndRateLimiter = ReplayAndRateLimiter()
) {
    suspend fun evaluate(
        event: RawTriggerEvent,
        bypassIdleCheck: Boolean = false,
        isLockedOverride: Boolean? = null
    ): GateDecision {
        // 1. Package safety check
        if (RedLinePolicy.isPackageBlocked(event.packageName)) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.BLOCKED_PACKAGE)
        }

        // 2. Group-conversation isolation: never trigger actions or store reply handles for groups.
        if (event.isGroupConversation) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.GROUP_CONVERSATION)
        }

        // 3. Reject empty, quoted/forwarded messages, OR raw prohibited Unicode/control/format
        //    characters strictly BEFORE sanitization so stripped invisible characters can never
        //    normalize an invalid wake phrase into a valid command.
        if (event.messageText.isBlank()) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.EMPTY_TEXT)
        }
        val sanitizedForQuoteCheck = InputSanitizer.sanitize(event.messageText)
        if (sanitizedForQuoteCheck.isEmpty()) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.EMPTY_TEXT)
        }
        if (QuotedMessageGuard.isQuotedOrForwarded(event.messageText, sanitizedForQuoteCheck)) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.QUOTED_OR_FORWARDED)
        }
        if (InputSanitizer.containsProhibitedRawChars(event.messageText)) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.WAKE_PHRASE_MISS)
        }

        // 4. Transactional vault snapshot prevents torn reads across SkillConfig, Contacts, and Anchors.
        val vaultSnapshot = vault.loadGateSnapshot()
        val config = vaultSnapshot.config
        val contacts = vaultSnapshot.enabledContactsWithHashes

        // 5. Deterministic anchored wake-phrase check on RAW notification text (strictly "Hey AEGIRA" at start)
        val rawAfterWake = WakePhraseMatcher.extractCommandIfInvoked(event.messageText)
        if (rawAfterWake == null) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.WAKE_PHRASE_MISS)
        }
        // Reject extreme payloads fail-closed without silent 280-char truncation before codeword/PIN/RedLine/H06 checks
        val afterWake = InputSanitizer.sanitize(rawAfterWake, maxLength = 4096)

        // 6. Match Trusted People Allowlist + strict sender identity + optional secret code word
        val allowDryRunDisplay = event.sourceType == TriggerSourceType.DRY_RUN_TEST
        val match = ContactMatcher.match(
            senderDisplay = event.senderDisplay,
            senderAddress = event.senderAddress,
            commandAfterWake = afterWake,
            contactsWithCodeHashes = contacts,
            allowUnverifiedDisplayForDryRun = allowDryRunDisplay
        )
        if (match == null) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.SilentDrop(SilentDropReason.CONTACT_MISMATCH)
        }

        val matchedCodeHash = contacts.firstOrNull { it.first.id == match.contact.id }?.second

        // 7. Defensive PIN & credential redaction BEFORE replay hashing, red-line, idle checks, or Layer 2.
        val mayPreserveCallDigits = ContactCapability.INITIATE_CALLS in match.contact.capabilities ||
            ContactCapability.SEARCH_CONTACTS in match.contact.capabilities
        val redaction = PinRedactor.extractAndRedact(
            sanitizedCommand = match.commandWithoutCodeWord,
            allowPhoneNumberForCall = mayPreserveCallDigits
        )
        if (redaction.unlockExplicitlyRequested) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.Rejected(
                error = AegiraErrors.unlockOsRestricted(),
                contactLabel = match.contact.displayName
            )
        }

        // 8. Anti-replay & rate limit using redacted command so PIN material is never retained.
        val fingerprint = Sha256Verifier.hashString("${event.eventId}:${match.contact.id}:${redaction.redactedCommand}")
        if (!rateLimiter.allowCommand(fingerprint)) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.Rejected(
                error = AegiraError(
                    code = AegiraErrorCode.REPLAY_OR_RATE_LIMITED,
                    line1 = "Blocked: Duplicate or rapid request ignored.",
                    line2 = "Cause: AEGIRA limits repeated messages to keep your phone safe."
                ),
                contactLabel = match.contact.displayName
            )
        }

        // 9. Hardcoded red-line phrase block (OTP, banking, URLs, uninstall) on UNTRUNCATED redacted command
        val blockedPhrase = RedLinePolicy.findBlockedPhraseInCommand(redaction.redactedCommand)
        if (blockedPhrase != null) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.Rejected(
                error = AegiraErrors.safetyBlocked("The message requested a forbidden action (\"$blockedPhrase\")."),
                contactLabel = match.contact.displayName
            )
        }

        // Enforce 280-char ceiling for non-messaging commands without ever truncating >240 messaging bodies to <=240
        val sanitizedContactNames = contacts
            .filter { it.first.enabled }
            .map { InputSanitizer.sanitize(it.first.displayName, maxLength = 120) }
        val preParseMessaging = org.aegira.core.model.MessagingCommandParser.parse(
            sanitizedCommand = redaction.redactedCommand,
            trustedContactNames = sanitizedContactNames
        )
        if (preParseMessaging is org.aegira.core.model.MessagingIntentParseResult.NotMessaging &&
            redaction.redactedCommand.length > InputSanitizer.MAX_COMMAND_LENGTH
        ) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.Rejected(
                error = AegiraErrors.safetyBlocked(
                    "Command exceeds maximum allowed length (${InputSanitizer.MAX_COMMAND_LENGTH} characters)."
                ),
                contactLabel = match.contact.displayName
            )
        }

        // 10. Human-Active / "Do Not Interrupt" gate
        if (!bypassIdleCheck && PresenceMonitor.evaluate(context, config.idleGraceSeconds) == PresenceState.OWNER_ACTIVE) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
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

        // 11. Authoritative Capability Intersection + Locked-Device Emergency Access Gate
        val isLocked = isLockedOverride ?: PresenceMonitor.isCurrentlyLocked(context)
        val emergencyCodeWordVerified = match.contact.hasCodeWord && match.codeWordMatched

        if (isLocked) {
            val contactHasEmergency = ContactCapability.EMERGENCY_ACCESS in match.contact.capabilities
            val globalHasEmergency = config.emergencyAccessEnabled
            if (!contactHasEmergency || !globalHasEmergency) {
                TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
                return GateDecision.Rejected(
                    error = AegiraErrors.unlockDisabled(),
                    contactLabel = match.contact.displayName
                )
            }
            if (!emergencyCodeWordVerified) {
                TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
                return GateDecision.Rejected(
                    error = AegiraError(
                        code = AegiraErrorCode.INVALID_CODE_WORD,
                        line1 = "Blocked: Locked-device emergency access denied.",
                        line2 = "Cause: The required secret code word was missing from the message."
                    ),
                    contactLabel = match.contact.displayName
                )
            }
        }

        val auth = PermissionPolicy.authorize(
            contactCapabilities = match.contact.capabilities,
            globalCapabilities = config.enabledCapabilities(),
            isDeviceLocked = isLocked,
            contactEnabled = match.contact.enabled,
            emergencyCodeWordVerified = emergencyCodeWordVerified,
            contactAllowSmsFallback = match.contact.allowSmsFallback
        )

        val executableActionCapabilities = auth.allowedActions - ActionType.ABORT
        if (auth.effectiveCapabilities.isEmpty() || executableActionCapabilities.isEmpty()) {
            TriggerEventBus.invalidateReplyHandle(event.replyTokenId)
            return GateDecision.Rejected(
                error = AegiraErrors.safetyBlocked(
                    if (isLocked) {
                        "No locked-device emergency capabilities are enabled for this person."
                    } else {
                        "No allowed capabilities are enabled for this person."
                    }
                ),
                contactLabel = match.contact.displayName
            )
        }

        val envelope = CommandEnvelope(
            requestId = UUID.randomUUID().toString(),
            sourceType = event.sourceType,
            trustedContactId = match.contact.id,
            requesterName = InputSanitizer.sanitize(match.contact.displayName, maxLength = 80),
            sanitizedCommand = redaction.redactedCommand,
            allowedActions = auth.allowedActions,
            isPhoneCurrentlyLocked = isLocked,
            availableAnchorRoles = vaultSnapshot.anchorRoles,
            trustedContactNames = sanitizedContactNames,
            timestampEpochMs = System.currentTimeMillis()
        )
        return GateDecision.Passed(
            envelope = envelope,
            contact = match.contact,
            replyTokenId = event.replyTokenId,
            emergencyCodeWordVerified = emergencyCodeWordVerified,
            codeWordHashSnapshot = matchedCodeHash,
            policyRevision = vaultSnapshot.policyRevision,
            senderIdentityVerified = match.addressVerified || match.codeWordMatched
        )
    }
}

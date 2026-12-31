package org.aegira.core.security

import java.io.Closeable
import java.io.InputStream
import java.security.MessageDigest
import java.util.Arrays
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Process-local monotonic sequence generator providing a deterministic total order between
 * incoming notification ReplyHandles and vault policy mutations without wall-clock granularity races.
 */
object MonotonicSequenceClock {
    private val counter = AtomicLong(0L)
    fun next(): Long = counter.incrementAndGet()
}

/**
 * Volatile RAM holder for mutable sensitive character buffers.
 * Takes direct ownership of [rawChars] without creating duplicate CharArray copies and
 * overwrites that mutable buffer with '\u0000' on [close].
 *
 * Platform limitation: Android notification IPC and JVM/ART Strings are immutable; any
 * upstream String instances remain managed in the heap until GC reclamation and cannot
 * be reliably erased in-place by user-space Kotlin code.
 */
class EphemeralPin(rawChars: CharArray) : Closeable {
    private var buffer: CharArray? = rawChars
    @Volatile
    private var cleared = false

    val isCleared: Boolean
        get() = cleared

    fun <T> useChars(block: (CharArray) -> T): T {
        val local = buffer ?: throw IllegalStateException("Ephemeral PIN already wiped")
        check(!cleared) { "Ephemeral PIN already wiped" }
        return try {
            block(local)
        } finally {
            close()
        }
    }

    suspend fun <T> useCharsSuspend(block: suspend (CharArray) -> T): T {
        val local = buffer ?: throw IllegalStateException("Ephemeral PIN already wiped")
        check(!cleared) { "Ephemeral PIN already wiped" }
        return try {
            block(local)
        } finally {
            close()
        }
    }

    override fun close() {
        val local = buffer
        if (local != null) {
            Arrays.fill(local, '\u0000')
            buffer = null
        }
        cleared = true
    }

    override fun toString(): String = "EphemeralPin([REDACTED])"

    companion object {
        fun wipeCharArray(chars: CharArray?) {
            if (chars != null) {
                Arrays.fill(chars, '\u0000')
            }
        }
    }
}

/**
 * Strips invisible Unicode tricks, bidi overrides, and control chars used in prompt injection.
 */
object InputSanitizer {
    const val MAX_COMMAND_LENGTH = 280

    private val invisibleCharsRegex = Regex(
        "[\\u00AD\\u034F\\u061C\\u115F\\u1160\\u180E\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u206F\\u3164\\uFEFF\\uFFA0\\p{Cc}&&[^\\n\\t]]"
    )
    private val whitespaceRegex = Regex("\\s+")

    /**
     * Returns true if [raw] contains ANY prohibited invisible, format (`Cf`), control (`Cc` other
     * than tab/LF/CR), bidirectional, soft-hyphen, Hangul filler, exotic whitespace, or unpaired
     * surrogate character. Used on raw incoming notification text strictly BEFORE sanitization so
     * stripped characters can never turn a malformed wake phrase into a valid command.
     */
    fun containsProhibitedRawChars(raw: String?): Boolean {
        if (raw == null) return true
        var i = 0
        while (i < raw.length) {
            val ch = raw[i]
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 >= raw.length || !Character.isLowSurrogate(raw[i + 1])) return true
                i += 2
                continue
            }
            if (Character.isLowSurrogate(ch)) return true

            val type = Character.getType(ch)
            if (type == Character.FORMAT.toInt()) return true
            if (type == Character.CONTROL.toInt() && ch != '\t' && ch != '\n' && ch != '\r') return true
            if (type == Character.SPACE_SEPARATOR.toInt() && ch != ' ' && ch != '\u00A0') return true
            if (type == Character.LINE_SEPARATOR.toInt() || type == Character.PARAGRAPH_SEPARATOR.toInt()) return true
            if (ch == '\u034F' || ch == '\u115F' || ch == '\u1160' || ch == '\u3164' || ch == '\uFFA0') return true
            i += 1
        }
        return false
    }

    fun sanitize(raw: String, maxLength: Int = MAX_COMMAND_LENGTH): String {
        val cleaned = raw
            .replace('\u00A0', ' ')
            .replace(invisibleCharsRegex, "")
            .replace(whitespaceRegex, " ")
            .trim()
        return if (cleaned.length > maxLength) cleaned.substring(0, maxLength) else cleaned
    }
}

/**
 * Deterministic anchored wake-phrase matcher enforcing the approved specification:
 * - Only accepts exact "Hey AEGIRA" (case-insensitive) at the start of eligible messages.
 * - Rejects prohibited Unicode/control/format/bidi characters directly on the raw input.
 * - Allows normal whitespace variations and normal punctuation/whitespace immediately after the phrase.
 * - Rejects bare "AEGIRA", alternate greetings ("Hi/Hello/Ok/Okay/Dear AEGIRA"), phonetic aliases,
 *   configurable alias expansion, leading punctuation/emojis, mid-sentence wake phrases, and
 *   malformed/null inputs.
 */
object WakePhraseMatcher {
    private val outerWhitespaceRegex = Regex("^[ \\t\\r\\n\\u00A0]+|[ \\t\\r\\n\\u00A0]+$")
    private val exactWakeRegex = Regex(
        "^hey[ \\t\\r\\n\\u00A0]+aegira(?![\\p{L}\\p{N}_])(?:[ \\t\\r\\n\\u00A0]*[,.:;!?]+[ \\t\\r\\n\\u00A0\\-]*|[ \\t\\r\\n\\u00A0]+(?:-[ \\t\\r\\n\\u00A0]+)?|$)(.*)$",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )

    fun extractCommandIfInvoked(rawOrSanitizedText: String?): String? {
        if (rawOrSanitizedText.isNullOrEmpty()) return null
        if (InputSanitizer.containsProhibitedRawChars(rawOrSanitizedText)) {
            return null
        }
        val trimmed = outerWhitespaceRegex.replace(rawOrSanitizedText, "")
        if (trimmed.isEmpty()) return null
        val match = exactWakeRegex.matchEntire(trimmed) ?: return null
        val remainder = outerWhitespaceRegex.replace(match.groupValues.getOrNull(1).orEmpty(), "")
        return remainder.ifEmpty { "status" }
    }
}

/**
 * Prevents replay floods and duplicate notification command bursts.
 */
class ReplayAndRateLimiter(
    private val replayWindowMs: Long = 120_000L,
    private val maxCommandsPerMinute: Int = 5
) {
    private val seenEventHashes = ConcurrentHashMap<String, Long>()
    private val recentCommandTimes = mutableListOf<Long>()

    @Synchronized
    fun allowCommand(eventFingerprint: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val cutoff = nowMs - replayWindowMs
        seenEventHashes.entries.removeIf { it.value < cutoff }
        recentCommandTimes.removeAll { it < nowMs - 60_000L }

        if (seenEventHashes.containsKey(eventFingerprint)) return false
        if (recentCommandTimes.size >= maxCommandsPerMinute) return false

        seenEventHashes[eventFingerprint] = nowMs
        recentCommandTimes.add(nowMs)
        return true
    }
}

/**
 * Hardcoded Red-Line Denylist.
 * Layer 3 refuses to read, tap, or interact with these packages or terms regardless of AI output.
 */
object RedLinePolicy {
    private val blockedPackageKeywords = listOf(
        "bank", "wallet", "upi", "paytm", "phonepe", "gpay", "paisa", "bhim",
        "cred", "paypal", "stripe", "crypto", "binance", "coinbase",
        "1password", "bitwarden", "keepass", "lastpass", "dashlane", "authenticator",
        "packageinstaller", "vending", "playstore", "deviceadmin", "mdm"
    )

    private val exactBlockedPackages = setOf(
        "com.google.android.apps.nbu.paisa.user",
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.android.vending"
    )

    private val blockedCommandKeywords = listOf(
        "otp", "one-time password", "verification code", "uninstall", "factory reset",
        "transfer money", "send money", "upi pin", "cvv", "card number", "http://",
        "https://", "www.", "download app", "install apk", "disable play protect"
    )

    fun isPackageBlocked(packageName: String): Boolean {
        val lower = packageName.lowercase()
        if (lower in exactBlockedPackages) return true
        return blockedPackageKeywords.any { lower.contains(it) }
    }

    fun findBlockedPhraseInCommand(sanitizedCommand: String): String? {
        val lower = sanitizedCommand.lowercase()
        return blockedCommandKeywords.firstOrNull { lower.contains(it) }
    }
}

object Sha256Verifier {
    fun hashString(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun hashStream(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        input.use { stream ->
            while (true) {
                val read = stream.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun constantTimeEquals(a: String, b: String): Boolean {
        val aBytes = a.lowercase().toByteArray(Charsets.UTF_8)
        val bBytes = b.lowercase().toByteArray(Charsets.UTF_8)
        return MessageDigest.isEqual(aBytes, bBytes)
    }
}

package org.aegira.layer1.gate

import android.content.Context
import android.provider.ContactsContract
import org.aegira.core.model.PhoneContact

/**
 * Offline local contacts directory (powered by READ_CONTACTS).
 * Strictly read-only: knowing a contact NEVER authorizes calling/messaging them.
 * Used for:
 * 1) Contacts-only Trusted People picker (no manual name/number typing)
 * 2) Layer 1 fuzzy matching for partial/voice names (e.g., "mom", "sid", "rahul")
 *    — bulk contacts are NEVER dumped into the AI prompt.
 */
class PhoneContactsRepository(private val context: Context) {

    fun loadAllPhoneContacts(): List<PhoneContact> {
        val results = linkedMapOf<String, PhoneContact>()
        val projection = arrayOf(
            ContactsContract.CommonDataKinds.Phone.LOOKUP_KEY,
            ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
            ContactsContract.CommonDataKinds.Phone.NUMBER
        )
        runCatching {
            context.contentResolver.query(
                ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                projection,
                null,
                null,
                "${ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME} ASC"
            )?.use { cursor ->
                val idxKey = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.LOOKUP_KEY)
                val idxName = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME)
                val idxNum = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER)
                while (cursor.moveToNext()) {
                    val key = cursor.getString(idxKey)?.trim().orEmpty()
                    val name = cursor.getString(idxName)?.trim().orEmpty()
                    val rawNum = cursor.getString(idxNum)?.trim().orEmpty()
                    val normNum = rawNum.filter { it.isDigit() || it == '+' }
                    if (key.isNotEmpty() && name.isNotEmpty() && normNum.length >= 5) {
                        val dedupeId = "$key:$normNum"
                        results.putIfAbsent(
                            dedupeId,
                            PhoneContact(
                                lookupKey = key,
                                displayName = name,
                                phoneNumber = rawNum
                            )
                        )
                    }
                }
            }
        }
        return results.values.toList()
    }
}

/**
 * Pure JVM fuzzy contact matcher for voice-to-text, nicknames, and partial names.
 * Example: query "sid" matches "Siddharth Rao"; "moth" / "mommy" fuzzy-scores "Mom".
 */
object ContactFuzzyMatcher {
    fun findBestMatches(
        query: String,
        contacts: List<PhoneContact>,
        maxResults: Int = 3
    ): List<PhoneContact> {
        val q = query.trim().lowercase().replace(Regex("[^a-z0-9\\s]"), "")
        if (q.isEmpty()) return emptyList()
        val qTokens = q.split(Regex("\\s+")).filter { it.isNotEmpty() }

        return contacts
            .mapNotNull { contact ->
                val score = scoreMatch(q, qTokens, contact.displayName.lowercase())
                if (score > 0) contact to score else null
            }
            .sortedByDescending { it.second }
            .take(maxResults)
            .map { it.first }
    }

    private fun scoreMatch(q: String, qTokens: List<String>, name: String): Int {
        if (name == q) return 100
        if (name.startsWith(q)) return 85
        if (name.contains(q)) return 70
        val nameTokens = name.split(Regex("\\s+")).filter { it.isNotEmpty() }
        var total = 0
        for (qt in qTokens) {
            when {
                nameTokens.any { it == qt } -> total += 45
                nameTokens.any { it.startsWith(qt) && qt.length >= 2 } -> total += 35
                qt.length >= 5 && nameTokens.any { token ->
                    val maxDist = if (qt.length >= 8 && token.length >= 8) 2 else 1
                    kotlin.math.abs(qt.length - token.length) <= maxDist && levenshtein(qt, token) <= maxDist
                } -> total += 25
            }
        }
        return total
    }

    private fun levenshtein(a: String, b: String): Int {
        val prev = IntArray(b.length + 1) { it }
        val curr = IntArray(b.length + 1)
        for (i in a.indices) {
            curr[0] = i + 1
            for (j in b.indices) {
                val cost = if (a[i] == b[j]) 0 else 1
                curr[j + 1] = minOf(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost)
            }
            curr.copyInto(prev)
        }
        return prev[b.length]
    }
}

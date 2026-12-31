package org.aegira.core.security

import android.content.Context
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.room.withTransaction
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.EffectiveAuthorization
import org.aegira.core.model.IconAnchor
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

@Entity(tableName = "trusted_contacts")
data class TrustedContactEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(defaultValue = "''") val contactLookupKey: String = "",
    val displayNameEnc: String,
    val phoneOrEmailEnc: String,
    val codeWordHash: String?,
    @ColumnInfo(defaultValue = "''") val permissionNoteEnc: String = "",
    @ColumnInfo(defaultValue = "'[]'") val capabilitiesJson: String = "[]",
    @ColumnInfo(defaultValue = "0") val allowSmsFallback: Boolean = false,
    @ColumnInfo(defaultValue = "0") val needsPermissionReview: Boolean = false,
    @ColumnInfo(defaultValue = "1") val enabled: Boolean = true
)

/**
 * Icon Position Map ONLY — zero screenshots, zero messages, zero personal data.
 */
@Entity(tableName = "icon_anchors")
data class IconAnchorEntity(
    @PrimaryKey val id: String,
    val screenFingerprint: String,
    val role: String,
    val label: String,
    val xPct: Float,
    val yPct: Float,
    val wPct: Float,
    val hPct: Float,
    val verifiedByUser: Boolean
)

/**
 * Privacy-safe Activity Log — never contains message bodies or unlock PINs.
 */
@Entity(tableName = "activity_log")
data class ActivityLogEntity(
    @PrimaryKey val id: String,
    val timestampEpochMs: Long,
    val sourceType: String,
    val contactLabel: String,
    val planSummary: String,
    val stepsCompleted: Int,
    val totalSteps: Int,
    val outcome: String,
    val errorJson: String?
)

@Entity(tableName = "skill_config")
data class SkillConfigEntity(
    @PrimaryKey val id: Int = 1,
    val configJson: String
)

@Dao
interface TrustedContactDao {
    @Query("SELECT * FROM trusted_contacts")
    fun observeAll(): Flow<List<TrustedContactEntity>>

    @Query("SELECT * FROM trusted_contacts WHERE enabled = 1")
    suspend fun getAllEnabled(): List<TrustedContactEntity>

    @Query("SELECT * FROM trusted_contacts WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): TrustedContactEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: TrustedContactEntity)

    @Query("DELETE FROM trusted_contacts WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface IconAnchorDao {
    @Query("SELECT * FROM icon_anchors")
    fun observeAll(): Flow<List<IconAnchorEntity>>

    @Query("SELECT * FROM icon_anchors")
    suspend fun getAll(): List<IconAnchorEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: IconAnchorEntity)

    @Query("DELETE FROM icon_anchors WHERE id = :id")
    suspend fun deleteById(id: String)
}

@Dao
interface ActivityLogDao {
    @Query("SELECT * FROM activity_log ORDER BY timestampEpochMs DESC LIMIT 100")
    fun observeRecent(): Flow<List<ActivityLogEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: ActivityLogEntity)

    @Query("DELETE FROM activity_log")
    suspend fun clearAll()
}

@Dao
interface SkillConfigDao {
    @Query("SELECT * FROM skill_config WHERE id = 1")
    fun observe(): Flow<SkillConfigEntity?>

    @Query("SELECT * FROM skill_config WHERE id = 1")
    suspend fun get(): SkillConfigEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: SkillConfigEntity)
}

@Database(
    entities = [
        TrustedContactEntity::class,
        IconAnchorEntity::class,
        ActivityLogEntity::class,
        SkillConfigEntity::class
    ],
    version = 6,
    exportSchema = true
)
/**
 * Local encrypted-contact and skill policy Room database.
 * Schema history note:
 * - Schemas 1.json, 2.json, and 3.json are manually reconstructed fixtures derived from
 *   HEAD (v3, baseline commit c5336c7 with exportSchema=false) and historical migration SQL,
 *   not authentic exports from historical pre-v3 releases.
 * - Schemas 4.json, 5.json, and 6.json are exported directly by Room KSP.
 * - trusted_contacts has only PRIMARY KEY(id) and zero secondary indexes.
 */
abstract class AegiraDatabase : RoomDatabase() {
    abstract fun trustedContacts(): TrustedContactDao
    abstract fun iconAnchors(): IconAnchorDao
    abstract fun activityLog(): ActivityLogDao
    abstract fun skillConfig(): SkillConfigDao

    companion object {
        @Volatile
        private var instance: AegiraDatabase? = null

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE trusted_contacts ADD COLUMN permissionNoteEnc TEXT NOT NULL DEFAULT ''")
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE trusted_contacts ADD COLUMN contactLookupKey TEXT NOT NULL DEFAULT ''")
                // Remove legacy manual/unlinked test contacts so all Trusted People come strictly from Contacts.
                db.execSQL("DELETE FROM trusted_contacts WHERE contactLookupKey = ''")
            }
        }

        /**
         * Conservative v3 -> v4 migration:
         * - Rebuilds trusted_contacts to remove legacy allowedActionsJson and canRequestEmergencyUnlock.
         * - Uses PRIMARY KEY(id) only (no secondary indexes).
         * - Migrates all existing contacts with an empty capability set ('[]') and needsPermissionReview = 1.
         * - Preserves encrypted displayNameEnc, phoneOrEmailEnc, permissionNoteEnc, and codeWordHash verbatim.
         */
        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `trusted_contacts_new` (
                        `id` TEXT NOT NULL,
                        `contactLookupKey` TEXT NOT NULL DEFAULT '',
                        `displayNameEnc` TEXT NOT NULL,
                        `phoneOrEmailEnc` TEXT NOT NULL,
                        `codeWordHash` TEXT,
                        `permissionNoteEnc` TEXT NOT NULL DEFAULT '',
                        `capabilitiesJson` TEXT NOT NULL DEFAULT '[]',
                        `needsPermissionReview` INTEGER NOT NULL DEFAULT 0,
                        `enabled` INTEGER NOT NULL DEFAULT 1,
                        PRIMARY KEY(`id`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    INSERT INTO `trusted_contacts_new` (
                        `id`,
                        `contactLookupKey`,
                        `displayNameEnc`,
                        `phoneOrEmailEnc`,
                        `codeWordHash`,
                        `permissionNoteEnc`,
                        `capabilitiesJson`,
                        `needsPermissionReview`,
                        `enabled`
                    )
                    SELECT
                        `id`,
                        `contactLookupKey`,
                        `displayNameEnc`,
                        `phoneOrEmailEnc`,
                        `codeWordHash`,
                        `permissionNoteEnc`,
                        '[]',
                        1,
                        `enabled`
                    FROM `trusted_contacts`
                    """.trimIndent()
                )
                db.execSQL("DROP TABLE `trusted_contacts`")
                db.execSQL("ALTER TABLE `trusted_contacts_new` RENAME TO `trusted_contacts`")
            }
        }

        /**
         * Conservative v4 -> v5 migration:
         * - Adds explicit per-contact allowSmsFallback defaulting to 0 (false = denied).
         * - Preserves all existing encrypted contact fields, codeWordHash, capabilitiesJson, and review flags.
         */
        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE trusted_contacts ADD COLUMN allowSmsFallback INTEGER NOT NULL DEFAULT 0"
                )
            }
        }

        /**
         * Conservative v5 -> v6 migration:
         * Normalizes any legacy/missing/partial/corrupt `skill_config` row into an explicit complete
         * canonical JSON object where missing or unreadable capability keys resolve to DENIED (false).
         * Preserves valid legacy preference flags and strips obsolete `wakeAliases`.
         */
        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                val rows = mutableListOf<Pair<Int, String>>()
                db.query("SELECT id, configJson FROM skill_config").use { cursor ->
                    while (cursor.moveToNext()) {
                        rows += cursor.getInt(0) to (cursor.getString(1) ?: "")
                    }
                }
                if (rows.isEmpty()) {
                    db.execSQL(
                        "INSERT OR REPLACE INTO skill_config (id, configJson) VALUES (1, ?)",
                        arrayOf(DENY_ALL_SKILL_CONFIG_JSON)
                    )
                    return
                }
                for ((rowId, rawJson) in rows) {
                    db.execSQL(
                        "INSERT OR REPLACE INTO skill_config (id, configJson) VALUES (?, ?)",
                        arrayOf<Any>(rowId, normalizeLegacySkillConfigJson(rawJson))
                    )
                }
            }
        }

        val ALL_MIGRATIONS: Array<Migration> = arrayOf(
            MIGRATION_1_2,
            MIGRATION_2_3,
            MIGRATION_3_4,
            MIGRATION_4_5,
            MIGRATION_5_6
        )

        private val migrationJson = Json { ignoreUnknownKeys = false; encodeDefaults = true }
        private val MIGRATION_LEGACY_ALLOWED_KEYS = setOf(
            "flashlightEnabled",
            "mobileDataEnabled",
            "statusAndLocationEnabled",
            "callingAndNavigationEnabled",
            "messagingEnabled",
            "emergencyAccessEnabled",
            "idleGraceSeconds",
            "useMockPlannerUntilModelImported",
            "darkThemeEnabled",
            "wakeAliases"
        )
        private val DENY_ALL_SKILL_CONFIG_JSON = migrationJson.encodeToString(SkillConfig())

        internal fun normalizeLegacySkillConfigJson(rawJson: String): String {
            val parsed = runCatching { Json.parseToJsonElement(rawJson) as? JsonObject }.getOrNull()
                ?: return DENY_ALL_SKILL_CONFIG_JSON
            if (parsed.isEmpty()) return DENY_ALL_SKILL_CONFIG_JSON
            if (parsed.keys.any { it !in MIGRATION_LEGACY_ALLOWED_KEYS }) return DENY_ALL_SKILL_CONFIG_JSON
            if (parsed.keys.all { it == "wakeAliases" }) return DENY_ALL_SKILL_CONFIG_JSON

            fun strictBoolOrDefault(key: String, defaultValue: Boolean): Boolean? {
                val elem = parsed[key] ?: return defaultValue
                val prim = elem as? JsonPrimitive ?: return null
                if (prim.isString) return null
                return prim.booleanOrNull
            }

            fun strictIdleOrDefault(): Int? {
                val elem = parsed["idleGraceSeconds"] ?: return 45
                val prim = elem as? JsonPrimitive ?: return null
                if (prim.isString) return null
                val v = prim.intOrNull ?: return null
                return if (v in 1..600) v else null
            }

            parsed["wakeAliases"]?.let { aliases ->
                if (aliases !is JsonArray || aliases.any { it !is JsonPrimitive || !it.isString }) {
                    return DENY_ALL_SKILL_CONFIG_JSON
                }
            }

            val normalized = SkillConfig(
                flashlightEnabled = strictBoolOrDefault("flashlightEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON,
                mobileDataEnabled = strictBoolOrDefault("mobileDataEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON,
                statusAndLocationEnabled = strictBoolOrDefault("statusAndLocationEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON,
                callingAndNavigationEnabled = strictBoolOrDefault("callingAndNavigationEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON,
                messagingEnabled = strictBoolOrDefault("messagingEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON,
                emergencyAccessEnabled = strictBoolOrDefault("emergencyAccessEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON,
                idleGraceSeconds = strictIdleOrDefault() ?: return DENY_ALL_SKILL_CONFIG_JSON,
                useMockPlannerUntilModelImported = strictBoolOrDefault("useMockPlannerUntilModelImported", true)
                    ?: return DENY_ALL_SKILL_CONFIG_JSON,
                darkThemeEnabled = strictBoolOrDefault("darkThemeEnabled", false) ?: return DENY_ALL_SKILL_CONFIG_JSON
            )
            return migrationJson.encodeToString(normalized)
        }

        fun getInstance(context: Context): AegiraDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    AegiraDatabase::class.java,
                    "aegira_offline_vault.db"
                )
                    .addMigrations(*ALL_MIGRATIONS)
                    .build()
                    .also { instance = it }
            }
    }
}

sealed class PermissionChangeEvent {
    data class ContactUpdated(val contactId: String) : PermissionChangeEvent()
    data class ContactRemoved(val contactId: String) : PermissionChangeEvent()
    data object GlobalConfigUpdated : PermissionChangeEvent()
}

data class LiveContactAuthorization(
    val contact: TrustedContact,
    val config: SkillConfig,
    val authorization: EffectiveAuthorization,
    val policyRevision: Long
)

data class GateVaultSnapshot(
    val config: SkillConfig,
    val enabledContactsWithHashes: List<Pair<TrustedContact, String?>>,
    val anchorRoles: Set<AnchorRole>,
    val policyRevision: Long
)

class AegiraVaultRepository(
    private val db: AegiraDatabase,
    private val cipher: KeystoreCipher = KeystoreCipher(),
    internal val onWriteInProgressHook: (suspend () -> Unit)? = null,
    internal val onLiveAuthPostTransactionHook: (suspend () -> Unit)? = null
) {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val policyWriteMutex = Mutex()
    private val activePolicyWrites = AtomicInteger(0)
    private val writeNonce = AtomicLong(0L)
    private val _policyRevision = MutableStateFlow(0L)
    val policyRevision: StateFlow<Long> = _policyRevision.asStateFlow()

    private val _lastPolicyChangeSeq = MutableStateFlow(0L)
    val lastPolicyChangeSeq: StateFlow<Long> = _lastPolicyChangeSeq.asStateFlow()

    private val _cipherIntegrityWarning = MutableStateFlow<String?>(null)
    val cipherIntegrityWarning: StateFlow<String?> = _cipherIntegrityWarning.asStateFlow()

    private val _permissionChanges = MutableSharedFlow<PermissionChangeEvent>(
        replay = 0,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.SUSPEND
    )
    val permissionChanges: SharedFlow<PermissionChangeEvent> = _permissionChanges.asSharedFlow()

    /**
     * Reads configuration, trusted contacts, anchor roles, and the current policy revision
     * inside a single Room transaction with optimistic write-nonce verification so Layer 1
     * never observes a torn snapshot against in-memory [policyRevision].
     */
    suspend fun loadGateSnapshot(): GateVaultSnapshot {
        repeat(8) {
            if (activePolicyWrites.get() == 0) {
                val nonceBefore = writeNonce.get()
                val revisionBefore = _policyRevision.value
                val candidate = db.withTransaction {
                    val config = getSkillConfig()
                    val contacts = getEnabledContactsWithHashes()
                    val anchorRoles = db.iconAnchors().getAll().mapNotNull {
                        runCatching { AnchorRole.valueOf(it.role) }.getOrNull()
                    }.toSet()
                    GateVaultSnapshot(
                        config = config,
                        enabledContactsWithHashes = contacts,
                        anchorRoles = anchorRoles,
                        policyRevision = revisionBefore
                    )
                }
                if (activePolicyWrites.get() == 0 &&
                    writeNonce.get() == nonceBefore &&
                    _policyRevision.value == revisionBefore
                ) {
                    return candidate
                }
            }
            kotlinx.coroutines.yield()
        }
        return GateVaultSnapshot(
            config = SkillConfig(
                flashlightEnabled = false,
                mobileDataEnabled = false,
                statusAndLocationEnabled = false,
                callingAndNavigationEnabled = false,
                messagingEnabled = false,
                emergencyAccessEnabled = false
            ),
            enabledContactsWithHashes = emptyList(),
            anchorRoles = emptySet(),
            policyRevision = _policyRevision.value
        )
    }

    fun observeContacts(): Flow<List<TrustedContact>> =
        db.trustedContacts().observeAll().map { list -> list.map(::toDomain) }

    suspend fun getEnabledContactsWithHashes(): List<Pair<TrustedContact, String?>> =
        db.trustedContacts().getAllEnabled().map { entity -> toDomain(entity) to entity.codeWordHash }

    suspend fun getContactByIdWithHash(id: String): Pair<TrustedContact, String?>? =
        db.trustedContacts().getById(id)?.let { entity -> toDomain(entity) to entity.codeWordHash }

    /**
     * Authoritative fail-closed live authorization lookup against persisted Room state.
     * - Wraps contact + config lookup in a single Room transaction AND validates write-epoch /
     *   in-memory [policyRevision] consistency both before and after the transaction so
     *   SQLite-to-memory interleaving can never return stale authorization.
     * - Fails closed (returns null) if a concurrent policy write overlaps, contact is deleted/
     *   disabled/unreadable, codeword snapshot mismatched, or [SkillConfigEntity] is corrupt.
     */
    suspend fun resolveLiveAuthorization(
        contactId: String,
        isDeviceLocked: Boolean,
        emergencyCodeWordVerified: Boolean = false,
        expectedCodeWordHash: String? = null,
        enforceCodeWordSnapshot: Boolean = true,
        expectedPolicyRevision: Long? = null
    ): LiveContactAuthorization? {
        if (activePolicyWrites.get() > 0) return null
        val nonceBefore = writeNonce.get()
        val revBefore = _policyRevision.value
        if (expectedPolicyRevision != null && revBefore != expectedPolicyRevision) {
            return null
        }

        val candidate = try {
            db.withTransaction {
                val entity = db.trustedContacts().getById(contactId) ?: return@withTransaction null
                if (!entity.enabled) return@withTransaction null
                if (enforceCodeWordSnapshot && entity.codeWordHash != expectedCodeWordHash) {
                    return@withTransaction null
                }
                val contact = toDomain(entity)
                if (!contact.enabled || contact.displayName.isBlank() || contact.phoneOrEmail.isBlank()) {
                    return@withTransaction null
                }
                val config = decodeStrictSkillConfig(db.skillConfig().get()) ?: return@withTransaction null
                val auth = PermissionPolicy.authorize(
                    contactCapabilities = contact.capabilities,
                    globalCapabilities = config.enabledCapabilities(),
                    isDeviceLocked = isDeviceLocked,
                    contactEnabled = contact.enabled,
                    emergencyCodeWordVerified = emergencyCodeWordVerified,
                    contactAllowSmsFallback = contact.allowSmsFallback
                )
                LiveContactAuthorization(
                    contact = contact,
                    config = config,
                    authorization = auth,
                    policyRevision = revBefore
                )
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            return null
        } ?: return null

        onLiveAuthPostTransactionHook?.invoke()

        // Unconditional post-transaction consistency check (even when expectedPolicyRevision == null):
        // reject if any write overlapped or policyRevision drifted since snapshot start.
        val revAfter = _policyRevision.value
        val nonceAfter = writeNonce.get()
        if (activePolicyWrites.get() > 0 ||
            nonceAfter != nonceBefore ||
            revAfter != revBefore ||
            (expectedPolicyRevision != null && revAfter != expectedPolicyRevision)
        ) {
            return null
        }
        return candidate
    }

    suspend fun saveContact(
        contact: TrustedContact,
        plainCodeWord: String?,
        keepExistingCodeWordIfBlank: Boolean = false
    ) {
        policyWriteMutex.withLock {
            activePolicyWrites.incrementAndGet()
            writeNonce.incrementAndGet()
            try {
                onWriteInProgressHook?.invoke()
                db.withTransaction {
                    val trimmedCode = plainCodeWord?.trim().orEmpty()
                    val existingEntity = db.trustedContacts().getById(contact.id)
                    val codeHash = when {
                        trimmedCode.isNotEmpty() -> Sha256Verifier.hashString(trimmedCode.lowercase())
                        keepExistingCodeWordIfBlank -> existingEntity?.codeWordHash
                        else -> null
                    }
                    val entity = TrustedContactEntity(
                        id = contact.id,
                        contactLookupKey = contact.contactLookupKey,
                        displayNameEnc = cipher.encrypt(contact.displayName),
                        phoneOrEmailEnc = cipher.encrypt(contact.phoneOrEmail),
                        codeWordHash = codeHash,
                        permissionNoteEnc = cipher.encrypt(contact.permissionNote.trim()),
                        capabilitiesJson = json.encodeToString(contact.capabilities.toList()),
                        allowSmsFallback = contact.allowSmsFallback,
                        needsPermissionReview = contact.needsPermissionReview,
                        enabled = contact.enabled
                    )
                    db.trustedContacts().upsert(entity)
                }
                _lastPolicyChangeSeq.value = MonotonicSequenceClock.next()
                _policyRevision.update { it + 1L }
            } finally {
                writeNonce.incrementAndGet()
                activePolicyWrites.decrementAndGet()
            }
        }
        _permissionChanges.emit(PermissionChangeEvent.ContactUpdated(contact.id))
    }

    suspend fun deleteContact(id: String) {
        policyWriteMutex.withLock {
            activePolicyWrites.incrementAndGet()
            writeNonce.incrementAndGet()
            try {
                onWriteInProgressHook?.invoke()
                db.withTransaction {
                    db.trustedContacts().deleteById(id)
                }
                _lastPolicyChangeSeq.value = MonotonicSequenceClock.next()
                _policyRevision.update { it + 1L }
            } finally {
                writeNonce.incrementAndGet()
                activePolicyWrites.decrementAndGet()
            }
        }
        _permissionChanges.emit(PermissionChangeEvent.ContactRemoved(id))
    }

    fun observeAnchors(): Flow<List<IconAnchor>> =
        db.iconAnchors().observeAll().map { list ->
            list.map {
                IconAnchor(
                    id = it.id,
                    screenFingerprint = it.screenFingerprint,
                    role = AnchorRole.valueOf(it.role),
                    label = it.label,
                    xPct = it.xPct,
                    yPct = it.yPct,
                    wPct = it.wPct,
                    hPct = it.hPct,
                    verifiedByUser = it.verifiedByUser
                )
            }
        }

    suspend fun getAllAnchors(): List<IconAnchor> =
        db.iconAnchors().getAll().map {
            IconAnchor(
                id = it.id,
                screenFingerprint = it.screenFingerprint,
                role = AnchorRole.valueOf(it.role),
                label = it.label,
                xPct = it.xPct,
                yPct = it.yPct,
                wPct = it.wPct,
                hPct = it.hPct,
                verifiedByUser = it.verifiedByUser
            )
        }

    suspend fun saveAnchor(anchor: IconAnchor) {
        db.iconAnchors().upsert(
            IconAnchorEntity(
                id = anchor.id,
                screenFingerprint = anchor.screenFingerprint,
                role = anchor.role.name,
                label = anchor.label,
                xPct = anchor.xPct,
                yPct = anchor.yPct,
                wPct = anchor.wPct,
                hPct = anchor.hPct,
                verifiedByUser = anchor.verifiedByUser
            )
        )
    }

    suspend fun deleteAnchor(id: String) = db.iconAnchors().deleteById(id)

    fun observeActivity(): Flow<List<ActivityEntry>> =
        db.activityLog().observeRecent().map { list ->
            list.map {
                ActivityEntry(
                    id = it.id,
                    timestampEpochMs = it.timestampEpochMs,
                    sourceType = TriggerSourceType.valueOf(it.sourceType),
                    contactLabel = it.contactLabel,
                    planSummary = it.planSummary,
                    stepsCompleted = it.stepsCompleted,
                    totalSteps = it.totalSteps,
                    outcome = ActivityOutcome.valueOf(it.outcome),
                    error = it.errorJson?.let { raw -> json.decodeFromString<AegiraError>(raw) }
                )
            }
        }

    suspend fun logActivity(entry: ActivityEntry) {
        db.activityLog().insert(
            ActivityLogEntity(
                id = entry.id,
                timestampEpochMs = entry.timestampEpochMs,
                sourceType = entry.sourceType.name,
                contactLabel = entry.contactLabel,
                planSummary = entry.planSummary,
                stepsCompleted = entry.stepsCompleted,
                totalSteps = entry.totalSteps,
                outcome = entry.outcome.name,
                errorJson = entry.error?.let { json.encodeToString(it) }
            )
        )
    }

    suspend fun clearActivity() = db.activityLog().clearAll()

    fun observeSkillConfig(): Flow<SkillConfig> =
        db.skillConfig().observe().map { entity ->
            decodeSkillConfigFailClosed(entity)
        }

    suspend fun getSkillConfig(): SkillConfig =
        decodeSkillConfigFailClosed(db.skillConfig().get())

    suspend fun saveSkillConfig(config: SkillConfig) {
        policyWriteMutex.withLock {
            activePolicyWrites.incrementAndGet()
            writeNonce.incrementAndGet()
            try {
                onWriteInProgressHook?.invoke()
                db.withTransaction {
                    db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = json.encodeToString(config)))
                }
                _lastPolicyChangeSeq.value = MonotonicSequenceClock.next()
                _policyRevision.update { it + 1L }
            } finally {
                writeNonce.incrementAndGet()
                activePolicyWrites.decrementAndGet()
            }
        }
        _permissionChanges.emit(PermissionChangeEvent.GlobalConfigUpdated)
    }

    /**
     * Atomic read-modify-write update under [policyWriteMutex] and SQLite transaction to prevent
     * stale UI snapshot overwrites.
     */
    suspend fun updateSkillConfig(transform: (SkillConfig) -> SkillConfig): SkillConfig {
        val updated = policyWriteMutex.withLock {
            activePolicyWrites.incrementAndGet()
            writeNonce.incrementAndGet()
            try {
                onWriteInProgressHook?.invoke()
                val next = db.withTransaction {
                    val current = getSkillConfig()
                    val transformed = transform(current)
                    db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = json.encodeToString(transformed)))
                    transformed
                }
                _lastPolicyChangeSeq.value = MonotonicSequenceClock.next()
                _policyRevision.update { it + 1L }
                next
            } finally {
                writeNonce.incrementAndGet()
                activePolicyWrites.decrementAndGet()
            }
        }
        _permissionChanges.emit(PermissionChangeEvent.GlobalConfigUpdated)
        return updated
    }

    /**
     * Authoritative fail-closed decoder for [resolveLiveAuthorization]:
     * - Returns null if config row is missing (`entity == null`), empty, partial (missing ANY
     *   required capability key), contains unknown keys, contains null/wrong-type values, or is
     *   unreadable/corrupt JSON.
     */
    private fun decodeStrictSkillConfig(entity: SkillConfigEntity?): SkillConfig? {
        entity ?: return null
        val parsed = runCatching { json.parseToJsonElement(entity.configJson) as? JsonObject }.getOrNull()
            ?: return null
        if (parsed.keys.any { it !in ALLOWED_SKILL_CONFIG_KEYS }) return null
        if (REQUIRED_CAPABILITY_KEYS.any { it !in parsed.keys }) return null

        fun strictBoolean(key: String): Boolean? {
            val prim = parsed[key] as? JsonPrimitive ?: return null
            if (prim.isString) return null
            return prim.booleanOrNull
        }

        fun strictOptionalBoolean(key: String, default: Boolean): Boolean? {
            val elem = parsed[key] ?: return default
            val prim = elem as? JsonPrimitive ?: return null
            if (prim.isString) return null
            return prim.booleanOrNull
        }

        fun strictOptionalIdle(): Int? {
            val elem = parsed["idleGraceSeconds"] ?: return 45
            val prim = elem as? JsonPrimitive ?: return null
            if (prim.isString) return null
            val v = prim.intOrNull ?: return null
            return if (v in 1..600) v else null
        }

        return SkillConfig(
            flashlightEnabled = strictBoolean("flashlightEnabled") ?: return null,
            mobileDataEnabled = strictBoolean("mobileDataEnabled") ?: return null,
            statusAndLocationEnabled = strictBoolean("statusAndLocationEnabled") ?: return null,
            callingAndNavigationEnabled = strictBoolean("callingAndNavigationEnabled") ?: return null,
            messagingEnabled = strictBoolean("messagingEnabled") ?: return null,
            emergencyAccessEnabled = strictBoolean("emergencyAccessEnabled") ?: return null,
            idleGraceSeconds = strictOptionalIdle() ?: return null,
            useMockPlannerUntilModelImported = strictOptionalBoolean("useMockPlannerUntilModelImported", true)
                ?: return null,
            darkThemeEnabled = strictOptionalBoolean("darkThemeEnabled", false) ?: return null
        )
    }

    private companion object {
        val REQUIRED_CAPABILITY_KEYS = setOf(
            "flashlightEnabled",
            "mobileDataEnabled",
            "statusAndLocationEnabled",
            "callingAndNavigationEnabled",
            "messagingEnabled",
            "emergencyAccessEnabled"
        )
        val ALLOWED_SKILL_CONFIG_KEYS = REQUIRED_CAPABILITY_KEYS + setOf(
            "idleGraceSeconds",
            "useMockPlannerUntilModelImported",
            "darkThemeEnabled"
        )
    }

    private fun decodeSkillConfigFailClosed(entity: SkillConfigEntity?): SkillConfig {
        decodeStrictSkillConfig(entity)?.let { return it }
        val parsed = entity?.configJson?.let { raw ->
            runCatching { json.parseToJsonElement(raw) as? JsonObject }.getOrNull()
        }
        val safeDarkTheme = (parsed?.get("darkThemeEnabled") as? JsonPrimitive)
            ?.takeIf { !it.isString }
            ?.booleanOrNull
            ?: false
        val safeUseMock = (parsed?.get("useMockPlannerUntilModelImported") as? JsonPrimitive)
            ?.takeIf { !it.isString }
            ?.booleanOrNull
            ?: true
        val safeIdle = (parsed?.get("idleGraceSeconds") as? JsonPrimitive)
            ?.takeIf { !it.isString }
            ?.intOrNull
            ?.takeIf { it in 1..600 }
            ?: 45
        return SkillConfig(
            flashlightEnabled = false,
            mobileDataEnabled = false,
            statusAndLocationEnabled = false,
            callingAndNavigationEnabled = false,
            messagingEnabled = false,
            emergencyAccessEnabled = false,
            idleGraceSeconds = safeIdle,
            useMockPlannerUntilModelImported = safeUseMock,
            darkThemeEnabled = safeDarkTheme
        )
    }

    private fun toDomain(entity: TrustedContactEntity): TrustedContact {
        var integrityError = false
        var keyInvalidated = false
        var badTag = false
        val capabilities = runCatching {
            json.decodeFromString<List<ContactCapability>>(entity.capabilitiesJson).toSet()
        }.getOrElse {
            integrityError = true
            emptySet()
        }
        val name = runCatching { cipher.decrypt(entity.displayNameEnc) }.getOrElse { err ->
            integrityError = true
            if (err is android.security.keystore.KeyPermanentlyInvalidatedException) keyInvalidated = true
            if (err is javax.crypto.AEADBadTagException) badTag = true
            "Contact"
        }
        val addr = runCatching { cipher.decrypt(entity.phoneOrEmailEnc) }.getOrElse { err ->
            integrityError = true
            if (err is android.security.keystore.KeyPermanentlyInvalidatedException) keyInvalidated = true
            if (err is javax.crypto.AEADBadTagException) badTag = true
            ""
        }
        val note = if (entity.permissionNoteEnc.isNotEmpty()) {
            runCatching { cipher.decrypt(entity.permissionNoteEnc) }.getOrElse { err ->
                integrityError = true
                if (err is android.security.keystore.KeyPermanentlyInvalidatedException) keyInvalidated = true
                if (err is javax.crypto.AEADBadTagException) badTag = true
                ""
            }
        } else ""
        if (integrityError) {
            val detail = when {
                keyInvalidated -> "Keystore encryption key was permanently invalidated; affected contacts were disabled fail-closed."
                badTag -> "Contact ciphertext failed AES-GCM authentication; affected contacts were disabled fail-closed."
                else -> "Corrupt contact vault record detected; affected contacts were disabled fail-closed."
            }
            _cipherIntegrityWarning.value = detail
            runCatching { android.util.Log.e("AEGIRA_VAULT", detail) }
        }
        return TrustedContact(
            id = entity.id,
            contactLookupKey = entity.contactLookupKey,
            displayName = name,
            phoneOrEmail = addr,
            hasCodeWord = !entity.codeWordHash.isNullOrEmpty(),
            permissionNote = note,
            capabilities = if (integrityError) emptySet() else capabilities,
            allowSmsFallback = if (integrityError) false else entity.allowSmsFallback,
            needsPermissionReview = entity.needsPermissionReview || integrityError,
            enabled = entity.enabled && !integrityError
        )
    }
}

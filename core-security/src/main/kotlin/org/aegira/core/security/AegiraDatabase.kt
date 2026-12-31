package org.aegira.core.security

import android.content.Context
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
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.aegira.core.model.ActionType
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AegiraError
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.IconAnchor
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TriggerSourceType
import org.aegira.core.model.TrustedContact

@Entity(tableName = "trusted_contacts")
data class TrustedContactEntity(
    @PrimaryKey val id: String,
    val contactLookupKey: String = "",
    val displayNameEnc: String,
    val phoneOrEmailEnc: String,
    val codeWordHash: String?,
    val permissionNoteEnc: String = "",
    val allowedActionsJson: String,
    val canRequestEmergencyUnlock: Boolean,
    val enabled: Boolean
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
    version = 3,
    exportSchema = false
)
abstract class AegiraDatabase : RoomDatabase() {
    abstract fun trustedContacts(): TrustedContactDao
    abstract fun iconAnchors(): IconAnchorDao
    abstract fun activityLog(): ActivityLogDao
    abstract fun skillConfig(): SkillConfigDao

    companion object {
        @Volatile
        private var instance: AegiraDatabase? = null

        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE trusted_contacts ADD COLUMN permissionNoteEnc TEXT NOT NULL DEFAULT ''")
            }
        }

        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE trusted_contacts ADD COLUMN contactLookupKey TEXT NOT NULL DEFAULT ''")
                // Remove legacy manual/unlinked test contacts so all Trusted People come strictly from Contacts.
                db.execSQL("DELETE FROM trusted_contacts WHERE contactLookupKey = ''")
            }
        }

        fun getInstance(context: Context): AegiraDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    AegiraDatabase::class.java,
                    "aegira_offline_vault.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3)
                    .fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { instance = it }
            }
    }
}

class AegiraVaultRepository(
    private val db: AegiraDatabase,
    private val cipher: KeystoreCipher = KeystoreCipher()
) {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    fun observeContacts(): Flow<List<TrustedContact>> =
        db.trustedContacts().observeAll().map { list -> list.map(::toDomain) }

    suspend fun getEnabledContactsWithHashes(): List<Pair<TrustedContact, String?>> =
        db.trustedContacts().getAllEnabled().map { entity -> toDomain(entity) to entity.codeWordHash }

    suspend fun saveContact(
        contact: TrustedContact,
        plainCodeWord: String?,
        keepExistingCodeWordIfBlank: Boolean = false
    ) {
        val trimmedCode = plainCodeWord?.trim().orEmpty()
        val codeHash = when {
            trimmedCode.isNotEmpty() -> Sha256Verifier.hashString(trimmedCode.lowercase())
            keepExistingCodeWordIfBlank -> {
                db.trustedContacts().getAllEnabled().firstOrNull { it.id == contact.id }?.codeWordHash
                    ?: runCatching {
                        getEnabledContactsWithHashes().firstOrNull { it.first.id == contact.id }?.second
                    }.getOrNull()
            }
            else -> null
        }
        val entity = TrustedContactEntity(
            id = contact.id,
            contactLookupKey = contact.contactLookupKey,
            displayNameEnc = cipher.encrypt(contact.displayName),
            phoneOrEmailEnc = cipher.encrypt(contact.phoneOrEmail),
            codeWordHash = codeHash,
            permissionNoteEnc = cipher.encrypt(contact.permissionNote.trim()),
            allowedActionsJson = json.encodeToString(contact.allowedActions.toList()),
            canRequestEmergencyUnlock = contact.canRequestEmergencyUnlock,
            enabled = contact.enabled
        )
        db.trustedContacts().upsert(entity)
    }

    suspend fun deleteContact(id: String) = db.trustedContacts().deleteById(id)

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
            entity?.let { json.decodeFromString<SkillConfig>(it.configJson) } ?: SkillConfig()
        }

    suspend fun getSkillConfig(): SkillConfig =
        db.skillConfig().get()?.let { json.decodeFromString<SkillConfig>(it.configJson) } ?: SkillConfig()

    suspend fun saveSkillConfig(config: SkillConfig) {
        db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = json.encodeToString(config)))
    }

    private fun toDomain(entity: TrustedContactEntity): TrustedContact {
        val actions = runCatching {
            json.decodeFromString<List<ActionType>>(entity.allowedActionsJson).toSet()
        }.getOrDefault(emptySet())
        val name = runCatching { cipher.decrypt(entity.displayNameEnc) }.getOrDefault("Contact")
        val addr = runCatching { cipher.decrypt(entity.phoneOrEmailEnc) }.getOrDefault("")
        val note = if (entity.permissionNoteEnc.isNotEmpty()) {
            runCatching { cipher.decrypt(entity.permissionNoteEnc) }.getOrDefault("")
        } else ""
        return TrustedContact(
            id = entity.id,
            contactLookupKey = entity.contactLookupKey,
            displayName = name,
            phoneOrEmail = addr,
            hasCodeWord = !entity.codeWordHash.isNullOrEmpty(),
            permissionNote = note,
            allowedActions = actions,
            canRequestEmergencyUnlock = entity.canRequestEmergencyUnlock,
            enabled = entity.enabled
        )
    }
}

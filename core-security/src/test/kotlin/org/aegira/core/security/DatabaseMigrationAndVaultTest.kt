package org.aegira.core.security

import android.content.Context
import android.util.Base64
import androidx.room.Room
import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.driver.AndroidSQLiteDriver
import androidx.sqlite.execSQL
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.PermissionPolicy
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TrustedContact
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * Real JVM-hosted Android SQLite cipher using javax.crypto AES-256-GCM
 * (used only because Robolectric omits the AndroidKeyStore JCE provider).
 */
private class JvmAesGcmCipher : KeystoreCipher("test_alias") {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val rng = SecureRandom()

    override fun encrypt(plainText: String): String {
        if (plainText.isEmpty()) return ""
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        val ct = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(iv + ct, Base64.NO_WRAP)
    }

    override fun decrypt(encoded: String): String {
        if (encoded.isEmpty()) return ""
        val raw = Base64.decode(encoded, Base64.NO_WRAP)
        val iv = raw.copyOfRange(0, 12)
        val ct = raw.copyOfRange(12, raw.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }
}

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35])
class DatabaseMigrationAndVaultTest {

    private val migrationDbFile: File = File.createTempFile("aegira_migration_", ".db").apply {
        delete()
    }

    @get:Rule
    val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        migrationDbFile,
        AndroidSQLiteDriver(),
        AegiraDatabase::class
    )

    private val openedDbs = mutableListOf<AegiraDatabase>()
    private val extraDbFiles = mutableListOf<File>()

    @After
    fun tearDown() {
        openedDbs.forEach { runCatching { it.close() } }
        migrationDbFile.delete()
        extraDbFiles.forEach { runCatching { it.delete() } }
    }

    @Test
    fun migrateV3ToV5ClearsLegacyPermissionsPreservesSecretsAndSetsReviewFlag() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val cipher = JvmAesGcmCipher()
        val encName = cipher.encrypt("Mother")
        val encPhone = cipher.encrypt("+919876543210")
        val encNote = cipher.encrypt("no location")
        val codeHash = Sha256Verifier.hashString("lotus")

        helper.createDatabase(3).use { conn ->
            conn.execSQL(
                """
                INSERT INTO trusted_contacts (
                    id, contactLookupKey, displayNameEnc, phoneOrEmailEnc,
                    codeWordHash, permissionNoteEnc, allowedActionsJson,
                    canRequestEmergencyUnlock, enabled
                ) VALUES (
                    'c-mom', 'lookup-mom', '$encName', '$encPhone',
                    '$codeHash', '$encNote',
                    '["SHARE_LOCATION_TO_REQUESTER","CALL_CONTACT","REQUEST_EMERGENCY_UNLOCK"]',
                    1, 1
                )
                """.trimIndent()
            )
        }

        val migrated = helper.runMigrationsAndValidate(5, AegiraDatabase.ALL_MIGRATIONS.toList())
        migrated.use { conn ->
            val columnNames = mutableSetOf<String>()
            conn.prepare("PRAGMA table_info(`trusted_contacts`)").use { stmt ->
                while (stmt.step()) {
                    columnNames += stmt.getText(1)
                }
            }
            assertFalse(columnNames.contains("allowedActionsJson"))
            assertFalse(columnNames.contains("canRequestEmergencyUnlock"))
            assertTrue(columnNames.contains("capabilitiesJson"))
            assertTrue(columnNames.contains("allowSmsFallback"))
            assertTrue(columnNames.contains("needsPermissionReview"))

            conn.prepare(
                """
                SELECT contactLookupKey, displayNameEnc, phoneOrEmailEnc, codeWordHash,
                       permissionNoteEnc, capabilitiesJson, allowSmsFallback,
                       needsPermissionReview, enabled
                FROM trusted_contacts WHERE id = 'c-mom'
                """.trimIndent()
            ).use { stmt ->
                assertTrue(stmt.step())
                assertEquals("lookup-mom", stmt.getText(0))
                assertEquals(encName, stmt.getText(1))
                assertEquals(encPhone, stmt.getText(2))
                assertEquals(codeHash, stmt.getText(3))
                assertEquals(encNote, stmt.getText(4))
                assertEquals("[]", stmt.getText(5))
                assertEquals(0, stmt.getInt(6))
                assertEquals(1, stmt.getInt(7))
                assertEquals(1, stmt.getInt(8))
            }
        }

        val roomDb = Room.databaseBuilder(context, AegiraDatabase::class.java, migrationDbFile.absolutePath)
            .addMigrations(*AegiraDatabase.ALL_MIGRATIONS)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val repo = AegiraVaultRepository(roomDb, cipher)
        val contacts = runBlocking { repo.getEnabledContactsWithHashes() }
        assertEquals(1, contacts.size)
        val (domain, storedHash) = contacts.first()
        assertTrue(domain.capabilities.isEmpty())
        assertFalse(domain.allowSmsFallback)
        assertTrue(domain.needsPermissionReview)
        assertEquals("Mother", domain.displayName)
        assertEquals("+919876543210", domain.phoneOrEmail)
        assertEquals("no location", domain.permissionNote)
        assertEquals(codeHash, storedHash)
    }

    @Test
    fun migrateV4ToV5PreservesCapabilitiesSecretsAndDefaultsSmsFallbackToDenied() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val cipher = JvmAesGcmCipher()
        val encName = cipher.encrypt("Father")
        val encPhone = cipher.encrypt("+919800011122")
        val encNote = cipher.encrypt("emergency contact")
        val codeHash = Sha256Verifier.hashString("banyan")

        helper.createDatabase(4).use { conn ->
            conn.execSQL(
                """
                INSERT INTO trusted_contacts (
                    id, contactLookupKey, displayNameEnc, phoneOrEmailEnc,
                    codeWordHash, permissionNoteEnc, capabilitiesJson,
                    needsPermissionReview, enabled
                ) VALUES (
                    'c-v4', 'lookup-dad', '$encName', '$encPhone',
                    '$codeHash', '$encNote',
                    '["TOGGLE_FLASHLIGHT","SEND_MESSAGES"]',
                    0, 1
                )
                """.trimIndent()
            )
            conn.execSQL(
                """
                INSERT INTO skill_config (id, configJson) VALUES (1, '{"flashlightEnabled":true,"messagingEnabled":true}')
                """.trimIndent()
            )
        }

        helper.runMigrationsAndValidate(5, AegiraDatabase.ALL_MIGRATIONS.toList()).use { conn ->
            conn.prepare(
                """
                SELECT contactLookupKey, displayNameEnc, phoneOrEmailEnc, codeWordHash,
                       permissionNoteEnc, capabilitiesJson, allowSmsFallback, needsPermissionReview, enabled
                FROM trusted_contacts WHERE id = 'c-v4'
                """.trimIndent()
            ).use { stmt ->
                assertTrue(stmt.step())
                assertEquals("lookup-dad", stmt.getText(0))
                assertEquals(encName, stmt.getText(1))
                assertEquals(encPhone, stmt.getText(2))
                assertEquals(codeHash, stmt.getText(3))
                assertEquals(encNote, stmt.getText(4))
                assertEquals("[\"TOGGLE_FLASHLIGHT\",\"SEND_MESSAGES\"]", stmt.getText(5))
                assertEquals(0, stmt.getInt(6))
                assertEquals(0, stmt.getInt(7))
                assertEquals(1, stmt.getInt(8))
            }
        }

        val roomDb = Room.databaseBuilder(context, AegiraDatabase::class.java, migrationDbFile.absolutePath)
            .addMigrations(*AegiraDatabase.ALL_MIGRATIONS)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val repo = AegiraVaultRepository(roomDb, cipher)
        val live = runBlocking {
            repo.resolveLiveAuthorization(
                contactId = "c-v4",
                isDeviceLocked = false,
                expectedCodeWordHash = codeHash
            )
        }
        assertNotNull(live)
        assertFalse(live!!.contact.allowSmsFallback)
        assertTrue(live.authorization.automatedReplyAuthorized)
        assertFalse(live.authorization.smsFallbackAuthorized)
        assertEquals("Father", live.contact.displayName)
        assertEquals("+919800011122", live.contact.phoneOrEmail)
    }

    @Test
    fun migrateV1ThroughV5PathValidatesCompleteSchema() {
        val cipher = JvmAesGcmCipher()
        val encName = cipher.encrypt("Dad")
        val encPhone = cipher.encrypt("+919999911111")
        val codeHash = Sha256Verifier.hashString("cedar")

        // Uses reconstructed 1.json baseline; MIGRATION_2_3 removes rows lacking contactLookupKey.
        helper.createDatabase(1).use { conn ->
            conn.execSQL(
                """
                INSERT INTO trusted_contacts (
                    id, displayNameEnc, phoneOrEmailEnc, codeWordHash,
                    allowedActionsJson, canRequestEmergencyUnlock, enabled
                ) VALUES (
                    'c-v1', '$encName', '$encPhone', '$codeHash',
                    '["TOGGLE_FLASHLIGHT","SHARE_LOCATION_TO_REQUESTER"]', 1, 1
                )
                """.trimIndent()
            )
            conn.execSQL(
                """
                INSERT INTO icon_anchors (
                    id, screenFingerprint, role, label, xPct, yPct, wPct, hPct, verifiedByUser
                ) VALUES ('a1', 'qs', 'MOBILE_DATA_TILE', 'Mobile Data', 0.3, 0.3, 0.2, 0.1, 1)
                """.trimIndent()
            )
            conn.execSQL(
                """
                INSERT INTO activity_log (
                    id, timestampEpochMs, sourceType, contactLabel, planSummary,
                    stepsCompleted, totalSteps, outcome, errorJson
                ) VALUES ('log-1', 1000, 'NOTIFICATION_SMS', 'Dad', 'Toggle flashlight', 1, 1, 'SUCCEEDED', NULL)
                """.trimIndent()
            )
        }
        helper.runMigrationsAndValidate(5, AegiraDatabase.ALL_MIGRATIONS.toList()).use { conn ->
            conn.prepare("SELECT COUNT(*) FROM trusted_contacts").use { stmt ->
                assertTrue(stmt.step())
                // MIGRATION_2_3 intentionally deletes legacy unlinked rows where contactLookupKey = ''
                assertEquals(0, stmt.getInt(0))
            }
            conn.prepare("SELECT COUNT(*) FROM icon_anchors WHERE id = 'a1'").use { stmt ->
                assertTrue(stmt.step())
                assertEquals(1, stmt.getInt(0))
            }
            conn.prepare("SELECT planSummary FROM activity_log WHERE id = 'log-1'").use { stmt ->
                assertTrue(stmt.step())
                assertEquals("Toggle flashlight", stmt.getText(0))
            }
        }
    }

    @Test
    fun migrateV2ThroughV5PathValidatesCompleteSchema() {
        val cipher = JvmAesGcmCipher()
        val encName = cipher.encrypt("Dad")
        val encPhone = cipher.encrypt("+919999911111")
        val codeHash = Sha256Verifier.hashString("cedar")

        // Uses reconstructed 2.json baseline; MIGRATION_2_3 drops legacy contacts without lookup keys.
        helper.createDatabase(2).use { conn ->
            conn.execSQL(
                """
                INSERT INTO trusted_contacts (
                    id, displayNameEnc, phoneOrEmailEnc, codeWordHash,
                    permissionNoteEnc, allowedActionsJson, canRequestEmergencyUnlock, enabled
                ) VALUES (
                    'c-v2', '$encName', '$encPhone', '$codeHash',
                    '', '["SHARE_LOCATION_TO_REQUESTER"]', 1, 1
                )
                """.trimIndent()
            )
            conn.execSQL(
                """
                INSERT INTO skill_config (id, configJson) VALUES (1, '{"flashlightEnabled":false}')
                """.trimIndent()
            )
            conn.execSQL(
                """
                INSERT INTO activity_log (
                    id, timestampEpochMs, sourceType, contactLabel, planSummary,
                    stepsCompleted, totalSteps, outcome, errorJson
                ) VALUES ('log-2', 2000, 'NOTIFICATION_SMS', 'Dad', 'Status snapshot', 1, 1, 'SUCCEEDED', NULL)
                """.trimIndent()
            )
        }
        helper.runMigrationsAndValidate(5, AegiraDatabase.ALL_MIGRATIONS.toList()).use { conn ->
            conn.prepare("SELECT COUNT(*) FROM trusted_contacts").use { stmt ->
                assertTrue(stmt.step())
                assertEquals(0, stmt.getInt(0))
            }
            conn.prepare("SELECT configJson FROM skill_config WHERE id = 1").use { stmt ->
                assertTrue(stmt.step())
                assertEquals("{\"flashlightEnabled\":false}", stmt.getText(0))
            }
            conn.prepare("SELECT planSummary FROM activity_log WHERE id = 'log-2'").use { stmt ->
                assertTrue(stmt.step())
                assertEquals("Status snapshot", stmt.getText(0))
            }
        }
    }

    @Test
    fun migrationFailureDowngradeAndCipherErrorsFailClosed() {
        val context = ApplicationProvider.getApplicationContext<Context>()

        // Corrupt v3 table missing required columns so MIGRATION_3_4 fails transactionally
        helper.createDatabase(3).use { conn ->
            conn.execSQL("DROP TABLE trusted_contacts")
            conn.execSQL("CREATE TABLE trusted_contacts (id TEXT PRIMARY KEY)")
        }
        try {
            helper.runMigrationsAndValidate(5, AegiraDatabase.ALL_MIGRATIONS.toList()).close()
            fail("Corrupt migration must fail closed")
        } catch (_: Throwable) {
            // Expected fail-closed behavior
        }

        // Downgrade path (7 -> 6) with no destructive fallback must throw rather than drop tables
        val v7DbName = "test_downgrade_fail_closed.db"
        extraDbFiles += context.getDatabasePath(v7DbName)
        val v7Db = Room.databaseBuilder(context, AegiraDatabase::class.java, v7DbName)
            .addMigrations(*AegiraDatabase.ALL_MIGRATIONS)
            .allowMainThreadQueries()
            .build()
        val sqliteDb = v7Db.openHelper.writableDatabase
        sqliteDb.execSQL("PRAGMA user_version = 7")
        v7Db.close()

        val downgradedDb = Room.databaseBuilder(context, AegiraDatabase::class.java, v7DbName)
            .addMigrations(*AegiraDatabase.ALL_MIGRATIONS)
            .allowMainThreadQueries()
            .build()
        try {
            downgradedDb.openHelper.writableDatabase
            fail("Downgrade without migration must fail closed instead of dropping tables")
        } catch (_: IllegalStateException) {
            // Expected fail-closed behavior
        } finally {
            runCatching { downgradedDb.close() }
        }

        // Corrupt capabilitiesJson, corrupt SkillConfig, and cipher decryption failures must ALL fail closed
        val cipher = JvmAesGcmCipher()
        val memDb = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        runBlocking {
            memDb.trustedContacts().upsert(
                TrustedContactEntity(
                    id = "corrupt-1",
                    contactLookupKey = "k1",
                    displayNameEnc = cipher.encrypt("Corrupt"),
                    phoneOrEmailEnc = cipher.encrypt("+15550001234"),
                    codeWordHash = null,
                    permissionNoteEnc = "",
                    capabilitiesJson = "{NOT_VALID_JSON",
                    allowSmsFallback = true,
                    needsPermissionReview = false,
                    enabled = true
                )
            )
            memDb.trustedContacts().upsert(
                TrustedContactEntity(
                    id = "corrupt-cipher",
                    contactLookupKey = "k2",
                    displayNameEnc = "NOT_VALID_AES_GCM_PAYLOAD",
                    phoneOrEmailEnc = cipher.encrypt("+15550009999"),
                    codeWordHash = null,
                    permissionNoteEnc = "",
                    capabilitiesJson = "[\"TOGGLE_FLASHLIGHT\",\"SEND_MESSAGES\"]",
                    allowSmsFallback = true,
                    needsPermissionReview = false,
                    enabled = true
                )
            )
            memDb.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = "{BROKEN_CONFIG"))
            val repo = AegiraVaultRepository(memDb, cipher)
            val contacts = repo.getEnabledContactsWithHashes().associate { it.first.id to it.first }
            assertEquals(2, contacts.size)

            val corruptJsonContact = contacts["corrupt-1"]!!
            assertTrue(corruptJsonContact.capabilities.isEmpty())
            assertFalse(corruptJsonContact.allowSmsFallback)
            assertFalse(corruptJsonContact.enabled)
            assertTrue(corruptJsonContact.needsPermissionReview)
            assertNull(repo.resolveLiveAuthorization("corrupt-1", isDeviceLocked = false))

            val corruptCipherContact = contacts["corrupt-cipher"]!!
            assertTrue(corruptCipherContact.capabilities.isEmpty())
            assertFalse(corruptCipherContact.allowSmsFallback)
            assertFalse(corruptCipherContact.enabled)
            assertTrue(corruptCipherContact.needsPermissionReview)
            assertNull(repo.resolveLiveAuthorization("corrupt-cipher", isDeviceLocked = false))

            val cfg = repo.getSkillConfig()
            assertTrue(cfg.enabledCapabilities().isEmpty())
        }
    }

    @Test
    fun saveContactPreservesCodeWordHashForDisabledContact() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val cipher = JvmAesGcmCipher()
        val repo = AegiraVaultRepository(db, cipher)

        val disabledContact = TrustedContact(
            id = "c-disabled",
            contactLookupKey = "k-disabled",
            displayName = "Aunt",
            phoneOrEmail = "+919111122222",
            hasCodeWord = true,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT),
            allowSmsFallback = false,
            enabled = false
        )
        repo.saveContact(disabledContact, plainCodeWord = "Lotus", keepExistingCodeWordIfBlank = false)
        val initialHash = db.trustedContacts().getById("c-disabled")?.codeWordHash
        assertNotNull(initialHash)
        assertEquals(Sha256Verifier.hashString("lotus"), initialHash)

        // Saving disabled contact again with blank codeword & keepExistingCodeWordIfBlank=true MUST keep hash
        repo.saveContact(
            disabledContact.copy(capabilities = setOf(ContactCapability.READ_PHONE_STATUS)),
            plainCodeWord = "",
            keepExistingCodeWordIfBlank = true
        )
        val preserved = db.trustedContacts().getById("c-disabled")
        assertNotNull(preserved)
        assertEquals(initialHash, preserved?.codeWordHash)
        assertFalse(preserved!!.enabled)
        assertFalse(preserved.allowSmsFallback)
        assertEquals("Aunt", cipher.decrypt(preserved.displayNameEnc))
        assertEquals("+919111122222", cipher.decrypt(preserved.phoneOrEmailEnc))

        // Saving with keepExistingCodeWordIfBlank=false and blank codeword intentionally clears hash
        repo.saveContact(disabledContact, plainCodeWord = "", keepExistingCodeWordIfBlank = false)
        assertNull(db.trustedContacts().getById("c-disabled")?.codeWordHash)
    }

    @Test
    fun resolveLiveAuthorizationEnforcesRevocationPolicyRevisionAndNullToNonNullCodeWord() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val repo = AegiraVaultRepository(db, JvmAesGcmCipher())

        // Start with contact that has NO codeword (expectedCodeWordHash == null)
        val contact = TrustedContact(
            id = "c-live",
            contactLookupKey = "k-live",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.SEND_MESSAGES,
                ContactCapability.EMERGENCY_ACCESS
            ),
            enabled = true
        )
        val revBefore = repo.policyRevision.value
        repo.saveContact(contact, plainCodeWord = null)
        repo.saveSkillConfig(
            SkillConfig(flashlightEnabled = true, messagingEnabled = true, emergencyAccessEnabled = true)
        )
        val revAfter = repo.policyRevision.value
        assertTrue(revAfter > revBefore)

        val liveNoCode = repo.resolveLiveAuthorization(
            contactId = "c-live",
            isDeviceLocked = false,
            expectedCodeWordHash = null,
            expectedPolicyRevision = revAfter
        )
        assertNotNull(liveNoCode)
        assertTrue(liveNoCode!!.authorization.automatedReplyAuthorized)
        assertFalse(liveNoCode.authorization.smsFallbackAuthorized)

        // Transitioning codeword from null -> non-null MUST invalidate stale null-codeword snapshot
        repo.saveContact(contact.copy(hasCodeWord = true), plainCodeWord = "sunflower")
        assertNull(
            repo.resolveLiveAuthorization(
                contactId = "c-live",
                isDeviceLocked = false,
                expectedCodeWordHash = null
            )
        )
        assertNull(
            repo.resolveLiveAuthorization(
                contactId = "c-live",
                isDeviceLocked = false,
                expectedCodeWordHash = null,
                expectedPolicyRevision = revAfter
            )
        )

        val hash = Sha256Verifier.hashString("sunflower")
        assertNotNull(
            repo.resolveLiveAuthorization(
                contactId = "c-live",
                isDeviceLocked = true,
                emergencyCodeWordVerified = true,
                expectedCodeWordHash = hash
            )
        )

        // Rotating code word immediately invalidates stale authorization snapshot
        repo.saveContact(contact.copy(hasCodeWord = true), plainCodeWord = "orchid")
        assertNull(
            repo.resolveLiveAuthorization(
                contactId = "c-live",
                isDeviceLocked = true,
                emergencyCodeWordVerified = true,
                expectedCodeWordHash = hash
            )
        )

        // Disabling contact revokes live authorization immediately
        val orchidHash = Sha256Verifier.hashString("orchid")
        repo.saveContact(
            contact.copy(hasCodeWord = true, enabled = false),
            plainCodeWord = null,
            keepExistingCodeWordIfBlank = true
        )
        assertNull(
            repo.resolveLiveAuthorization(
                contactId = "c-live",
                isDeviceLocked = false,
                expectedCodeWordHash = orchidHash
            )
        )
    }

    @Test
    fun concurrentUpdateSkillConfigAndGateSnapshotAreAtomicAndDeliverAllEvents() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val repo = AegiraVaultRepository(db, JvmAesGcmCipher())

        val collected = mutableListOf<PermissionChangeEvent>()
        val collectorJob = launch {
            repo.permissionChanges.take(3).toList(collected)
        }
        // Yield once on dispatcher so SharedFlow subscriber is attached before updates
        kotlinx.coroutines.yield()

        repo.saveSkillConfig(SkillConfig(flashlightEnabled = false, messagingEnabled = false, emergencyAccessEnabled = false))
        val revStart = repo.policyRevision.value
        val j1 = async(Dispatchers.Default) {
            repo.updateSkillConfig { it.copy(messagingEnabled = true) }
        }
        val j2 = async(Dispatchers.Default) {
            repo.updateSkillConfig { it.copy(emergencyAccessEnabled = true) }
        }
        awaitAll(j1, j2)
        collectorJob.join()

        val finalCfg = repo.getSkillConfig()
        assertTrue(finalCfg.messagingEnabled)
        assertTrue(finalCfg.emergencyAccessEnabled)
        assertEquals(revStart + 2L, repo.policyRevision.value)
        assertEquals(3, collected.size)
        assertTrue(collected.all { it is PermissionChangeEvent.GlobalConfigUpdated })

        val snap = repo.loadGateSnapshot()
        assertEquals(repo.policyRevision.value, snap.policyRevision)
        assertTrue(snap.config.messagingEnabled)
        assertTrue(snap.config.emergencyAccessEnabled)
    }

    @Test
    fun resolveLiveAuthorizationFailsClosedOnInFlightAndMidLookupPolicyChanges() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val cipher = JvmAesGcmCipher()

        val contact = TrustedContact(
            id = "c-race",
            contactLookupKey = "k-race",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(
                ContactCapability.TOGGLE_FLASHLIGHT,
                ContactCapability.SEND_MESSAGES,
                ContactCapability.SHARE_LOCATION
            ),
            enabled = true
        )

        // Part A: In-flight write (activePolicyWrites > 0) forces resolveLiveAuthorization to fail closed (null)
        val writeEntered = kotlinx.coroutines.CompletableDeferred<Unit>()
        val allowWriteFinish = kotlinx.coroutines.CompletableDeferred<Unit>()
        var armWriteHook = false
        val repoA = AegiraVaultRepository(
            db = db,
            cipher = cipher,
            onWriteInProgressHook = {
                if (armWriteHook) {
                    writeEntered.complete(Unit)
                    allowWriteFinish.await()
                }
            }
        )
        repoA.saveContact(contact, plainCodeWord = null)
        repoA.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))

        // Baseline valid lookup succeeds
        val baselineRev = repoA.policyRevision.value
        assertNotNull(
            repoA.resolveLiveAuthorization(
                contactId = contact.id,
                isDeviceLocked = false,
                expectedPolicyRevision = baselineRev
            )
        )

        armWriteHook = true
        val concurrentRevoke = async(Dispatchers.Default) {
            repoA.saveContact(contact.copy(enabled = false), plainCodeWord = null)
        }
        kotlinx.coroutines.withTimeout(5_000L) { writeEntered.await() }
        // Lookup overlaps active mutation -> must return null even with expectedPolicyRevision = null
        assertNull(repoA.resolveLiveAuthorization(contactId = contact.id, isDeviceLocked = false, expectedPolicyRevision = null))
        allowWriteFinish.complete(Unit)
        concurrentRevoke.await()
        armWriteHook = false
        assertNull(repoA.resolveLiveAuthorization(contactId = contact.id, isDeviceLocked = false, expectedPolicyRevision = null))

        // Part B: Policy mutation finishing AFTER transaction read and BEFORE final validation fails closed (null)
        suspend fun verifyPostReadMutationFailsClosed(
            caseLabel: String,
            setupAction: suspend (AegiraVaultRepository) -> Unit,
            midLookupMutation: suspend (AegiraVaultRepository) -> Unit
        ) {
            val postReadEntered = kotlinx.coroutines.CompletableDeferred<Unit>()
            val allowPostReadFinish = kotlinx.coroutines.CompletableDeferred<Unit>()
            var armed = false
            lateinit var repoB: AegiraVaultRepository
            repoB = AegiraVaultRepository(
                db = db,
                cipher = cipher,
                onLiveAuthPostTransactionHook = {
                    if (armed) {
                        postReadEntered.complete(Unit)
                        allowPostReadFinish.await()
                    }
                }
            )
            setupAction(repoB)
            armed = true
            val lookupDeferred = async(Dispatchers.Default) {
                // Intentionally pass expectedPolicyRevision = null to prove internal consistency does NOT depend on caller passing revision!
                repoB.resolveLiveAuthorization(contactId = contact.id, isDeviceLocked = false, expectedPolicyRevision = null)
            }
            kotlinx.coroutines.withTimeout(5_000L) { postReadEntered.await() }
            midLookupMutation(repoB)
            allowPostReadFinish.complete(Unit)
            val result = lookupDeferred.await()
            assertNull("Expected null fail-closed result for mid-lookup mutation: $caseLabel", result)
        }

        // 1. Revocation (contact disabled) during lookup
        verifyPostReadMutationFailsClosed(
            caseLabel = "contact disabled mid-lookup",
            setupAction = { r ->
                r.saveContact(contact, plainCodeWord = null)
                r.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))
            },
            midLookupMutation = { r ->
                r.saveContact(contact.copy(enabled = false), plainCodeWord = null)
            }
        )

        // 2. Contact deleted during lookup
        verifyPostReadMutationFailsClosed(
            caseLabel = "contact deleted mid-lookup",
            setupAction = { r ->
                r.saveContact(contact, plainCodeWord = null)
            },
            midLookupMutation = { r ->
                r.deleteContact(contact.id)
            }
        )

        // 3. Global policy change during lookup
        verifyPostReadMutationFailsClosed(
            caseLabel = "global policy updated mid-lookup",
            setupAction = { r ->
                r.saveContact(contact, plainCodeWord = null)
                r.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true, messagingEnabled = true))
            },
            midLookupMutation = { r ->
                r.updateSkillConfig { it.copy(statusAndLocationEnabled = false) }
            }
        )

        // 4. Contact capability downgrade during lookup
        verifyPostReadMutationFailsClosed(
            caseLabel = "contact capabilities reduced mid-lookup",
            setupAction = { r ->
                r.saveContact(contact, plainCodeWord = null)
            },
            midLookupMutation = { r ->
                r.saveContact(contact.copy(capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT)), plainCodeWord = null)
            }
        )

        // 5. Codeword added / rotated during lookup
        verifyPostReadMutationFailsClosed(
            caseLabel = "codeword added mid-lookup",
            setupAction = { r ->
                r.saveContact(contact, plainCodeWord = null)
            },
            midLookupMutation = { r ->
                r.saveContact(contact.copy(hasCodeWord = true), plainCodeWord = "iris")
            }
        )

        // 6. Expected policy revision mismatch -> null
        repoA.saveContact(contact, plainCodeWord = null)
        val currentRev = repoA.policyRevision.value
        assertNull(
            repoA.resolveLiveAuthorization(
                contactId = contact.id,
                isDeviceLocked = false,
                expectedPolicyRevision = currentRev - 1L
            )
        )

        // 7. Corrupt / empty / unrecognized SkillConfigEntity JSON fails closed in resolveLiveAuthorization even for an intact valid contact
        db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = "{CORRUPT_CONFIG_JSON"))
        assertNull(repoA.resolveLiveAuthorization(contactId = contact.id, isDeviceLocked = false, expectedPolicyRevision = null))
        assertTrue(repoA.getSkillConfig().enabledCapabilities().isEmpty())
        db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = "{}"))
        assertNull(repoA.resolveLiveAuthorization(contactId = contact.id, isDeviceLocked = false, expectedPolicyRevision = null))
        assertTrue(repoA.getSkillConfig().enabledCapabilities().isEmpty())
        db.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = """{"unknownKey":true}"""))
        assertNull(repoA.resolveLiveAuthorization(contactId = contact.id, isDeviceLocked = false, expectedPolicyRevision = null))
        assertTrue(repoA.getSkillConfig().enabledCapabilities().isEmpty())
    }

    @Test
    fun concurrentLiveAuthorizationLookupsAndPolicyUpdatesMaintainConsistentSnapshots() = runBlocking(Dispatchers.Default) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
            .allowMainThreadQueries()
            .build()
            .also { openedDbs += it }
        val repo = AegiraVaultRepository(db, JvmAesGcmCipher())
        val baseContact = TrustedContact(
            id = "c-hammer",
            contactLookupKey = "k-hammer",
            displayName = "Mom",
            phoneOrEmail = "+919876543210",
            hasCodeWord = false,
            capabilities = setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SHARE_LOCATION),
            enabled = true
        )
        repo.saveContact(baseContact, plainCodeWord = null)
        repo.saveSkillConfig(SkillConfig(flashlightEnabled = true, statusAndLocationEnabled = true))

        val stopHammer = java.util.concurrent.atomic.AtomicBoolean(false)
        val inconsistencies = java.util.concurrent.atomic.AtomicInteger(0)

        val readerJobs = (1..4).map {
            async {
                while (!stopHammer.get()) {
                    val live = repo.resolveLiveAuthorization("c-hammer", isDeviceLocked = false, expectedPolicyRevision = null)
                    if (live != null) {
                        val expectedIntersection = live.contact.capabilities.intersect(live.config.enabledCapabilities())
                        if (live.authorization.effectiveCapabilities != expectedIntersection) {
                            inconsistencies.incrementAndGet()
                        }
                    }
                    repo.loadGateSnapshot()
                    kotlinx.coroutines.yield()
                }
            }
        }

        val writerJob = async {
            repeat(25) { iter ->
                val enabledLoc = iter % 2 == 0
                repo.saveContact(
                    baseContact.copy(
                        capabilities = if (enabledLoc) {
                            setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SHARE_LOCATION)
                        } else {
                            setOf(ContactCapability.TOGGLE_FLASHLIGHT)
                        }
                    ),
                    plainCodeWord = null
                )
                repo.updateSkillConfig { it.copy(statusAndLocationEnabled = enabledLoc) }
            }
                // Final authoritative revocation: disable contact
                repo.saveContact(baseContact.copy(enabled = false), plainCodeWord = null)
                stopHammer.set(true)
            }

            writerJob.await()
            readerJobs.awaitAll()
            assertEquals(0, inconsistencies.get())
            // Stale snapshot or revoked contact cannot succeed after final revocation
            assertNull(repo.resolveLiveAuthorization("c-hammer", isDeviceLocked = false, expectedPolicyRevision = null))
            assertNull(repo.resolveLiveAuthorization("c-hammer", isDeviceLocked = false, expectedPolicyRevision = 1L))
        }

        @Test
        fun strictSkillConfigDecoderAndV5ToV6MigrationEnforceDenyAllDefaults() = runBlocking {
            val context = ApplicationProvider.getApplicationContext<Context>()
            val cipher = JvmAesGcmCipher()
            val memDb = Room.inMemoryDatabaseBuilder(context, AegiraDatabase::class.java)
                .allowMainThreadQueries()
                .build()
                .also { openedDbs += it }
            val repo = AegiraVaultRepository(memDb, cipher)
            val contact = TrustedContact(
                id = "c-h03",
                contactLookupKey = "k-h03",
                displayName = "Mom",
                phoneOrEmail = "+919876543210",
                hasCodeWord = false,
                capabilities = ContactCapability.entries.toSet(),
                allowSmsFallback = true,
                enabled = true
            )
            repo.saveContact(contact, plainCodeWord = null)

            // 1. Missing skill_config row fails closed (no silent defaults!)
            memDb.openHelper.writableDatabase.execSQL("DELETE FROM skill_config")
            assertNull(repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
            assertTrue(repo.getSkillConfig().enabledCapabilities().isEmpty())

            // 2. Partial JSON configs {"flashlightEnabled":false} and {"flashlightEnabled":true} MUST fail closed
            memDb.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = """{"flashlightEnabled":false}"""))
            assertNull(repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
            assertTrue(repo.getSkillConfig().enabledCapabilities().isEmpty())

            memDb.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = """{"flashlightEnabled":true}"""))
            assertNull(repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
            assertTrue(repo.getSkillConfig().enabledCapabilities().isEmpty())

            // 3. Partial JSON with valid darkThemeEnabled preserves harmless UI pref while denying all 6 capabilities
            memDb.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = """{"flashlightEnabled":true,"darkThemeEnabled":true,"idleGraceSeconds":90}"""))
            assertNull(repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
            val uiSafeCfg = repo.getSkillConfig()
            assertTrue(uiSafeCfg.enabledCapabilities().isEmpty())
            assertTrue(uiSafeCfg.darkThemeEnabled)
            assertEquals(90, uiSafeCfg.idleGraceSeconds)

            // 4. Null / wrong types / invalid idleGraceSeconds / unknown keys fail closed
            val allCapBase = """"mobileDataEnabled":false,"statusAndLocationEnabled":false,"callingAndNavigationEnabled":false,"messagingEnabled":false,"emergencyAccessEnabled":false"""
            val invalidConfigs = listOf(
                """{"flashlightEnabled":"true",$allCapBase}""",
                """{"flashlightEnabled":null,$allCapBase}""",
                """{"flashlightEnabled":true,$allCapBase,"idleGraceSeconds":0}""",
                """{"flashlightEnabled":true,$allCapBase,"idleGraceSeconds":9999}""",
                """{"flashlightEnabled":true,$allCapBase,"wakeAliases":["ajira"]}"""
            )
            for (badJson in invalidConfigs) {
                memDb.skillConfig().upsert(SkillConfigEntity(id = 1, configJson = badJson))
                assertNull("Expected null live auth for invalid config: $badJson", repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false))
                assertTrue(repo.getSkillConfig().enabledCapabilities().isEmpty())
            }

            // 5. Complete canonical SkillConfig JSON succeeds
            repo.saveSkillConfig(SkillConfig(flashlightEnabled = true, messagingEnabled = true, darkThemeEnabled = true))
            val liveOk = repo.resolveLiveAuthorization(contact.id, isDeviceLocked = false)
            assertNotNull(liveOk)
            assertEquals(setOf(ContactCapability.TOGGLE_FLASHLIGHT, ContactCapability.SEND_MESSAGES), liveOk!!.authorization.effectiveCapabilities)

            // 6. MIGRATION_5_6 normalizes legacy v5 partial JSON safely without silently granting missing keys
            val v5File = File.createTempFile("aegira_v5_h03_", ".db").apply { delete() }
            extraDbFiles += v5File
            val v5Helper = MigrationTestHelper(
                InstrumentationRegistry.getInstrumentation(),
                v5File,
                AndroidSQLiteDriver(),
                AegiraDatabase::class
            )
            v5Helper.createDatabase(5).use { conn ->
                conn.execSQL(
                    """
                    INSERT INTO skill_config (id, configJson) VALUES (
                        1, '{"flashlightEnabled":true,"darkThemeEnabled":true,"wakeAliases":["ajira"]}'
                    )
                    """.trimIndent()
                )
            }
            v5Helper.runMigrationsAndValidate(6, AegiraDatabase.ALL_MIGRATIONS.toList()).use { conn ->
                conn.prepare("SELECT configJson FROM skill_config WHERE id = 1").use { stmt ->
                    assertTrue(stmt.step())
                    val migratedJson = stmt.getText(0)
                    assertFalse(migratedJson.contains("wakeAliases"))
                    assertTrue(migratedJson.contains("\"flashlightEnabled\":true"))
                    assertTrue(migratedJson.contains("\"mobileDataEnabled\":false"))
                    assertTrue(migratedJson.contains("\"messagingEnabled\":false"))
                    assertTrue(migratedJson.contains("\"darkThemeEnabled\":true"))
                }
            }
        }
    }

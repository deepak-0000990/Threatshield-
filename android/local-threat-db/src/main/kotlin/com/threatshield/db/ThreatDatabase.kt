package com.threatshield.db

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

/**
 * Offline phone reputation cache synchronized from the Threatshield backend.
 *
 * Phone numbers are stored in normalized E.164 or SHA-256 hash form depending on
 * user privacy preferences.
 */
@Entity(
    tableName = "phone_reputation",
    indices = [Index(value = ["risk_score"])],
)
data class PhoneReputationEntity(
    @PrimaryKey
    @ColumnInfo(name = "phone_number_key")
    val phoneNumberKey: String,
    @ColumnInfo(name = "risk_score")
    val riskScore: Int,
    @ColumnInfo(name = "category")
    val category: String,
    @ColumnInfo(name = "confidence")
    val confidence: String,
    @ColumnInfo(name = "recommended_action")
    val recommendedAction: String,
    @ColumnInfo(name = "source_feed")
    val sourceFeed: String,
    @ColumnInfo(name = "updated_at_epoch_ms")
    val updatedAtEpochMs: Long,
)

/**
 * User-managed phone whitelist and blacklist for local call screening.
 *
 * Whitelist entries always take precedence over blacklist and reputation cache entries.
 */
@Entity(
    tableName = "user_phone_list",
    indices = [Index(value = ["list_type"])],
)
data class UserPhoneListEntity(
    @PrimaryKey
    @ColumnInfo(name = "phone_number_key")
    val phoneNumberKey: String,
    @ColumnInfo(name = "list_type")
    val listType: String,
    @ColumnInfo(name = "note")
    val note: String?,
    @ColumnInfo(name = "updated_at_epoch_ms")
    val updatedAtEpochMs: Long,
)

/**
 * Offline malicious/phishing domain blocklist for local URL checks and DNS-only VPN filtering.
 */
@Entity(
    tableName = "domain_blocklist",
    indices = [Index(value = ["category"]), Index(value = ["expires_at_epoch_ms"])],
)
data class DomainBlocklistEntity(
    @PrimaryKey
    @ColumnInfo(name = "domain")
    val domain: String,
    @ColumnInfo(name = "risk_score")
    val riskScore: Int,
    @ColumnInfo(name = "category")
    val category: String,
    @ColumnInfo(name = "source_feed")
    val sourceFeed: String,
    @ColumnInfo(name = "updated_at_epoch_ms")
    val updatedAtEpochMs: Long,
    @ColumnInfo(name = "expires_at_epoch_ms")
    val expiresAtEpochMs: Long?,
)

/**
 * Offline APK/package reputation cache keyed by SHA-256 digest.
 *
 * Never stores executable APK bytes inside SQLite.
 */
@Entity(
    tableName = "app_reputation",
    indices = [Index(value = ["package_name"]), Index(value = ["risk_score"])],
)
data class AppReputationEntity(
    @PrimaryKey
    @ColumnInfo(name = "sha256")
    val sha256: String,
    @ColumnInfo(name = "package_name")
    val packageName: String,
    @ColumnInfo(name = "version_code")
    val versionCode: Long,
    @ColumnInfo(name = "risk_score")
    val riskScore: Int,
    @ColumnInfo(name = "category")
    val category: String,
    @ColumnInfo(name = "confidence")
    val confidence: String,
    @ColumnInfo(name = "detection_reasons")
    val detectionReasons: String,
    @ColumnInfo(name = "updated_at_epoch_ms")
    val updatedAtEpochMs: Long,
)

/**
 * Local security event / threat history visible on Threat History screens.
 *
 * Privacy rule: never store raw SMS message bodies, OTP codes, or private app data here.
 * [redactedSummary] must contain only non-sensitive metadata (e.g., indicator codes or hash prefix).
 */
@Entity(
    tableName = "threat_history",
    indices = [Index(value = ["detected_at_epoch_ms"]), Index(value = ["event_type"])],
)
data class ThreatHistoryEntity(
    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0L,
    @ColumnInfo(name = "event_type")
    val eventType: String,
    @ColumnInfo(name = "category")
    val category: String,
    @ColumnInfo(name = "risk_score")
    val riskScore: Int,
    @ColumnInfo(name = "risk_level")
    val riskLevel: String,
    @ColumnInfo(name = "confidence")
    val confidence: String,
    @ColumnInfo(name = "recommended_action")
    val recommendedAction: String,
    @ColumnInfo(name = "redacted_summary")
    val redactedSummary: String,
    @ColumnInfo(name = "indicator_count")
    val indicatorCount: Int,
    @ColumnInfo(name = "detected_at_epoch_ms")
    val detectedAtEpochMs: Long,
)

/**
 * Persisted local or backend-synchronized scan reports displayed on Scan Reports.
 *
 * Never stores raw SMS bodies, OTP tokens, or APK binary payloads.
 */
@Entity(
    tableName = "scan_report",
    indices = [Index(value = ["created_at_epoch_ms"]), Index(value = ["remote_scan_id"])],
)
data class ScanReportEntity(
    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0L,
    @ColumnInfo(name = "remote_scan_id")
    val remoteScanId: String?,
    @ColumnInfo(name = "scan_type")
    val scanType: String,
    @ColumnInfo(name = "target_label")
    val targetLabel: String,
    @ColumnInfo(name = "sha256_prefix")
    val sha256Prefix: String?,
    @ColumnInfo(name = "risk_score")
    val riskScore: Int,
    @ColumnInfo(name = "risk_level")
    val riskLevel: String,
    @ColumnInfo(name = "category")
    val category: String,
    @ColumnInfo(name = "confidence")
    val confidence: String,
    @ColumnInfo(name = "recommended_action")
    val recommendedAction: String,
    @ColumnInfo(name = "reasons_summary")
    val reasonsSummary: String,
    @ColumnInfo(name = "status")
    val status: String,
    @ColumnInfo(name = "limitations_note")
    val limitationsNote: String?,
    @ColumnInfo(name = "created_at_epoch_ms")
    val createdAtEpochMs: Long,
)

@Dao
interface PhoneReputationDao {
    @Query("SELECT * FROM phone_reputation WHERE phone_number_key = :phoneNumberKey LIMIT 1")
    suspend fun findByKey(phoneNumberKey: String): PhoneReputationEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entries: List<PhoneReputationEntity>)

    @Query("DELETE FROM phone_reputation WHERE updated_at_epoch_ms < :cutoffEpochMs")
    suspend fun deleteOlderThan(cutoffEpochMs: Long): Int

    @Query("SELECT COUNT(*) FROM phone_reputation")
    fun observeCount(): Flow<Int>
}

@Dao
interface UserPhoneListDao {
    @Query("SELECT * FROM user_phone_list WHERE phone_number_key = :phoneNumberKey LIMIT 1")
    suspend fun findByKey(phoneNumberKey: String): UserPhoneListEntity?

    @Query("SELECT * FROM user_phone_list ORDER BY updated_at_epoch_ms DESC")
    fun observeAll(): Flow<List<UserPhoneListEntity>>

    @Query("SELECT * FROM user_phone_list WHERE list_type = :listType ORDER BY updated_at_epoch_ms DESC")
    fun observeByType(listType: String): Flow<List<UserPhoneListEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: UserPhoneListEntity)

    @Query("DELETE FROM user_phone_list WHERE phone_number_key = :phoneNumberKey")
    suspend fun deleteByKey(phoneNumberKey: String): Int
}

@Dao
interface DomainBlocklistDao {
    @Query("SELECT * FROM domain_blocklist WHERE domain = :normalizedDomain LIMIT 1")
    suspend fun findByDomain(normalizedDomain: String): DomainBlocklistEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entries: List<DomainBlocklistEntity>)

    @Query("DELETE FROM domain_blocklist WHERE expires_at_epoch_ms IS NOT NULL AND expires_at_epoch_ms < :nowEpochMs")
    suspend fun purgeExpired(nowEpochMs: Long): Int

    @Query("SELECT COUNT(*) FROM domain_blocklist")
    fun observeCount(): Flow<Int>
}

@Dao
interface AppReputationDao {
    @Query("SELECT * FROM app_reputation WHERE sha256 = :sha256 LIMIT 1")
    suspend fun findBySha256(sha256: String): AppReputationEntity?

    @Query("SELECT * FROM app_reputation WHERE package_name = :packageName ORDER BY updated_at_epoch_ms DESC LIMIT 1")
    suspend fun findLatestByPackage(packageName: String): AppReputationEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: AppReputationEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entries: List<AppReputationEntity>)

    @Query("SELECT COUNT(*) FROM app_reputation")
    fun observeCount(): Flow<Int>
}

@Dao
interface ThreatHistoryDao {
    @Query("SELECT * FROM threat_history ORDER BY detected_at_epoch_ms DESC LIMIT :limit")
    fun observeRecent(limit: Int = 50): Flow<List<ThreatHistoryEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(event: ThreatHistoryEntity): Long

    @Query("DELETE FROM threat_history WHERE detected_at_epoch_ms < :cutoffEpochMs")
    suspend fun pruneOlderThan(cutoffEpochMs: Long): Int

    @Query("DELETE FROM threat_history")
    suspend fun clearAll()

    @Query("SELECT COUNT(*) FROM threat_history")
    fun observeCount(): Flow<Int>
}

@Dao
interface ScanReportDao {
    @Query("SELECT * FROM scan_report ORDER BY created_at_epoch_ms DESC LIMIT :limit")
    fun observeRecent(limit: Int = 50): Flow<List<ScanReportEntity>>

    @Query("SELECT * FROM scan_report WHERE remote_scan_id = :remoteScanId LIMIT 1")
    suspend fun findByRemoteId(remoteScanId: String): ScanReportEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(report: ScanReportEntity): Long

    @Query("DELETE FROM scan_report")
    suspend fun clearAll()

    @Query("SELECT COUNT(*) FROM scan_report")
    fun observeCount(): Flow<Int>
}

/**
 * Local Room database for Threatshield offline protection caches, user phone lists,
 * scan reports, and redacted security event history.
 */
@Database(
    entities = [
        PhoneReputationEntity::class,
        UserPhoneListEntity::class,
        DomainBlocklistEntity::class,
        AppReputationEntity::class,
        ThreatHistoryEntity::class,
        ScanReportEntity::class,
    ],
    version = 2,
    exportSchema = false,
)
abstract class ThreatDatabase : RoomDatabase() {
    abstract fun phoneReputationDao(): PhoneReputationDao
    abstract fun userPhoneListDao(): UserPhoneListDao
    abstract fun domainBlocklistDao(): DomainBlocklistDao
    abstract fun appReputationDao(): AppReputationDao
    abstract fun threatHistoryDao(): ThreatHistoryDao
    abstract fun scanReportDao(): ScanReportDao

    companion object {
        const val DATABASE_NAME = "threatshield_local.db"

        @Volatile
        private var instance: ThreatDatabase? = null

        fun getInstance(context: Context): ThreatDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    ThreatDatabase::class.java,
                    DATABASE_NAME,
                )
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { instance = it }
            }
        }
    }
}

/**
 * DataStore delegate for non-secret user preferences and sync metadata.
 *
 * Authentication tokens and sensitive secrets must be stored using Android Keystore-backed
 * encrypted storage rather than plain Preferences DataStore.
 */
val Context.threatshieldPreferencesDataStore by preferencesDataStore(
    name = "threatshield_preferences",
)

/**
 * Keys for Threatshield Preferences DataStore.
 */
object ThreatshieldPreferencesKeys {
    val ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed")
    val CALL_PROTECTION_ENABLED = booleanPreferencesKey("call_protection_enabled")
    val AUTO_BLOCK_HIGH_RISK_CALLS = booleanPreferencesKey("auto_block_high_risk_calls")
    val SMS_LOCAL_SCANNING_ENABLED = booleanPreferencesKey("sms_local_scanning_enabled")
    val DNS_VPN_PROTECTION_ENABLED = booleanPreferencesKey("dns_vpn_protection_enabled")
    val PRIVACY_ALERTS_ENABLED = booleanPreferencesKey("privacy_alerts_enabled")
    val CLOUD_REPUTATION_LOOKUP_ENABLED = booleanPreferencesKey("cloud_reputation_lookup_enabled")
    val LAST_INTEL_SYNC_EPOCH_MS = longPreferencesKey("last_intel_sync_epoch_ms")
    val LAST_INTEL_FEED_VERSION = stringPreferencesKey("last_intel_feed_version")
    val LAST_MALWARE_SCAN_EPOCH_MS = longPreferencesKey("last_malware_scan_epoch_ms")
    val LAST_PRIVACY_AUDIT_EPOCH_MS = longPreferencesKey("last_privacy_audit_epoch_ms")
    val API_BASE_URL = stringPreferencesKey("api_base_url")
    val USER_EMAIL = stringPreferencesKey("user_email")
    val DEVICE_ID = stringPreferencesKey("device_id")
}

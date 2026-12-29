package com.threatshield.db

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import java.io.IOException

/**
 * Non-secret user preferences and sync metadata persisted in DataStore.
 *
 * Authentication tokens and cryptographic secrets are NEVER stored here.
 */
data class ThreatPreferencesState(
    val onboardingCompleted: Boolean = false,
    val callProtectionEnabled: Boolean = true,
    val autoBlockHighRiskCalls: Boolean = false,
    val smsLocalScanningEnabled: Boolean = true,
    val dnsVpnProtectionEnabled: Boolean = false,
    val privacyAlertsEnabled: Boolean = true,
    val cloudReputationLookupEnabled: Boolean = false,
    val lastIntelSyncEpochMs: Long = 0L,
    val lastIntelFeedVersion: String = "none",
    val lastMalwareScanEpochMs: Long = 0L,
    val lastPrivacyAuditEpochMs: Long = 0L,
    val apiBaseUrl: String = DEFAULT_API_BASE_URL,
    val userEmail: String? = null,
    val deviceId: String? = null,
) {
    companion object {
        const val DEFAULT_API_BASE_URL = "https://api.threatshield.example/"

        /**
         * Normalizes an API base URL to ensure HTTPS and a trailing slash for Retrofit.
         */
        fun normalizeBaseUrl(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return DEFAULT_API_BASE_URL
            return if (trimmed.endsWith("/")) trimmed else "$trimmed/"
        }
    }
}

object UserPhoneListTypes {
    const val WHITELIST = "WHITELIST"
    const val BLACKLIST = "BLACKLIST"

    fun normalize(raw: String): String = when (raw.trim().uppercase()) {
        WHITELIST -> WHITELIST
        BLACKLIST -> BLACKLIST
        else -> throw IllegalArgumentException("Unsupported phone list type: $raw")
    }
}

interface ThreatPreferencesStore {
    val preferences: Flow<ThreatPreferencesState>
    suspend fun setOnboardingCompleted(completed: Boolean)
    suspend fun setCallProtectionEnabled(enabled: Boolean)
    suspend fun setAutoBlockHighRiskCalls(enabled: Boolean)
    suspend fun setSmsLocalScanningEnabled(enabled: Boolean)
    suspend fun setDnsVpnProtectionEnabled(enabled: Boolean)
    suspend fun setPrivacyAlertsEnabled(enabled: Boolean)
    suspend fun setCloudReputationLookupEnabled(enabled: Boolean)
    suspend fun setApiBaseUrl(baseUrl: String)
    suspend fun recordIntelSync(feedVersion: String, syncedAtEpochMs: Long)
    suspend fun recordMalwareScan(completedAtEpochMs: Long)
    suspend fun recordPrivacyAudit(completedAtEpochMs: Long)
    suspend fun setUserSessionMetadata(email: String?, deviceId: String?)
}

/**
 * DataStore-backed implementation of [ThreatPreferencesStore].
 */
class ThreatPreferencesRepository(
    private val dataStore: DataStore<Preferences>,
) : ThreatPreferencesStore {

    override val preferences: Flow<ThreatPreferencesState> = dataStore.data
        .catch { exception ->
            if (exception is IOException) {
                emit(emptyPreferences())
            } else {
                throw exception
            }
        }
        .map { prefs ->
            ThreatPreferencesState(
                onboardingCompleted = prefs[ThreatshieldPreferencesKeys.ONBOARDING_COMPLETED] ?: false,
                callProtectionEnabled = prefs[ThreatshieldPreferencesKeys.CALL_PROTECTION_ENABLED] ?: true,
                autoBlockHighRiskCalls = prefs[ThreatshieldPreferencesKeys.AUTO_BLOCK_HIGH_RISK_CALLS] ?: false,
                smsLocalScanningEnabled = prefs[ThreatshieldPreferencesKeys.SMS_LOCAL_SCANNING_ENABLED] ?: true,
                dnsVpnProtectionEnabled = prefs[ThreatshieldPreferencesKeys.DNS_VPN_PROTECTION_ENABLED] ?: false,
                privacyAlertsEnabled = prefs[ThreatshieldPreferencesKeys.PRIVACY_ALERTS_ENABLED] ?: true,
                cloudReputationLookupEnabled = prefs[ThreatshieldPreferencesKeys.CLOUD_REPUTATION_LOOKUP_ENABLED] ?: false,
                lastIntelSyncEpochMs = prefs[ThreatshieldPreferencesKeys.LAST_INTEL_SYNC_EPOCH_MS] ?: 0L,
                lastIntelFeedVersion = prefs[ThreatshieldPreferencesKeys.LAST_INTEL_FEED_VERSION] ?: "none",
                lastMalwareScanEpochMs = prefs[ThreatshieldPreferencesKeys.LAST_MALWARE_SCAN_EPOCH_MS] ?: 0L,
                lastPrivacyAuditEpochMs = prefs[ThreatshieldPreferencesKeys.LAST_PRIVACY_AUDIT_EPOCH_MS] ?: 0L,
                apiBaseUrl = prefs[ThreatshieldPreferencesKeys.API_BASE_URL]
                    ?: ThreatPreferencesState.DEFAULT_API_BASE_URL,
                userEmail = prefs[ThreatshieldPreferencesKeys.USER_EMAIL],
                deviceId = prefs[ThreatshieldPreferencesKeys.DEVICE_ID],
            )
        }

    override suspend fun setOnboardingCompleted(completed: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.ONBOARDING_COMPLETED] = completed }
    }

    override suspend fun setCallProtectionEnabled(enabled: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.CALL_PROTECTION_ENABLED] = enabled }
    }

    override suspend fun setAutoBlockHighRiskCalls(enabled: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.AUTO_BLOCK_HIGH_RISK_CALLS] = enabled }
    }

    override suspend fun setSmsLocalScanningEnabled(enabled: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.SMS_LOCAL_SCANNING_ENABLED] = enabled }
    }

    override suspend fun setDnsVpnProtectionEnabled(enabled: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.DNS_VPN_PROTECTION_ENABLED] = enabled }
    }

    override suspend fun setPrivacyAlertsEnabled(enabled: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.PRIVACY_ALERTS_ENABLED] = enabled }
    }

    override suspend fun setCloudReputationLookupEnabled(enabled: Boolean) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.CLOUD_REPUTATION_LOOKUP_ENABLED] = enabled }
    }

    override suspend fun setApiBaseUrl(baseUrl: String) {
        val normalized = ThreatPreferencesState.normalizeBaseUrl(baseUrl)
        dataStore.edit { it[ThreatshieldPreferencesKeys.API_BASE_URL] = normalized }
    }

    override suspend fun recordIntelSync(feedVersion: String, syncedAtEpochMs: Long) {
        dataStore.edit {
            it[ThreatshieldPreferencesKeys.LAST_INTEL_FEED_VERSION] = feedVersion
            it[ThreatshieldPreferencesKeys.LAST_INTEL_SYNC_EPOCH_MS] = syncedAtEpochMs
        }
    }

    override suspend fun recordMalwareScan(completedAtEpochMs: Long) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.LAST_MALWARE_SCAN_EPOCH_MS] = completedAtEpochMs }
    }

    override suspend fun recordPrivacyAudit(completedAtEpochMs: Long) {
        dataStore.edit { it[ThreatshieldPreferencesKeys.LAST_PRIVACY_AUDIT_EPOCH_MS] = completedAtEpochMs }
    }

    override suspend fun setUserSessionMetadata(email: String?, deviceId: String?) {
        dataStore.edit {
            if (email.isNullOrBlank()) {
                it.remove(ThreatshieldPreferencesKeys.USER_EMAIL)
            } else {
                it[ThreatshieldPreferencesKeys.USER_EMAIL] = email.trim()
            }
            if (deviceId.isNullOrBlank()) {
                it.remove(ThreatshieldPreferencesKeys.DEVICE_ID)
            } else {
                it[ThreatshieldPreferencesKeys.DEVICE_ID] = deviceId.trim()
            }
        }
    }
}

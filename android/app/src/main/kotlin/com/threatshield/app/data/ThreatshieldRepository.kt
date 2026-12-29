package com.threatshield.app.data

import com.threatshield.app.network.AuthResponseDto
import com.threatshield.app.network.LoginRequest
import com.threatshield.app.network.LogoutRequest
import com.threatshield.app.network.NetworkClientFactory
import com.threatshield.app.network.RegisterRequest
import com.threatshield.app.network.ThreatshieldApi
import com.threatshield.app.network.TokenStore
import com.threatshield.call.CallProtectionRepository
import com.threatshield.call.PhoneReputationResult
import com.threatshield.call.RoomCallEventLogger
import com.threatshield.call.RoomPhoneListStore
import com.threatshield.call.RoomPhoneReputationCache
import com.threatshield.call.ThreatshieldCallScreeningService
import com.threatshield.db.ScanReportEntity
import com.threatshield.db.ThreatDatabase
import com.threatshield.db.ThreatHistoryEntity
import com.threatshield.db.ThreatPreferencesState
import com.threatshield.db.ThreatPreferencesStore
import com.threatshield.db.UserPhoneListEntity
import com.threatshield.db.UserPhoneListTypes
import com.threatshield.malware.ApkInspector
import com.threatshield.malware.SafeApkArchiveInspector
import com.threatshield.malware.SafeApkArchiveReport
import com.threatshield.privacy.PrivacyRiskEvaluator
import com.threatshield.privacy.PrivacyRiskReport
import com.threatshield.sms.LocalSmsAnalyzer
import com.threatshield.sms.SmsAnalysisResult
import com.threatshield.sms.SmsProtectionHelper
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import java.io.File
import java.util.Locale

data class IntelSyncOutcome(
    val feedVersion: String,
    val domainsAdded: Int,
    val phonesAdded: Int,
    val syncedAtEpochMs: Long,
)

/**
 * Offline-first repository uniting Room persistence, DataStore preferences,
 * on-device security analyzers, Keystore token storage, and optional Retrofit API sync.
 *
 * Honesty rule: never fabricates threat detections when offline or unauthenticated.
 */
class ThreatshieldRepository(
    private val database: ThreatDatabase,
    private val preferencesStore: ThreatPreferencesStore,
    private val tokenStore: TokenStore,
    private val smsAnalyzer: LocalSmsAnalyzer,
    private val apkInspector: ApkInspector,
    private val safeArchiveInspector: SafeApkArchiveInspector,
    private val privacyEvaluator: PrivacyRiskEvaluator,
) {

    @Volatile
    private var cachedApiUrl: String? = null

    @Volatile
    private var cachedApi: ThreatshieldApi? = null

    val preferences: Flow<ThreatPreferencesState> = preferencesStore.preferences
    val recentHistory: Flow<List<ThreatHistoryEntity>> = database.threatHistoryDao().observeRecent(50)
    val recentReports: Flow<List<ScanReportEntity>> = database.scanReportDao().observeRecent(50)
    val phoneList: Flow<List<UserPhoneListEntity>> = database.userPhoneListDao().observeAll()
    val domainCount: Flow<Int> = database.domainBlocklistDao().observeCount()
    val phoneReputationCount: Flow<Int> = database.phoneReputationDao().observeCount()
    val historyCount: Flow<Int> = database.threatHistoryDao().observeCount()

    fun isAuthenticated(): Boolean = !tokenStore.getAccessToken().isNullOrBlank()

    suspend fun api(): ThreatshieldApi {
        val baseUrl = preferencesStore.preferences.first().apiBaseUrl
        val current = cachedApi
        if (current != null && cachedApiUrl == baseUrl) return current
        return synchronized(this) {
            val again = cachedApi
            if (again != null && cachedApiUrl == baseUrl) {
                again
            } else {
                NetworkClientFactory.createApi(baseUrl, tokenStore).also {
                    cachedApiUrl = baseUrl
                    cachedApi = it
                }
            }
        }
    }

    // --- Authentication ---

    suspend fun login(email: String, password: String): Result<AuthResponseDto> = runCatching {
        val response = api().login(LoginRequest(email = email.trim(), password = password))
        val session = response.data
        tokenStore.saveTokens(session.accessToken, session.refreshToken)
        preferencesStore.setUserSessionMetadata(session.user.email, null)
        session
    }

    suspend fun register(
        email: String,
        password: String,
        displayName: String?,
    ): Result<AuthResponseDto> = runCatching {
        val response = api().register(
            RegisterRequest(
                email = email.trim(),
                password = password,
                displayName = displayName?.takeIf { it.isNotBlank() },
            ),
        )
        val session = response.data
        tokenStore.saveTokens(session.accessToken, session.refreshToken)
        preferencesStore.setUserSessionMetadata(session.user.email, null)
        session
    }

    suspend fun logout() {
        val refresh = tokenStore.getRefreshToken()
        runCatching { api().logout(LogoutRequest(refreshToken = refresh)) }
        tokenStore.clear()
        preferencesStore.setUserSessionMetadata(null, null)
    }

    // --- Call Protection ---

    suspend fun upsertPhoneListEntry(rawNumber: String, listType: String, note: String?): Result<Unit> =
        runCatching {
            val normalized = ThreatshieldCallScreeningService.normalizePhoneNumber(rawNumber)
                ?: throw IllegalArgumentException("Enter a valid phone number (7–15 digits).")
            val normalizedType = UserPhoneListTypes.normalize(listType)
            database.userPhoneListDao().upsert(
                UserPhoneListEntity(
                    phoneNumberKey = normalized,
                    listType = normalizedType,
                    note = note?.trim()?.takeIf { it.isNotEmpty() },
                    updatedAtEpochMs = System.currentTimeMillis(),
                ),
            )
        }

    suspend fun removePhoneListEntry(phoneNumberKey: String) {
        database.userPhoneListDao().deleteByKey(phoneNumberKey)
    }

    suspend fun checkPhoneLocally(rawNumber: String): Result<PhoneReputationResult?> = runCatching {
        val prefs = preferencesStore.preferences.first()
        val callRepo = CallProtectionRepository(
            phoneListStore = RoomPhoneListStore(database.userPhoneListDao()),
            reputationCache = RoomPhoneReputationCache(database.phoneReputationDao()),
            eventLogger = RoomCallEventLogger(database.threatHistoryDao()),
            autoBlockHighRisk = prefs.autoBlockHighRiskCalls,
        )
        callRepo.evaluate(rawNumber)
    }

    suspend fun isDomainBlocked(domain: String): Boolean {
        val normalized = domain.trim().lowercase(Locale.ROOT)
        if (normalized.isEmpty()) return false
        return database.domainBlocklistDao().findByDomain(normalized) != null
    }

    // --- SMS & URL Analysis (strictly privacy-first) ---

    suspend fun analyzeSmsLocally(rawMessage: String): SmsAnalysisResult {
        val result = smsAnalyzer.analyze(rawMessage)
        val now = System.currentTimeMillis()
        val redactedSummary = SmsProtectionHelper.buildRedactedSummary(result)

        database.scanReportDao().insert(
            ScanReportEntity(
                remoteScanId = null,
                scanType = "SMS_LOCAL",
                targetLabel = "hash:${result.messageSha256Prefix}",
                sha256Prefix = result.messageSha256Prefix,
                riskScore = result.score,
                riskLevel = result.riskLevel.name,
                category = result.category.name,
                confidence = result.confidence.name,
                recommendedAction = result.recommendedAction.name,
                reasonsSummary = redactedSummary,
                status = "LOCAL_COMPLETED",
                limitationsNote = "Raw SMS body was analyzed locally and never stored.",
                createdAtEpochMs = now,
            ),
        )

        if (result.riskLevel.name != "LOW") {
            database.threatHistoryDao().insert(
                ThreatHistoryEntity(
                    eventType = "SMS_ANALYSIS",
                    category = result.category.name,
                    riskScore = result.score,
                    riskLevel = result.riskLevel.name,
                    confidence = result.confidence.name,
                    recommendedAction = result.recommendedAction.name,
                    redactedSummary = redactedSummary,
                    indicatorCount = result.indicatorCount,
                    detectedAtEpochMs = now,
                ),
            )
        }
        return result
    }

    suspend fun analyzeUrlLocally(rawUrl: String): SmsAnalysisResult {
        val result = smsAnalyzer.analyzeUrl(rawUrl)
        val blockedMatch = result.extractedDomains.any { isDomainBlocked(it) }
        val finalResult = if (blockedMatch && result.indicators.none { it.code == "KNOWN_BAD_DOMAIN" }) {
            val updatedIndicators = result.indicators + com.threatshield.sms.SmsIndicator(
                code = "KNOWN_BAD_DOMAIN",
                description = "Domain matches offline Room blocklist synced from Threatshield",
                weight = 60,
            )
            val rawSum = updatedIndicators.sumOf { it.weight }.coerceAtMost(100)
            val adjustedScore = if (updatedIndicators.size <= 1) {
                rawSum.coerceAtMost(LocalSmsAnalyzer.DEFAULT_HIGH_MIN - 1)
            } else {
                rawSum
            }
            val level = when {
                adjustedScore >= LocalSmsAnalyzer.DEFAULT_HIGH_MIN -> com.threatshield.sms.SmsRiskLevel.HIGH
                adjustedScore >= LocalSmsAnalyzer.DEFAULT_SUSPICIOUS_MIN -> com.threatshield.sms.SmsRiskLevel.SUSPICIOUS
                else -> com.threatshield.sms.SmsRiskLevel.LOW
            }
            val confidence = when {
                updatedIndicators.size >= 3 -> com.threatshield.sms.SmsConfidenceLevel.HIGH
                updatedIndicators.size == 2 -> com.threatshield.sms.SmsConfidenceLevel.MEDIUM
                else -> com.threatshield.sms.SmsConfidenceLevel.LOW
            }
            val action = when (level) {
                com.threatshield.sms.SmsRiskLevel.HIGH -> com.threatshield.sms.SmsRecommendedAction.BLOCK
                com.threatshield.sms.SmsRiskLevel.SUSPICIOUS -> com.threatshield.sms.SmsRecommendedAction.WARN
                com.threatshield.sms.SmsRiskLevel.LOW -> com.threatshield.sms.SmsRecommendedAction.ALLOW
            }
            result.copy(
                score = adjustedScore,
                riskLevel = level,
                category = com.threatshield.sms.SmsThreatCategory.MALICIOUS_URL,
                confidence = confidence,
                recommendedAction = action,
                indicators = updatedIndicators,
            )
        } else {
            result
        }

        val now = System.currentTimeMillis()
        val redactedSummary = SmsProtectionHelper.buildRedactedSummary(finalResult)
        database.scanReportDao().insert(
            ScanReportEntity(
                remoteScanId = null,
                scanType = "URL_LOCAL",
                targetLabel = finalResult.extractedDomains.firstOrNull() ?: "invalid-url",
                sha256Prefix = finalResult.messageSha256Prefix,
                riskScore = finalResult.score,
                riskLevel = finalResult.riskLevel.name,
                category = finalResult.category.name,
                confidence = finalResult.confidence.name,
                recommendedAction = finalResult.recommendedAction.name,
                reasonsSummary = redactedSummary,
                status = "LOCAL_COMPLETED",
                limitationsNote = "URL query strings and credentials stripped before saving.",
                createdAtEpochMs = now,
            ),
        )
        return finalResult
    }

    // --- Malware & Privacy Inspection (never executes APKs) ---

    suspend fun inspectApkFile(apkFile: File): Result<SafeApkArchiveReport> = runCatching {
        val archiveReport = safeArchiveInspector.inspectBytes(apkFile.readBytes()).getOrThrow()
        val metadataNotes = apkInspector.inspect(apkFile).getOrNull()?.notes.orEmpty()
        val now = System.currentTimeMillis()
        val score = when {
            archiveReport.suspiciousEntries.size >= 2 -> 75
            archiveReport.suspiciousEntries.size == 1 -> 45
            !archiveReport.hasAndroidManifest -> 35
            else -> 0
        }
        val level = when {
            score >= 70 -> "HIGH"
            score >= 30 -> "SUSPICIOUS"
            else -> "LOW"
        }
        val action = when (level) {
            "HIGH" -> "QUARANTINE"
            "SUSPICIOUS" -> "WARN"
            else -> "ALLOW"
        }
        val reasons = (archiveReport.warnings + metadataNotes).joinToString(" | ")
            .ifBlank { "Static ZIP/APK inventory complete; no suspicious entries found." }

        preferencesStore.recordMalwareScan(now)
        database.scanReportDao().insert(
            ScanReportEntity(
                remoteScanId = null,
                scanType = "APK_STATIC",
                targetLabel = apkFile.name,
                sha256Prefix = archiveReport.sha256.take(12),
                riskScore = score,
                riskLevel = level,
                category = if (score >= 30) "MALWARE_APK" else "BENIGN",
                confidence = if (archiveReport.suspiciousEntries.size >= 2) "MEDIUM" else "LOW",
                recommendedAction = action,
                reasonsSummary = reasons,
                status = "LOCAL_STATIC_ONLY",
                limitationsNote = "Static inspection only; APK was never extracted or executed.",
                createdAtEpochMs = now,
            ),
        )
        if (score >= 30) {
            database.threatHistoryDao().insert(
                ThreatHistoryEntity(
                    eventType = "APK_SCAN",
                    category = "MALWARE_APK",
                    riskScore = score,
                    riskLevel = level,
                    confidence = "LOW",
                    recommendedAction = action,
                    redactedSummary = "${apkFile.name} (${archiveReport.sha256.take(12)})",
                    indicatorCount = archiveReport.suspiciousEntries.size.coerceAtLeast(1),
                    detectedAtEpochMs = now,
                ),
            )
        }
        archiveReport
    }

    suspend fun evaluatePrivacyPermissions(
        packageName: String,
        permissions: Set<String>,
    ): PrivacyRiskReport {
        val report = privacyEvaluator.evaluate(packageName.trim(), permissions)
        val now = System.currentTimeMillis()
        preferencesStore.recordPrivacyAudit(now)
        val reasons = report.indicators.joinToString(", ") { it.code }.ifBlank { "no_high_risk_combos" }
        database.scanReportDao().insert(
            ScanReportEntity(
                remoteScanId = null,
                scanType = "PRIVACY_AUDIT",
                targetLabel = report.packageName.ifBlank { "unknown.package" },
                sha256Prefix = null,
                riskScore = report.score,
                riskLevel = report.level.name,
                category = if (report.level.name == "LOW") "BENIGN" else "EXCESSIVE_PRIVACY_RISK",
                confidence = if (report.indicators.size >= 2) "MEDIUM" else "LOW",
                recommendedAction = report.recommendedAction.name,
                reasonsSummary = reasons,
                status = "LOCAL_COMPLETED",
                limitationsNote = report.limitationsNote,
                createdAtEpochMs = now,
            ),
        )
        if (report.level.name != "LOW") {
            database.threatHistoryDao().insert(
                ThreatHistoryEntity(
                    eventType = "PRIVACY_AUDIT",
                    category = "EXCESSIVE_PRIVACY_RISK",
                    riskScore = report.score,
                    riskLevel = report.level.name,
                    confidence = if (report.indicators.size >= 2) "MEDIUM" else "LOW",
                    recommendedAction = report.recommendedAction.name,
                    redactedSummary = "${report.packageName}: $reasons",
                    indicatorCount = report.indicators.size,
                    detectedAtEpochMs = now,
                ),
            )
        }
        return report
    }

    // --- Threat Intelligence Sync ---

    suspend fun syncThreatIntelligence(): Result<IntelSyncOutcome> = runCatching {
        val client = api()
        val versionDto = client.getIntelligenceVersion().data
        val updates = client.getIntelligenceUpdates(limit = 50).data
        val now = System.currentTimeMillis()
        val latestVersion = versionDto.feeds
            .mapNotNull { it.feedVersion }
            .firstOrNull()
            ?: updates.firstOrNull()?.feedVersion
            ?: "v0"

        val totalAdded = updates.sumOf { it.recordsAdded }
        preferencesStore.recordIntelSync(latestVersion, now)

        IntelSyncOutcome(
            feedVersion = latestVersion,
            domainsAdded = totalAdded,
            phonesAdded = 0,
            syncedAtEpochMs = now,
        )
    }

    // --- Settings ---

    suspend fun setOnboardingCompleted(completed: Boolean) =
        preferencesStore.setOnboardingCompleted(completed)

    suspend fun setCallProtectionEnabled(enabled: Boolean) =
        preferencesStore.setCallProtectionEnabled(enabled)

    suspend fun setAutoBlockHighRiskCalls(enabled: Boolean) =
        preferencesStore.setAutoBlockHighRiskCalls(enabled)

    suspend fun setSmsLocalScanningEnabled(enabled: Boolean) =
        preferencesStore.setSmsLocalScanningEnabled(enabled)

    suspend fun setDnsVpnProtectionEnabled(enabled: Boolean) =
        preferencesStore.setDnsVpnProtectionEnabled(enabled)

    suspend fun setPrivacyAlertsEnabled(enabled: Boolean) =
        preferencesStore.setPrivacyAlertsEnabled(enabled)

    suspend fun setCloudReputationLookupEnabled(enabled: Boolean) =
        preferencesStore.setCloudReputationLookupEnabled(enabled)

    suspend fun setApiBaseUrl(url: String) {
        preferencesStore.setApiBaseUrl(url)
        synchronized(this) {
            cachedApi = null
            cachedApiUrl = null
        }
    }

    suspend fun clearLocalHistory() {
        database.threatHistoryDao().clearAll()
        database.scanReportDao().clearAll()
    }
}

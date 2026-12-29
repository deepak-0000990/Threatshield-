package com.threatshield.app.network

import com.google.gson.annotations.SerializedName

// --- Envelopes ---

data class ApiResponseDto<T>(
    @SerializedName("success") val success: Boolean,
    @SerializedName("data") val data: T,
    @SerializedName("timestamp") val timestamp: String,
)

data class ErrorBodyDto(
    @SerializedName("code") val code: String,
    @SerializedName("message") val message: String,
    @SerializedName("phase") val phase: String? = null,
    @SerializedName("endpoint") val endpoint: String? = null,
)

data class ErrorResponseDto(
    @SerializedName("success") val success: Boolean,
    @SerializedName("error") val error: ErrorBodyDto,
    @SerializedName("timestamp") val timestamp: String,
)

// --- Shared Risk Engine DTOs ---

data class IndicatorDto(
    @SerializedName("code") val code: String,
    @SerializedName("description") val description: String,
    @SerializedName("weight") val weight: Int,
    @SerializedName("source") val source: String,
    @SerializedName("severity") val severity: String,
)

data class RiskAssessmentDto(
    @SerializedName("score") val score: Int,
    @SerializedName("level") val level: String,
    @SerializedName("category") val category: String,
    @SerializedName("confidence") val confidence: String,
    @SerializedName("reasons") val reasons: List<String>,
    @SerializedName("recommended_action") val recommendedAction: String,
    @SerializedName("indicator_count") val indicatorCount: Int,
)

data class PlatformLimitationDto(
    @SerializedName("code") val code: String,
    @SerializedName("message") val message: String,
)

// --- Authentication (matches backend/api/src/routes/auth.rs) ---

data class RegisterRequest(
    @SerializedName("email") val email: String,
    @SerializedName("password") val password: String,
    @SerializedName("display_name") val displayName: String? = null,
)

data class LoginRequest(
    @SerializedName("email") val email: String,
    @SerializedName("password") val password: String,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class RefreshTokenRequest(
    @SerializedName("refresh_token") val refreshToken: String,
)

data class LogoutRequest(
    @SerializedName("refresh_token") val refreshToken: String? = null,
    @SerializedName("all_devices") val allDevices: Boolean = false,
)

data class UserSummaryDto(
    @SerializedName("id") val id: String,
    @SerializedName("email") val email: String,
    @SerializedName("display_name") val displayName: String? = null,
    @SerializedName("role") val role: String = "user",
)

data class AuthResponseDto(
    @SerializedName("user") val user: UserSummaryDto,
    @SerializedName("access_token") val accessToken: String,
    @SerializedName("refresh_token") val refreshToken: String,
    @SerializedName("token_type") val tokenType: String = "Bearer",
    @SerializedName("access_expires_at") val accessExpiresAt: Long,
    @SerializedName("refresh_expires_at") val refreshExpiresAt: Long,
)

// --- Devices & Settings (matches backend/api/src/routes/devices.rs) ---

data class DeviceDto(
    @SerializedName("id") val id: String,
    @SerializedName("user_id") val userId: String? = null,
    @SerializedName("device_fingerprint") val deviceFingerprint: String,
    @SerializedName("device_name") val deviceName: String,
    @SerializedName("manufacturer") val manufacturer: String? = null,
    @SerializedName("model") val model: String? = null,
    @SerializedName("android_api_level") val androidApiLevel: Int? = null,
    @SerializedName("app_version") val appVersion: String,
    @SerializedName("is_active") val isActive: Boolean = true,
    @SerializedName("last_seen_at") val lastSeenAt: String? = null,
)

data class RegisterDeviceRequest(
    @SerializedName("device_fingerprint") val deviceFingerprint: String,
    @SerializedName("device_name") val deviceName: String,
    @SerializedName("manufacturer") val manufacturer: String? = null,
    @SerializedName("model") val model: String? = null,
    @SerializedName("android_api_level") val androidApiLevel: Int? = null,
    @SerializedName("app_version") val appVersion: String,
)

data class UserSettingsDto(
    @SerializedName("user_id") val userId: String? = null,
    @SerializedName("call_protection_enabled") val callProtectionEnabled: Boolean,
    @SerializedName("sms_protection_enabled") val smsProtectionEnabled: Boolean,
    @SerializedName("malware_scan_enabled") val malwareScanEnabled: Boolean,
    @SerializedName("privacy_monitor_enabled") val privacyMonitorEnabled: Boolean,
    @SerializedName("dns_filtering_enabled") val dnsFilteringEnabled: Boolean,
    @SerializedName("auto_block_high_risk_calls") val autoBlockHighRiskCalls: Boolean,
    @SerializedName("alert_min_risk_level") val alertMinRiskLevel: String = "suspicious",
    @SerializedName("share_anonymized_telemetry") val shareAnonymizedTelemetry: Boolean = false,
    @SerializedName("data_retention_days") val dataRetentionDays: Int = 30,
)

data class UpdateUserSettingsRequest(
    @SerializedName("call_protection_enabled") val callProtectionEnabled: Boolean,
    @SerializedName("sms_protection_enabled") val smsProtectionEnabled: Boolean,
    @SerializedName("malware_scan_enabled") val malwareScanEnabled: Boolean,
    @SerializedName("privacy_monitor_enabled") val privacyMonitorEnabled: Boolean,
    @SerializedName("dns_filtering_enabled") val dnsFilteringEnabled: Boolean,
    @SerializedName("auto_block_high_risk_calls") val autoBlockHighRiskCalls: Boolean,
    @SerializedName("alert_min_risk_level") val alertMinRiskLevel: String = "suspicious",
    @SerializedName("share_anonymized_telemetry") val shareAnonymizedTelemetry: Boolean = false,
    @SerializedName("data_retention_days") val dataRetentionDays: Int = 30,
)

// --- Call Protection (matches backend/api/src/routes/calls.rs) ---

data class AnalyzeCallRequest(
    @SerializedName("phone_number") val phoneNumber: String,
    @SerializedName("default_country_code") val defaultCountryCode: String? = null,
    @SerializedName("caller_display_name") val callerDisplayName: String? = null,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class CallAnalyzeResponse(
    @SerializedName("normalized_number") val normalizedNumber: String,
    @SerializedName("country_code") val countryCode: String? = null,
    @SerializedName("assessment") val assessment: RiskAssessmentDto,
    @SerializedName("indicators") val indicators: List<IndicatorDto> = emptyList(),
)

data class PhoneReputationRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("e164_number") val e164Number: String,
    @SerializedName("country_code") val countryCode: String? = null,
    @SerializedName("threat_category") val threatCategory: String,
    @SerializedName("risk_score") val riskScore: Int,
    @SerializedName("risk_level") val riskLevel: String,
    @SerializedName("confidence_level") val confidenceLevel: String,
    @SerializedName("report_count") val reportCount: Int,
)

data class ReputationLookupResponse(
    @SerializedName("normalized_number") val normalizedNumber: String,
    @SerializedName("found") val found: Boolean,
    @SerializedName("reputation") val reputation: PhoneReputationRowDto? = null,
)

data class ReportCallRequest(
    @SerializedName("phone_number") val phoneNumber: String,
    @SerializedName("default_country_code") val defaultCountryCode: String? = null,
    @SerializedName("category") val category: String,
    @SerializedName("notes") val notes: String? = null,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class ThreatReportRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("indicator_type") val indicatorType: String,
    @SerializedName("threat_category") val threatCategory: String,
    @SerializedName("moderation_status") val moderationStatus: String,
)

data class ReportCallResponse(
    @SerializedName("report") val report: ThreatReportRowDto,
    @SerializedName("reputation") val reputation: PhoneReputationRowDto,
)

data class PhoneListEntryDto(
    @SerializedName("id") val id: String? = null,
    @SerializedName("user_id") val userId: String? = null,
    @SerializedName("phone_e164") val phoneE164: String,
    @SerializedName("list_type") val listType: String,
    @SerializedName("note") val note: String? = null,
    @SerializedName("created_at") val createdAt: String? = null,
)

data class UpsertPhoneListRequest(
    @SerializedName("phone_number") val phoneNumber: String,
    @SerializedName("default_country_code") val defaultCountryCode: String? = null,
    @SerializedName("list_type") val listType: String,
    @SerializedName("note") val note: String? = null,
)

// --- SMS & URL Protection (matches backend/api/src/routes/sms.rs) ---

data class AnalyzeSmsRequest(
    @SerializedName("sender") val sender: String,
    @SerializedName("body") val body: String,
    @SerializedName("sender_reputation_score") val senderReputationScore: Int? = null,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class SmsAnalyzeResponse(
    @SerializedName("message_sha256") val messageSha256: String,
    @SerializedName("sender_sha256") val senderSha256: String? = null,
    @SerializedName("redacted_preview") val redactedPreview: String? = null,
    @SerializedName("extracted_domains") val extractedDomains: List<String> = emptyList(),
    @SerializedName("assessment") val assessment: RiskAssessmentDto,
    @SerializedName("indicators") val indicators: List<IndicatorDto> = emptyList(),
)

data class AnalyzeUrlRequest(
    @SerializedName("url") val url: String,
    @SerializedName("check_upstream_feeds") val checkUpstreamFeeds: Boolean = false,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class FeedCheckNoteDto(
    @SerializedName("provider") val provider: String,
    @SerializedName("status") val status: String,
    @SerializedName("malicious") val malicious: Boolean? = null,
)

data class UrlAnalyzeApiResponse(
    @SerializedName("canonical_url") val canonicalUrl: String,
    @SerializedName("domain") val domain: String,
    @SerializedName("url_sha256") val urlSha256: String,
    @SerializedName("assessment") val assessment: RiskAssessmentDto,
    @SerializedName("indicators") val indicators: List<IndicatorDto> = emptyList(),
    @SerializedName("cache_hit") val cacheHit: Boolean = false,
    @SerializedName("upstream_checks") val upstreamChecks: List<FeedCheckNoteDto> = emptyList(),
)

// --- Malware Analysis (matches backend/api/src/routes/malware.rs) ---

data class SubmitMalwareScanRequest(
    @SerializedName("file_name") val fileName: String? = null,
    @SerializedName("apk_base64") val apkBase64: String,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class SubmitMalwareScanResponse(
    @SerializedName("scan_id") val scanId: String,
    @SerializedName("job_id") val jobId: String,
    @SerializedName("status") val status: String,
    @SerializedName("sha256") val sha256: String,
    @SerializedName("size_bytes") val sizeBytes: Long,
    @SerializedName("known_signature_match") val knownSignatureMatch: Boolean = false,
    @SerializedName("matched_family") val matchedFamily: String? = null,
    @SerializedName("queued_for_worker") val queuedForWorker: Boolean = false,
    @SerializedName("object_storage_configured") val objectStorageConfigured: Boolean = false,
)

data class ScanHistoryRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("scan_type") val scanType: String,
    @SerializedName("status") val status: String,
    @SerializedName("target_sha256") val targetSha256: String,
    @SerializedName("target_label") val targetLabel: String? = null,
    @SerializedName("risk_score") val riskScore: Int? = null,
    @SerializedName("risk_level") val riskLevel: String? = null,
    @SerializedName("threat_category") val threatCategory: String? = null,
    @SerializedName("confidence_level") val confidenceLevel: String? = null,
    @SerializedName("recommended_action") val recommendedAction: String? = null,
    @SerializedName("error_message") val errorMessage: String? = null,
    @SerializedName("created_at") val createdAt: String,
)

data class MalwareSignatureRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("rule_id") val ruleId: String,
    @SerializedName("rule_name") val ruleName: String,
    @SerializedName("signature_type") val signatureType: String,
    @SerializedName("malware_family") val malwareFamily: String? = null,
    @SerializedName("severity") val severity: String,
    @SerializedName("version") val version: String,
)

// --- Privacy & Spyware (matches backend/api/src/routes/privacy.rs) ---

data class PrivacyAnalyzeRequest(
    @SerializedName("package_name") val packageName: String,
    @SerializedName("permissions") val permissions: List<String> = emptyList(),
    @SerializedName("accessibility_enabled") val accessibilityEnabled: Boolean = false,
    @SerializedName("device_admin_enabled") val deviceAdminEnabled: Boolean = false,
    @SerializedName("hidden_launcher_icon") val hiddenLauncherIcon: Boolean = false,
    @SerializedName("unknown_installer_source") val unknownInstallerSource: Boolean = false,
    @SerializedName("persistent_background_activity") val persistentBackgroundActivity: Boolean = false,
    @SerializedName("android_api_level") val androidApiLevel: Int? = null,
    @SerializedName("device_id") val deviceId: String? = null,
)

data class PrivacyAnalyzeResponse(
    @SerializedName("package_name") val packageName: String,
    @SerializedName("assessment") val assessment: RiskAssessmentDto,
    @SerializedName("indicators") val indicators: List<IndicatorDto> = emptyList(),
    @SerializedName("limitations") val limitations: List<PlatformLimitationDto> = emptyList(),
)

// --- Threat Intelligence (matches backend/api/src/routes/intelligence.rs) ---

data class IntelligenceVersionInfoDto(
    @SerializedName("source_id") val sourceId: String,
    @SerializedName("source_key") val sourceKey: String,
    @SerializedName("display_name") val displayName: String,
    @SerializedName("feed_version") val feedVersion: String? = null,
    @SerializedName("last_synced_at") val lastSyncedAt: String? = null,
)

data class ProviderStatusDto(
    @SerializedName("provider") val provider: String,
    @SerializedName("enabled") val enabled: Boolean,
    @SerializedName("optional") val optional: Boolean = true,
)

data class IntelligenceVersionResponseDto(
    @SerializedName("feeds") val feeds: List<IntelligenceVersionInfoDto> = emptyList(),
    @SerializedName("configured_providers") val configuredProviders: List<ProviderStatusDto> = emptyList(),
)

data class IntelligenceUpdateRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("source_id") val sourceId: String,
    @SerializedName("feed_version") val feedVersion: String,
    @SerializedName("status") val status: String,
    @SerializedName("records_added") val recordsAdded: Int = 0,
    @SerializedName("records_updated") val recordsUpdated: Int = 0,
    @SerializedName("records_removed") val recordsRemoved: Int = 0,
    @SerializedName("payload_sha256") val payloadSha256: String? = null,
    @SerializedName("error_message") val errorMessage: String? = null,
    @SerializedName("started_at") val startedAt: String,
    @SerializedName("completed_at") val completedAt: String? = null,
)

data class ProviderSyncOutcomeDto(
    @SerializedName("provider") val provider: String,
    @SerializedName("status") val status: String,
    @SerializedName("records_fetched") val recordsFetched: Int = 0,
    @SerializedName("message") val message: String? = null,
)

// --- Dashboard (matches backend/api/src/routes/dashboard.rs) ---

data class DashboardOverviewDto(
    @SerializedName("total_events") val totalEvents: Long = 0L,
    @SerializedName("high_risk_events") val highRiskEvents: Long = 0L,
    @SerializedName("suspicious_events") val suspiciousEvents: Long = 0L,
    @SerializedName("total_scans") val totalScans: Long = 0L,
    @SerializedName("active_devices") val activeDevices: Long = 0L,
    @SerializedName("unread_notifications") val unreadNotifications: Long = 0L,
    @SerializedName("latest_feed_version") val latestFeedVersion: String? = null,
)

data class NotificationRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("severity") val severity: String,
    @SerializedName("title") val title: String,
    @SerializedName("body") val body: String,
    @SerializedName("read_at") val readAt: String? = null,
    @SerializedName("created_at") val createdAt: String,
)

data class DashboardOverviewResponseDto(
    @SerializedName("summary") val summary: DashboardOverviewDto,
    @SerializedName("recent_notifications") val recentNotifications: List<NotificationRowDto> = emptyList(),
)

data class SecurityEventRowDto(
    @SerializedName("id") val id: String,
    @SerializedName("event_type") val eventType: String,
    @SerializedName("threat_category") val threatCategory: String,
    @SerializedName("risk_score") val riskScore: Int,
    @SerializedName("risk_level") val riskLevel: String,
    @SerializedName("confidence_level") val confidenceLevel: String,
    @SerializedName("recommended_action") val recommendedAction: String,
    @SerializedName("created_at") val createdAt: String,
)

data class HistoryResponseDto(
    @SerializedName("scans") val scans: List<ScanHistoryRowDto> = emptyList(),
    @SerializedName("events") val events: List<SecurityEventRowDto> = emptyList(),
)

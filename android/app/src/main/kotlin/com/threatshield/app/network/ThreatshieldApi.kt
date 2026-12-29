package com.threatshield.app.network

import retrofit2.Call
import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.PUT
import retrofit2.http.Path
import retrofit2.http.Query

/**
 * Retrofit contract matching Threatshield's backend `/api/v1` router 1:1.
 *
 * Notice: Axum 0.7 `:scan_id` corresponds to Retrofit `{scan_id}`.
 */
interface ThreatshieldApi {

    // --- Authentication ---
    @POST("api/v1/auth/register")
    suspend fun register(@Body request: RegisterRequest): ApiResponseDto<AuthResponseDto>

    @POST("api/v1/auth/login")
    suspend fun login(@Body request: LoginRequest): ApiResponseDto<AuthResponseDto>

    @POST("api/v1/auth/refresh")
    suspend fun refresh(@Body request: RefreshTokenRequest): ApiResponseDto<AuthResponseDto>

    @POST("api/v1/auth/refresh")
    fun refreshBlocking(@Body request: RefreshTokenRequest): Call<ApiResponseDto<AuthResponseDto>>

    @POST("api/v1/auth/logout")
    suspend fun logout(@Body request: LogoutRequest): ApiResponseDto<Map<String, Any>>

    // --- Devices & Settings ---
    @GET("api/v1/devices")
    suspend fun listDevices(): ApiResponseDto<List<DeviceDto>>

    @POST("api/v1/devices")
    suspend fun registerDevice(@Body request: RegisterDeviceRequest): ApiResponseDto<DeviceDto>

    @GET("api/v1/settings")
    suspend fun getSettings(): ApiResponseDto<UserSettingsDto>

    @PUT("api/v1/settings")
    suspend fun updateSettings(@Body request: UpdateUserSettingsRequest): ApiResponseDto<UserSettingsDto>

    // --- Call Protection ---
    @POST("api/v1/calls/analyze")
    suspend fun analyzeCall(@Body request: AnalyzeCallRequest): ApiResponseDto<CallAnalyzeResponse>

    @GET("api/v1/calls/reputation")
    suspend fun getCallReputation(
        @Query("phone") phone: String,
        @Query("default_country_code") defaultCountryCode: String? = null,
    ): ApiResponseDto<ReputationLookupResponse>

    @POST("api/v1/calls/report")
    suspend fun reportCall(@Body request: ReportCallRequest): ApiResponseDto<ReportCallResponse>

    @GET("api/v1/calls/lists")
    suspend fun listPhoneLists(
        @Query("list_type") listType: String? = null,
    ): ApiResponseDto<List<PhoneListEntryDto>>

    @POST("api/v1/calls/lists")
    suspend fun upsertPhoneList(@Body request: UpsertPhoneListRequest): ApiResponseDto<PhoneListEntryDto>

    @DELETE("api/v1/calls/lists")
    suspend fun deletePhoneList(
        @Query("phone") phone: String,
        @Query("default_country_code") defaultCountryCode: String? = null,
    ): ApiResponseDto<Map<String, Any>>

    // --- SMS & URL Protection ---
    @POST("api/v1/sms/analyze")
    suspend fun analyzeSms(@Body request: AnalyzeSmsRequest): ApiResponseDto<SmsAnalyzeResponse>

    @POST("api/v1/urls/analyze")
    suspend fun analyzeUrl(@Body request: AnalyzeUrlRequest): ApiResponseDto<UrlAnalyzeApiResponse>

    // --- Malware Analysis ---
    @POST("api/v1/malware/scan")
    suspend fun submitMalwareScan(@Body request: SubmitMalwareScanRequest): ApiResponseDto<SubmitMalwareScanResponse>

    @GET("api/v1/malware/scan/{scan_id}")
    suspend fun getMalwareScanStatus(@Path("scan_id") scanId: String): ApiResponseDto<ScanHistoryRowDto>

    @GET("api/v1/malware/signatures")
    suspend fun getMalwareSignatures(
        @Query("limit") limit: Int = 200,
    ): ApiResponseDto<List<MalwareSignatureRowDto>>

    // --- Privacy & Spyware ---
    @POST("api/v1/privacy/analyze")
    suspend fun analyzePrivacy(@Body request: PrivacyAnalyzeRequest): ApiResponseDto<PrivacyAnalyzeResponse>

    @GET("api/v1/privacy/reports")
    suspend fun getPrivacyReports(
        @Query("limit") limit: Int = 50,
        @Query("offset") offset: Int = 0,
    ): ApiResponseDto<List<SecurityEventRowDto>>

    // --- Threat Intelligence ---
    @GET("api/v1/intelligence/version")
    suspend fun getIntelligenceVersion(): ApiResponseDto<IntelligenceVersionResponseDto>

    @GET("api/v1/intelligence/updates")
    suspend fun getIntelligenceUpdates(
        @Query("limit") limit: Int = 50,
    ): ApiResponseDto<List<IntelligenceUpdateRowDto>>

    @POST("api/v1/intelligence/sync")
    suspend fun triggerIntelligenceSync(): ApiResponseDto<List<ProviderSyncOutcomeDto>>

    // --- Dashboard ---
    @GET("api/v1/dashboard/overview")
    suspend fun getDashboardOverview(): ApiResponseDto<DashboardOverviewResponseDto>

    @GET("api/v1/dashboard/threats")
    suspend fun getDashboardThreats(
        @Query("limit") limit: Int = 50,
        @Query("offset") offset: Int = 0,
    ): ApiResponseDto<List<SecurityEventRowDto>>

    @GET("api/v1/dashboard/history")
    suspend fun getDashboardHistory(
        @Query("limit") limit: Int = 50,
        @Query("offset") offset: Int = 0,
    ): ApiResponseDto<HistoryResponseDto>
}

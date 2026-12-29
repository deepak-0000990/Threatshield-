package com.threatshield.app.network

import com.threatshield.db.ThreatPreferencesState
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

/**
 * Constructs Threatshield Retrofit API clients with strict timeouts, Bearer injection,
 * and automatic refresh-token rotation.
 *
 * Security note: HTTP body/header logging interceptors are intentionally omitted so
 * tokens, passwords, and submitted messages are never emitted to Logcat.
 */
object NetworkClientFactory {

    private const val CONNECT_TIMEOUT_SECONDS = 15L
    private const val READ_TIMEOUT_SECONDS = 30L
    private const val WRITE_TIMEOUT_SECONDS = 30L

    fun createApi(
        baseUrl: String,
        tokenStore: TokenStore,
    ): ThreatshieldApi {
        val normalizedUrl = ThreatPreferencesState.normalizeBaseUrl(baseUrl)

        val refreshClient = OkHttpClient.Builder()
            .connectTimeout(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(READ_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(WRITE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .build()

        val refreshApi = Retrofit.Builder()
            .baseUrl(normalizedUrl)
            .client(refreshClient)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(ThreatshieldApi::class.java)

        val authenticator = TokenRefreshAuthenticator(tokenStore) { refreshToken ->
            val response = refreshApi.refreshBlocking(RefreshTokenRequest(refreshToken)).execute()
            if (response.isSuccessful) response.body()?.data else null
        }

        val mainClient = OkHttpClient.Builder()
            .connectTimeout(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(READ_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .writeTimeout(WRITE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .addInterceptor(AuthInterceptor(tokenStore))
            .authenticator(authenticator)
            .build()

        return Retrofit.Builder()
            .baseUrl(normalizedUrl)
            .client(mainClient)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(ThreatshieldApi::class.java)
    }
}

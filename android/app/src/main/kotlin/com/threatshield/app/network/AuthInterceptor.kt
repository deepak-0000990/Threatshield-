package com.threatshield.app.network

import okhttp3.Interceptor
import okhttp3.Response

/**
 * Injects the current Bearer access token on outgoing API requests.
 *
 * Security rule: never logs Authorization headers or tokens.
 */
class AuthInterceptor(
    private val tokenStore: TokenStore,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val path = original.url.encodedPath

        // Do not attach stale bearer tokens to unauthenticated auth endpoints.
        if (path.endsWith("/auth/login") ||
            path.endsWith("/auth/register") ||
            path.endsWith("/auth/refresh")
        ) {
            return chain.proceed(original)
        }

        val token = tokenStore.getAccessToken()
        if (token.isNullOrBlank()) {
            return chain.proceed(original)
        }

        val authenticated = original.newBuilder()
            .header("Authorization", "Bearer $token")
            .build()
        return chain.proceed(authenticated)
    }
}

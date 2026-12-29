package com.threatshield.app.network

import okhttp3.Authenticator
import okhttp3.Request
import okhttp3.Response
import okhttp3.Route

/**
 * Thread-safe OkHttp [Authenticator] implementing JWT refresh-token rotation.
 *
 * Guarantees:
 * - Never retries infinitely (max 2 attempts via [responseCount]).
 * - Never refreshes recursively on `/auth/refresh`, `/auth/login`, or `/auth/register`.
 * - Avoids redundant refresh calls if another concurrent request already rotated the token.
 * - Clears stored tokens when refresh fails so the UI cleanly prompts re-authentication.
 * - Never logs passwords or token values.
 */
class TokenRefreshAuthenticator(
    private val tokenStore: TokenStore,
    private val refreshCall: (String) -> AuthResponseDto?,
) : Authenticator {

    private val lock = Any()

    override fun authenticate(route: Route?, response: Response): Request? {
        val path = response.request.url.encodedPath
        if (path.endsWith("/auth/refresh") ||
            path.endsWith("/auth/login") ||
            path.endsWith("/auth/register")
        ) {
            return null
        }

        if (responseCount(response) >= MAX_AUTH_RETRIES) {
            return null
        }

        val failedToken = response.request.header("Authorization")?.removePrefix("Bearer ")?.trim()

        synchronized(lock) {
            val currentAccess = tokenStore.getAccessToken()
            // If another thread already refreshed the token while we waited, retry with it.
            if (!currentAccess.isNullOrBlank() && currentAccess != failedToken) {
                return response.request.newBuilder()
                    .header("Authorization", "Bearer $currentAccess")
                    .build()
            }

            val refreshToken = tokenStore.getRefreshToken()
            if (refreshToken.isNullOrBlank()) {
                tokenStore.clear()
                return null
            }

            val rotated = runCatching { refreshCall(refreshToken) }.getOrNull()
            if (rotated == null || rotated.accessToken.isBlank() || rotated.refreshToken.isBlank()) {
                tokenStore.clear()
                return null
            }

            tokenStore.saveTokens(rotated.accessToken, rotated.refreshToken)
            return response.request.newBuilder()
                .header("Authorization", "Bearer ${rotated.accessToken}")
                .build()
        }
    }

    private fun responseCount(response: Response): Int {
        var count = 1
        var prior = response.priorResponse
        while (prior != null) {
            count++
            prior = prior.priorResponse
        }
        return count
    }

    companion object {
        private const val MAX_AUTH_RETRIES = 2
    }
}

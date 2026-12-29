package com.threatshield.call

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Result of a local offline phone reputation lookup.
 */
data class PhoneReputationResult(
    val phoneNumberKey: String,
    val riskScore: Int,
    val category: String,
    val confidence: String,
    val recommendedAction: CallScreeningAction,
    val sourceFeed: String,
)

enum class CallScreeningAction {
    ALLOW,
    WARN,
    SILENCE,
    BLOCK,
}

/**
 * Local offline lookup contract backed by `:local-threat-db` (Room).
 *
 * Implementations must execute quickly without blocking the main thread or making
 * unbounded network calls during Telecom's screening deadline (~5 seconds).
 */
interface PhoneReputationLookup {
    suspend fun lookup(normalizedNumber: String): PhoneReputationResult?
}

/**
 * Real Android [CallScreeningService] foundation for Threatshield.
 *
 * Platform limitations & honest capability notes:
 * 1. Android only invokes [onScreenCall] when the user explicitly grants
 *    `RoleManager.ROLE_CALL_SCREENING` (API 29+) or selects Threatshield as the
 *    default Call Screening app in system settings.
 * 2. Telecom enforces a strict ~5-second response deadline; remote API lookups are
 *    intentionally NOT performed inline in this Phase 1 foundation. Only local
 *    cache lookups are consulted.
 * 3. Threatshield cannot intercept or record call audio, read carrier SS7/STIR-SHAKEN
 *    internals beyond fields Android exposes in [Call.Details], or block calls that
 *    arrive over unsupported third-party VoIP apps that bypass Telecom.
 * 4. Contacts matching and emergency numbers are always allowed by platform policy.
 */
class ThreatshieldCallScreeningService : CallScreeningService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * Optional injected local repository. Wired by the host app in Phase 2+;
     * defaults to a no-op lookup so Phase 1 never produces fake spam verdicts.
     */
    @Volatile
    var reputationLookup: PhoneReputationLookup = NoOpPhoneReputationLookup

    override fun onScreenCall(callDetails: Call.Details) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            callDetails.callDirection != Call.Details.DIRECTION_INCOMING
        ) {
            respondAllow(callDetails)
            return
        }

        val rawNumber = callDetails.handle?.schemeSpecificPart
        val normalizedNumber = normalizePhoneNumber(rawNumber)
        if (normalizedNumber == null) {
            respondAllow(callDetails)
            return
        }

        serviceScope.launch {
            val lookupResult = withTimeoutOrNull(LOOKUP_TIMEOUT_MS) {
                runCatching { reputationLookup.lookup(normalizedNumber) }.getOrNull()
            }

            if (lookupResult == null) {
                respondAllow(callDetails)
            } else {
                respondWithDecision(callDetails, lookupResult)
            }
        }
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun respondAllow(callDetails: Call.Details) {
        val builder = CallResponse.Builder()
            .setDisallowCall(false)
            .setRejectCall(false)
            .setSkipCallLog(false)
            .setSkipNotification(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setSilenceCall(false)
        }
        respondToCall(callDetails, builder.build())
    }

    private fun respondWithDecision(
        callDetails: Call.Details,
        result: PhoneReputationResult,
    ) {
        val builder = CallResponse.Builder()
        when (result.recommendedAction) {
            CallScreeningAction.ALLOW,
            CallScreeningAction.WARN,
            -> {
                builder
                    .setDisallowCall(false)
                    .setRejectCall(false)
                    .setSkipCallLog(false)
                    .setSkipNotification(false)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setSilenceCall(false)
                }
            }

            CallScreeningAction.SILENCE -> {
                builder
                    .setDisallowCall(false)
                    .setRejectCall(false)
                    .setSkipCallLog(false)
                    .setSkipNotification(false)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setSilenceCall(true)
                }
            }

            CallScreeningAction.BLOCK -> {
                builder
                    .setDisallowCall(true)
                    .setRejectCall(true)
                    .setSkipCallLog(false)
                    .setSkipNotification(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setSilenceCall(true)
                }
            }
        }
        respondToCall(callDetails, builder.build())
    }

    companion object {
        private const val LOOKUP_TIMEOUT_MS = 3_000L

        /**
         * Normalizes a dialable phone number to digits with optional leading '+'.
         * Returns null when the input is blank, private/withheld, or non-dialable.
         */
        fun normalizePhoneNumber(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val trimmed = raw.trim()
            val hasPlus = trimmed.startsWith("+")
            val digits = trimmed.filter { it.isDigit() }
            if (digits.length < 7 || digits.length > 15) return null
            return if (hasPlus) "+$digits" else digits
        }
    }
}

private object NoOpPhoneReputationLookup : PhoneReputationLookup {
    override suspend fun lookup(normalizedNumber: String): PhoneReputationResult? = null
}

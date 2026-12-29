package com.threatshield.call

/**
 * Pure-JVM abstractions so call screening precedence can be thoroughly unit tested
 * without requiring an Android runtime or SQLite instrumentation.
 */
enum class PhoneListKind {
    WHITELIST,
    BLACKLIST,
}

data class PhoneListEntry(
    val phoneNumberKey: String,
    val kind: PhoneListKind,
    val note: String? = null,
)

data class CallScreeningRecord(
    val phoneHashPrefix: String,
    val riskScore: Int,
    val riskLevel: String,
    val category: String,
    val confidence: String,
    val action: CallScreeningAction,
    val reason: String,
    val timestampEpochMs: Long,
)

interface PhoneListStore {
    suspend fun findListEntry(normalizedNumber: String): PhoneListEntry?
}

interface PhoneReputationCache {
    suspend fun findReputation(normalizedNumber: String): PhoneReputationResult?
}

interface CallEventLogger {
    suspend fun record(event: CallScreeningRecord)
}

/**
 * Coordinates local phone list precedence, offline reputation cache lookups, and
 * redacted call screening history logging.
 *
 * Precedence order (strict):
 * 1. Whitelist -> [CallScreeningAction.ALLOW]
 * 2. Blacklist -> [CallScreeningAction.BLOCK]
 * 3. Offline reputation cache:
 *    - score >= 70 -> [CallScreeningAction.BLOCK] when [autoBlockHighRisk] is true,
 *      otherwise [CallScreeningAction.SILENCE]
 *    - score in 30..69 -> [CallScreeningAction.WARN]
 *    - score < 30 -> [CallScreeningAction.ALLOW]
 * 4. Unknown -> [CallScreeningAction.ALLOW] (zero fake spam verdicts)
 */
class CallProtectionRepository(
    private val phoneListStore: PhoneListStore,
    private val reputationCache: PhoneReputationCache,
    private val eventLogger: CallEventLogger? = null,
    private val autoBlockHighRisk: Boolean = false,
    private val clockEpochMs: () -> Long = { System.currentTimeMillis() },
) : PhoneReputationLookup {

    override suspend fun lookup(normalizedNumber: String): PhoneReputationResult? {
        val clean = ThreatshieldCallScreeningService.normalizePhoneNumber(normalizedNumber) ?: return null
        val decision = evaluate(clean)
        return decision
    }

    suspend fun evaluate(rawNumber: String): PhoneReputationResult? {
        val normalized = ThreatshieldCallScreeningService.normalizePhoneNumber(rawNumber) ?: return null

        val listEntry = phoneListStore.findListEntry(normalized)
        if (listEntry?.kind == PhoneListKind.WHITELIST) {
            val result = PhoneReputationResult(
                phoneNumberKey = normalized,
                riskScore = 0,
                category = "WHITELISTED",
                confidence = "HIGH",
                recommendedAction = CallScreeningAction.ALLOW,
                sourceFeed = "user_whitelist",
            )
            logEvent(normalized, result, "LOW", "Matched user whitelist")
            return result
        }

        if (listEntry?.kind == PhoneListKind.BLACKLIST) {
            val result = PhoneReputationResult(
                phoneNumberKey = normalized,
                riskScore = 95,
                category = "USER_BLACKLISTED",
                confidence = "HIGH",
                recommendedAction = CallScreeningAction.BLOCK,
                sourceFeed = "user_blacklist",
            )
            logEvent(normalized, result, "HIGH", "Matched user blacklist")
            return result
        }

        val cached = reputationCache.findReputation(normalized) ?: return null
        val effectiveAction = when {
            cached.riskScore >= HIGH_RISK_THRESHOLD ->
                if (autoBlockHighRisk) CallScreeningAction.BLOCK else CallScreeningAction.SILENCE
            cached.riskScore >= SUSPICIOUS_THRESHOLD -> CallScreeningAction.WARN
            else -> CallScreeningAction.ALLOW
        }
        val riskLevel = when {
            cached.riskScore >= HIGH_RISK_THRESHOLD -> "HIGH"
            cached.riskScore >= SUSPICIOUS_THRESHOLD -> "SUSPICIOUS"
            else -> "LOW"
        }
        val adjusted = cached.copy(recommendedAction = effectiveAction)
        if (riskLevel != "LOW") {
            logEvent(normalized, adjusted, riskLevel, "Offline reputation cache hit (${cached.sourceFeed})")
        }
        return adjusted
    }

    private suspend fun logEvent(
        normalizedNumber: String,
        result: PhoneReputationResult,
        riskLevel: String,
        reason: String,
    ) {
        val logger = eventLogger ?: return
        val redactedSuffix = normalizedNumber.takeLast(4)
        logger.record(
            CallScreeningRecord(
                phoneHashPrefix = "****$redactedSuffix",
                riskScore = result.riskScore,
                riskLevel = riskLevel,
                category = result.category,
                confidence = result.confidence,
                action = result.recommendedAction,
                reason = reason,
                timestampEpochMs = clockEpochMs(),
            ),
        )
    }

    companion object {
        const val SUSPICIOUS_THRESHOLD = 30
        const val HIGH_RISK_THRESHOLD = 70
    }
}

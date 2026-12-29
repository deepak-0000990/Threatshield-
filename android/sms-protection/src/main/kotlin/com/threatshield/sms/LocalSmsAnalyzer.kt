package com.threatshield.sms

import java.net.URI
import java.security.MessageDigest
import java.util.Locale

enum class SmsRiskLevel {
    LOW,
    SUSPICIOUS,
    HIGH,
}

enum class SmsThreatCategory {
    BENIGN,
    SMS_PHISHING,
    FAKE_BANKING,
    OTP_PHISHING,
    DELIVERY_SCAM,
    MALICIOUS_URL,
}

enum class SmsConfidenceLevel {
    LOW,
    MEDIUM,
    HIGH,
}

enum class SmsRecommendedAction {
    ALLOW,
    WARN,
    BLOCK,
}

/**
 * Individual local heuristic indicator extracted from a message or URL.
 * Never contains raw message text or OTP digits.
 */
data class SmsIndicator(
    val code: String,
    val description: String,
    val weight: Int,
)

/**
 * Privacy-minimized result of local SMS or URL analysis.
 *
 * Notice: raw SMS message body, sender content, and query strings containing potential
 * OTPs or personal tokens are intentionally NOT retained in this object.
 */
data class SmsAnalysisResult(
    val messageSha256Prefix: String,
    val score: Int,
    val riskLevel: SmsRiskLevel,
    val category: SmsThreatCategory,
    val confidence: SmsConfidenceLevel,
    val recommendedAction: SmsRecommendedAction,
    val indicators: List<SmsIndicator>,
    val extractedDomains: List<String>,
) {
    val indicatorCount: Int get() = indicators.size
}

/**
 * Privacy-first, on-device SMS phishing and URL heuristic analyzer.
 *
 * Platform & policy notes:
 * - On Google Play, broad SMS permissions (`READ_SMS` / `RECEIVE_SMS`) are restricted
 *   to default SMS apps or approved exceptions. This analyzer works cleanly on
 *   user-submitted text, shared messages, or notification-extracted text when granted.
 * - Analysis runs strictly locally; raw SMS bodies are never logged, stored,
 *   or transmitted by default.
 * - Enforces Threatshield's multi-indicator risk rule: a single heuristic indicator
 *   alone cannot produce a [SmsRiskLevel.HIGH] verdict (score is capped at 69 with
 *   [SmsConfidenceLevel.LOW]).
 */
class LocalSmsAnalyzer(
    private val knownMaliciousDomains: Set<String> = emptySet(),
    private val suspiciousMinScore: Int = DEFAULT_SUSPICIOUS_MIN,
    private val highMinScore: Int = DEFAULT_HIGH_MIN,
) {
    private val normalizedBlocklist: Set<String> =
        knownMaliciousDomains.mapTo(mutableSetOf()) { it.trim().lowercase(Locale.ROOT) }

    init {
        require(suspiciousMinScore in 1..99) { "suspiciousMinScore must be between 1 and 99" }
        require(highMinScore in (suspiciousMinScore + 1)..100) {
            "highMinScore must be greater than suspiciousMinScore and at most 100"
        }
    }

    /**
     * Analyzes [messageBody] locally without storing raw text in the returned result.
     */
    fun analyze(messageBody: String): SmsAnalysisResult {
        val hashPrefix = sha256Prefix(messageBody)
        if (messageBody.isBlank()) {
            return emptyResult(hashPrefix)
        }

        val normalized = messageBody.lowercase(Locale.ROOT)
        val indicators = mutableListOf<SmsIndicator>()
        val extractedDomains = extractDomains(messageBody)

        // Domain & URL heuristics
        if (extractedDomains.any { it in normalizedBlocklist }) {
            indicators += SmsIndicator(
                code = "KNOWN_BAD_DOMAIN",
                description = "Contains a domain present in the local threat blocklist",
                weight = 60,
            )
        }

        if (extractedDomains.any { isIpLiteralHost(it) }) {
            indicators += SmsIndicator(
                code = "IP_LITERAL_URL",
                description = "Contains a link targeting a raw IP address instead of a domain name",
                weight = 35,
            )
        }

        if (extractedDomains.any { it in URL_SHORTENER_DOMAINS }) {
            indicators += SmsIndicator(
                code = "SHORTENED_URL",
                description = "Contains a shortened URL that obscures the final destination",
                weight = 20,
            )
        }

        if (extractedDomains.any { hasSuspiciousTld(it) }) {
            indicators += SmsIndicator(
                code = "SUSPICIOUS_TLD",
                description = "Contains a link using a top-level domain frequently abused in phishing",
                weight = 22,
            )
        }

        if (extractedDomains.any { it.contains("xn--") }) {
            indicators += SmsIndicator(
                code = "PUNYCODE_DOMAIN",
                description = "Contains an internationalized punycode domain often used in lookalike attacks",
                weight = 25,
            )
        }

        // Social-engineering & phishing intent heuristics
        val hasUrgency = URGENCY_TERMS.any { normalized.contains(it) }
        if (hasUrgency) {
            indicators += SmsIndicator(
                code = "URGENCY_LANGUAGE",
                description = "Uses urgent or threat-based language encouraging immediate action",
                weight = 20,
            )
        }

        val hasOtpLure = OTP_PHISHING_TERMS.any { normalized.contains(it) }
        if (hasOtpLure && extractedDomains.isNotEmpty()) {
            indicators += SmsIndicator(
                code = "OTP_WITH_LINK",
                description = "Combines verification/OTP wording with an external link",
                weight = 35,
            )
        } else if (hasOtpLure && OTP_SHARE_TERMS.any { normalized.contains(it) }) {
            indicators += SmsIndicator(
                code = "OTP_SHARING_REQUEST",
                description = "Requests sharing a one-time passcode or verification code",
                weight = 40,
            )
        }

        val hasBankingLure = BANKING_TERMS.any { normalized.contains(it) }
        if (hasBankingLure && (extractedDomains.isNotEmpty() || hasUrgency)) {
            indicators += SmsIndicator(
                code = "BANKING_LURE",
                description = "References banking or account suspension alongside risk signals",
                weight = 30,
            )
        }

        val hasDeliveryLure = DELIVERY_TERMS.any { normalized.contains(it) }
        if (hasDeliveryLure && extractedDomains.isNotEmpty()) {
            indicators += SmsIndicator(
                code = "DELIVERY_SCAM_PATTERN",
                description = "Combines parcel/delivery wording with an external link",
                weight = 28,
            )
        }

        val hasCredentialRequest = CREDENTIAL_TERMS.any { normalized.contains(it) }
        if (hasCredentialRequest) {
            indicators += SmsIndicator(
                code = "CREDENTIAL_REQUEST",
                description = "Requests sensitive account credentials or payment card details",
                weight = 35,
            )
        }

        return finalizeResult(hashPrefix, indicators, extractedDomains, forceUrlCategory = false)
    }

    /**
     * Standalone local URL reputation check stripping query parameters and user-info
     * secrets from the returned result.
     */
    fun analyzeUrl(rawUrl: String): SmsAnalysisResult {
        val hashPrefix = sha256Prefix(rawUrl)
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            return emptyResult(hashPrefix)
        }

        val defangedFixed = trimmed
            .replace(Regex("^hxxps?://", RegexOption.IGNORE_CASE)) {
                if (it.value.lowercase(Locale.ROOT).startsWith("hxxps")) "https://" else "http://"
            }
            .trimEnd('.', ',', '!', '?', ';', ':', ')', ']', '>')

        val withScheme = if (defangedFixed.startsWith("http://", ignoreCase = true) ||
            defangedFixed.startsWith("https://", ignoreCase = true)
        ) {
            defangedFixed
        } else {
            "https://$defangedFixed"
        }

        val uri = runCatching { URI(withScheme) }.getOrNull()
        val host = uri?.host?.trimEnd('.')?.lowercase(Locale.ROOT)
        if (host.isNullOrBlank()) {
            return emptyResult(hashPrefix)
        }

        val indicators = mutableListOf<SmsIndicator>()
        if (host in normalizedBlocklist) {
            indicators += SmsIndicator(
                code = "KNOWN_BAD_DOMAIN",
                description = "Domain matches local Threatshield blocklist",
                weight = 60,
            )
        }
        if (isIpLiteralHost(host)) {
            indicators += SmsIndicator(
                code = "IP_LITERAL_URL",
                description = "Uses a raw IP address instead of a domain name",
                weight = 35,
            )
        }
        if (host in URL_SHORTENER_DOMAINS) {
            indicators += SmsIndicator(
                code = "SHORTENED_URL",
                description = "Shortened link conceals the real destination",
                weight = 20,
            )
        }
        if (hasSuspiciousTld(host)) {
            indicators += SmsIndicator(
                code = "SUSPICIOUS_TLD",
                description = "Uses a TLD commonly abused in phishing campaigns",
                weight = 22,
            )
        }
        if (!uri.rawUserInfo.isNullOrEmpty()) {
            indicators += SmsIndicator(
                code = "CREDENTIAL_IN_URL",
                description = "Embeds '@' userinfo syntax often used to spoof destinations",
                weight = 35,
            )
        }
        if (host.contains("xn--")) {
            indicators += SmsIndicator(
                code = "PUNYCODE_DOMAIN",
                description = "Uses punycode encoding that can disguise lookalike characters",
                weight = 25,
            )
        }
        if (host.split('.').size >= 5) {
            indicators += SmsIndicator(
                code = "EXCESSIVE_SUBDOMAINS",
                description = "Contains unusually deep subdomain nesting",
                weight = 20,
            )
        }
        val pathLower = uri.rawPath.orEmpty().lowercase(Locale.ROOT)
        if (PHISHING_PATH_KEYWORDS.any { pathLower.contains(it) } &&
            indicators.isNotEmpty()
        ) {
            indicators += SmsIndicator(
                code = "PHISHING_PATH_KEYWORD",
                description = "Combines suspicious host traits with sensitive login/verification path",
                weight = 20,
            )
        }

        return finalizeResult(hashPrefix, indicators, listOf(host), forceUrlCategory = true)
    }

    /**
     * Extracts normalized hostnames only (no path or query parameters) to prevent
     * leaking OTPs, session tokens, or personal identifiers embedded in URLs.
     */
    internal fun extractDomains(text: String): List<String> {
        val matches = URL_REGEX.findAll(text)
        val hosts = linkedSetOf<String>()
        for (match in matches) {
            val cleaned = match.value
                .replace(Regex("^hxxps?://", RegexOption.IGNORE_CASE)) {
                    if (it.value.lowercase(Locale.ROOT).startsWith("hxxps")) "https://" else "http://"
                }
                .trimEnd('.', ',', '!', '?', ';', ':', ')', ']', '>')

            val candidate = if (cleaned.startsWith("http://", ignoreCase = true) ||
                cleaned.startsWith("https://", ignoreCase = true)
            ) {
                cleaned
            } else {
                "https://$cleaned"
            }

            val host = runCatching { URI(candidate).host }.getOrNull()
                ?.trimEnd('.')
                ?.lowercase(Locale.ROOT)

            if (!host.isNullOrBlank()) {
                hosts.add(host)
            }
        }
        return hosts.toList()
    }

    private fun emptyResult(hashPrefix: String) = SmsAnalysisResult(
        messageSha256Prefix = hashPrefix,
        score = 0,
        riskLevel = SmsRiskLevel.LOW,
        category = SmsThreatCategory.BENIGN,
        confidence = SmsConfidenceLevel.LOW,
        recommendedAction = SmsRecommendedAction.ALLOW,
        indicators = emptyList(),
        extractedDomains = emptyList(),
    )

    private fun finalizeResult(
        hashPrefix: String,
        indicators: List<SmsIndicator>,
        extractedDomains: List<String>,
        forceUrlCategory: Boolean,
    ): SmsAnalysisResult {
        // Multi-indicator policy: a single indicator cannot classify High risk.
        val rawSum = indicators.sumOf { it.weight }.coerceAtMost(100)
        val finalScore = if (indicators.size <= 1) {
            rawSum.coerceAtMost(highMinScore - 1)
        } else {
            rawSum
        }

        val riskLevel = when {
            finalScore >= highMinScore -> SmsRiskLevel.HIGH
            finalScore >= suspiciousMinScore -> SmsRiskLevel.SUSPICIOUS
            else -> SmsRiskLevel.LOW
        }

        val confidence = when {
            indicators.size >= 3 -> SmsConfidenceLevel.HIGH
            indicators.size == 2 -> SmsConfidenceLevel.MEDIUM
            else -> SmsConfidenceLevel.LOW
        }

        val category = classifyCategory(indicators, riskLevel, forceUrlCategory)
        val recommendedAction = when (riskLevel) {
            SmsRiskLevel.HIGH -> SmsRecommendedAction.BLOCK
            SmsRiskLevel.SUSPICIOUS -> SmsRecommendedAction.WARN
            SmsRiskLevel.LOW -> SmsRecommendedAction.ALLOW
        }

        return SmsAnalysisResult(
            messageSha256Prefix = hashPrefix,
            score = finalScore,
            riskLevel = riskLevel,
            category = category,
            confidence = confidence,
            recommendedAction = recommendedAction,
            indicators = indicators,
            extractedDomains = extractedDomains,
        )
    }

    private fun classifyCategory(
        indicators: List<SmsIndicator>,
        riskLevel: SmsRiskLevel,
        forceUrlCategory: Boolean,
    ): SmsThreatCategory {
        if (riskLevel == SmsRiskLevel.LOW) return SmsThreatCategory.BENIGN
        if (forceUrlCategory) return SmsThreatCategory.MALICIOUS_URL
        val codes = indicators.mapTo(mutableSetOf()) { it.code }
        return when {
            "OTP_WITH_LINK" in codes || "OTP_SHARING_REQUEST" in codes -> SmsThreatCategory.OTP_PHISHING
            "BANKING_LURE" in codes -> SmsThreatCategory.FAKE_BANKING
            "DELIVERY_SCAM_PATTERN" in codes -> SmsThreatCategory.DELIVERY_SCAM
            "KNOWN_BAD_DOMAIN" in codes || "IP_LITERAL_URL" in codes -> SmsThreatCategory.MALICIOUS_URL
            else -> SmsThreatCategory.SMS_PHISHING
        }
    }

    private fun isIpLiteralHost(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            val value = part.toIntOrNull()
            value != null && value in 0..255
        }
    }

    private fun hasSuspiciousTld(host: String): Boolean {
        val lastDot = host.lastIndexOf('.')
        if (lastDot == -1 || lastDot == host.lastIndex) return false
        val tld = host.substring(lastDot + 1)
        return tld in SUSPICIOUS_TLDS
    }

    private fun sha256Prefix(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        val hex = StringBuilder(digest.size * 2)
        for (byte in digest) {
            hex.append(HEX_CHARS[(byte.toInt() ushr 4) and 0x0F])
            hex.append(HEX_CHARS[byte.toInt() and 0x0F])
        }
        return hex.substring(0, HASH_PREFIX_LENGTH)
    }

    companion object {
        const val DEFAULT_SUSPICIOUS_MIN = 30
        const val DEFAULT_HIGH_MIN = 70
        private const val HASH_PREFIX_LENGTH = 12
        private const val HEX_CHARS = "0123456789abcdef"

        private val URL_REGEX = Regex(
            pattern = """(?i)\b(?:https?|hxxps?)://[^\s<>"]+""",
        )

        private val URL_SHORTENER_DOMAINS = setOf(
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "rb.gy",
            "is.gd",
            "cutt.ly",
            "shorturl.at",
        )

        private val SUSPICIOUS_TLDS = setOf(
            "xyz",
            "top",
            "click",
            "zip",
            "mov",
            "gq",
            "tk",
            "ml",
            "cf",
        )

        private val PHISHING_PATH_KEYWORDS = listOf(
            "login",
            "signin",
            "verify",
            "kyc",
            "otp",
            "reset",
            "password",
            "wallet",
            "secure",
        )

        private val URGENCY_TERMS = listOf(
            "urgent",
            "immediately",
            "suspended",
            "locked",
            "final notice",
            "act now",
            "expires today",
            "within 24 hours",
        )

        private val OTP_PHISHING_TERMS = listOf(
            "otp",
            "one-time password",
            "verification code",
            "security code",
            "passcode",
        )

        private val OTP_SHARE_TERMS = listOf(
            "share",
            "send",
            "reply with",
            "tell us",
            "read out",
        )

        private val BANKING_TERMS = listOf(
            "bank",
            "kyc",
            "account",
            "debit card",
            "credit card",
            "upi",
            "wire transfer",
        )

        private val DELIVERY_TERMS = listOf(
            "parcel",
            "package",
            "delivery",
            "courier",
            "customs fee",
            "redelivery",
        )

        private val CREDENTIAL_TERMS = listOf(
            "enter your password",
            "verify your pin",
            "cvv",
            "card number",
            "confirm your identity",
        )
    }
}

package com.threatshield.sms

/**
 * Privacy & Play-policy helper utilities for SMS protection.
 *
 * Android platform & Google Play policy note:
 * - Broad SMS permissions (`READ_SMS`, `RECEIVE_SMS`) are restricted by Google Play
 *   to apps registered as the user's default SMS handler or granted a formal policy exception.
 * - Threatshield does NOT silently request `READ_SMS`/`RECEIVE_SMS`. Instead, users can
 *   paste, share, or submit suspicious messages explicitly for on-device analysis.
 * - Before any optional cloud lookup, [redactForTransmission] strips likely OTP digits,
 *   email addresses, and URL query strings so sensitive personal data never leaves the device.
 */
object SmsProtectionHelper {

    private val OTP_DIGITS_REGEX = Regex("""\b\d{4,8}\b""")
    private val EMAIL_REGEX = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")
    private val URL_QUERY_REGEX = Regex("""(https?://[^\s?#"<>]+)\?[^\s#"<>]*""", RegexOption.IGNORE_CASE)

    /**
     * Redacts OTP-like numeric sequences, email addresses, and URL query strings.
     */
    fun redactForTransmission(rawText: String): String {
        return rawText
            .replace(URL_QUERY_REGEX) { "${it.groupValues[1]}?[redacted]" }
            .replace(EMAIL_REGEX, "[email]")
            .replace(OTP_DIGITS_REGEX, "[code]")
    }

    /**
     * Produces a safe, non-sensitive summary suitable for persisting in local Room history.
     */
    fun buildRedactedSummary(result: SmsAnalysisResult): String {
        val codes = if (result.indicators.isEmpty()) {
            "no_indicators"
        } else {
            result.indicators.joinToString(",") { it.code }
        }
        return "hash:${result.messageSha256Prefix} | score:${result.score} | $codes"
    }

    /**
     * Returns true when text contains a 4–8 digit sequence resembling a one-time passcode.
     */
    fun containsOtpDigits(rawText: String): Boolean = OTP_DIGITS_REGEX.containsMatchIn(rawText)
}

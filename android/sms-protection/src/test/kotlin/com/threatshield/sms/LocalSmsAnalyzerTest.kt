package com.threatshield.sms

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalSmsAnalyzerTest {

    private val analyzer = LocalSmsAnalyzer(
        knownMaliciousDomains = setOf("bad-domain.example"),
    )

    @Test
    fun benignMessageScoresLow() {
        val result = analyzer.analyze("Hey, are we still meeting for lunch at 1pm?")

        assertEquals(0, result.score)
        assertEquals(SmsRiskLevel.LOW, result.riskLevel)
        assertEquals(SmsThreatCategory.BENIGN, result.category)
        assertEquals(SmsRecommendedAction.ALLOW, result.recommendedAction)
        assertTrue(result.extractedDomains.isEmpty())
    }

    @Test
    fun blankMessageReturnsZeroRisk() {
        val result = analyzer.analyze("   ")

        assertEquals(0, result.score)
        assertEquals(SmsRiskLevel.LOW, result.riskLevel)
        assertEquals(0, result.indicatorCount)
    }

    @Test
    fun singleIndicatorCannotClassifyHighRisk() {
        // Known bad domain alone has weight 60, and single-indicator cap keeps score < 70.
        val result = analyzer.analyze("Check https://bad-domain.example/status?token=secret123")

        assertEquals(1, result.indicatorCount)
        assertTrue("Single indicator must stay below 70, was ${result.score}", result.score < 70)
        assertEquals(SmsRiskLevel.SUSPICIOUS, result.riskLevel)
        assertEquals(SmsConfidenceLevel.LOW, result.confidence)
        assertEquals(SmsRecommendedAction.WARN, result.recommendedAction)
        // Verify query parameters / secrets are stripped from extracted domains.
        assertEquals(listOf("bad-domain.example"), result.extractedDomains)
        assertFalse(result.toString().contains("secret123"))
    }

    @Test
    fun fakeBankingPhishingScoresHighWithMultipleIndicators() {
        val rawMessage =
            "URGENT: Your bank account is suspended. Verify immediately at https://bad-domain.example/kyc"
        val result = analyzer.analyze(rawMessage)

        assertTrue("Expected high risk score >= 70, was ${result.score}", result.score >= 70)
        assertEquals(SmsRiskLevel.HIGH, result.riskLevel)
        assertEquals(SmsThreatCategory.FAKE_BANKING, result.category)
        assertEquals(SmsRecommendedAction.BLOCK, result.recommendedAction)
        assertEquals(SmsConfidenceLevel.HIGH, result.confidence)
        assertFalse(result.toString().contains("Your bank account is suspended"))
    }

    @Test
    fun otpPhishingWithShortenedLinkIsFlaggedHigh() {
        val message = "Urgent security alert: enter your OTP verification code at https://bit.ly/3xyzabc"
        val result = analyzer.analyze(message)

        // URGENCY_LANGUAGE (20) + SHORTENED_URL (20) + OTP_WITH_LINK (35) = 75
        assertEquals(75, result.score)
        assertEquals(SmsRiskLevel.HIGH, result.riskLevel)
        assertEquals(SmsThreatCategory.OTP_PHISHING, result.category)
        assertEquals(listOf("bit.ly"), result.extractedDomains)
    }

    @Test
    fun deliveryScamWithSuspiciousTldIsDetected() {
        val message = "Your parcel delivery failed due to a customs fee. Pay at https://track-parcel.xyz/pay."
        val result = analyzer.analyze(message)

        // SUSPICIOUS_TLD (22) + DELIVERY_SCAM_PATTERN (28) = 50
        assertEquals(50, result.score)
        assertEquals(SmsRiskLevel.SUSPICIOUS, result.riskLevel)
        assertEquals(SmsThreatCategory.DELIVERY_SCAM, result.category)
        assertEquals(listOf("track-parcel.xyz"), result.extractedDomains)
    }

    @Test
    fun defangedIpLiteralUrlIsExtractedSafely() {
        val message = "Urgent: login at hxxp://192.0.2.15/login?code=999999"
        val result = analyzer.analyze(message)

        // IP_LITERAL_URL (35) + URGENCY_LANGUAGE (20) = 55
        assertEquals(55, result.score)
        assertEquals(SmsRiskLevel.SUSPICIOUS, result.riskLevel)
        assertEquals(SmsThreatCategory.MALICIOUS_URL, result.category)
        assertEquals(listOf("192.0.2.15"), result.extractedDomains)
        assertFalse(result.toString().contains("999999"))
    }

    @Test
    fun analyzeUrlDetectsCredentialSpoofingAndPunycode() {
        val result = analyzer.analyzeUrl("https://bank.example@xn--pple-43d.xyz/login?token=abc")

        // SUSPICIOUS_TLD (22) + CREDENTIAL_IN_URL (35) + PUNYCODE_DOMAIN (25) + PHISHING_PATH_KEYWORD (20) -> 100
        assertEquals(100, result.score)
        assertEquals(SmsRiskLevel.HIGH, result.riskLevel)
        assertEquals(SmsThreatCategory.MALICIOUS_URL, result.category)
        assertFalse(result.toString().contains("token=abc"))
    }

    @Test
    fun analyzeUrlReturnsLowForSafeExampleDomain() {
        val result = analyzer.analyzeUrl("https://docs.example/getting-started")

        assertEquals(0, result.score)
        assertEquals(SmsRiskLevel.LOW, result.riskLevel)
        assertEquals(SmsThreatCategory.BENIGN, result.category)
        assertEquals(listOf("docs.example"), result.extractedDomains)
    }

    @Test
    fun redactionHelperStripsOtpEmailsAndQueryParams() {
        val raw = "Your code is 482910. Email victim@example.com or visit https://test.example/verify?otp=482910"
        val redacted = SmsProtectionHelper.redactForTransmission(raw)

        assertTrue(SmsProtectionHelper.containsOtpDigits(raw))
        assertFalse(redacted.contains("482910"))
        assertFalse(redacted.contains("victim@example.com"))
        assertTrue(redacted.contains("[code]"))
        assertTrue(redacted.contains("[email]"))
        assertTrue(redacted.contains("?[redacted]"))
    }

    @Test
    fun hashPrefixIsDeterministicTwelveHexChars() {
        val first = analyzer.analyze("Test message")
        val second = analyzer.analyze("Test message")

        assertEquals(12, first.messageSha256Prefix.length)
        assertEquals(first.messageSha256Prefix, second.messageSha256Prefix)
        assertTrue(first.messageSha256Prefix.all { it in "0123456789abcdef" })
    }
}

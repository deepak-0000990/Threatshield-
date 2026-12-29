package com.threatshield.db

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatPreferencesModelsTest {

    @Test
    fun defaultPreferencesKeepSensitiveCloudFeaturesOptIn() {
        val defaults = ThreatPreferencesState()

        assertFalse(defaults.onboardingCompleted)
        assertTrue(defaults.callProtectionEnabled)
        assertFalse(defaults.autoBlockHighRiskCalls)
        assertTrue(defaults.smsLocalScanningEnabled)
        assertFalse(defaults.dnsVpnProtectionEnabled)
        assertTrue(defaults.privacyAlertsEnabled)
        assertFalse(defaults.cloudReputationLookupEnabled)
        assertEquals("none", defaults.lastIntelFeedVersion)
        assertNull(defaults.userEmail)
    }

    @Test
    fun normalizeBaseUrlAppendsTrailingSlashAndHandlesBlank() {
        assertEquals(
            "https://api.threatshield.test/",
            ThreatPreferencesState.normalizeBaseUrl("  https://api.threatshield.test  "),
        )
        assertEquals(
            "https://api.threatshield.test/",
            ThreatPreferencesState.normalizeBaseUrl("https://api.threatshield.test/"),
        )
        assertEquals(
            ThreatPreferencesState.DEFAULT_API_BASE_URL,
            ThreatPreferencesState.normalizeBaseUrl("   "),
        )
    }

    @Test
    fun phoneListTypeNormalizationAcceptsCaseInsensitiveWhitelistAndBlacklist() {
        assertEquals(UserPhoneListTypes.WHITELIST, UserPhoneListTypes.normalize("whitelist"))
        assertEquals(UserPhoneListTypes.BLACKLIST, UserPhoneListTypes.normalize(" Blacklist "))
    }

    @Test(expected = IllegalArgumentException::class)
    fun phoneListTypeNormalizationRejectsUnknownValue() {
        UserPhoneListTypes.normalize("greylist")
    }
}

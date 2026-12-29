package com.threatshield.call

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CallProtectionRepositoryTest {

    private class FakePhoneListStore(
        private val entries: Map<String, PhoneListEntry> = emptyMap(),
    ) : PhoneListStore {
        override suspend fun findListEntry(normalizedNumber: String): PhoneListEntry? =
            entries[normalizedNumber]
    }

    private class FakeReputationCache(
        private val entries: Map<String, PhoneReputationResult> = emptyMap(),
    ) : PhoneReputationCache {
        override suspend fun findReputation(normalizedNumber: String): PhoneReputationResult? =
            entries[normalizedNumber]
    }

    private class RecordingEventLogger : CallEventLogger {
        val events = mutableListOf<CallScreeningRecord>()
        override suspend fun record(event: CallScreeningRecord) {
            events += event
        }
    }

    @Test
    fun whitelistTakesPrecedenceOverBlacklistAndHighRiskReputation() = runBlocking {
        val number = "+15550100111"
        val logger = RecordingEventLogger()
        val repo = CallProtectionRepository(
            phoneListStore = FakePhoneListStore(
                mapOf(number to PhoneListEntry(number, PhoneListKind.WHITELIST, "Trusted contact")),
            ),
            reputationCache = FakeReputationCache(
                mapOf(
                    number to PhoneReputationResult(
                        phoneNumberKey = number,
                        riskScore = 95,
                        category = "FRAUD_CALL",
                        confidence = "HIGH",
                        recommendedAction = CallScreeningAction.BLOCK,
                        sourceFeed = "community_feed",
                    ),
                ),
            ),
            eventLogger = logger,
            autoBlockHighRisk = true,
            clockEpochMs = { 1_700_000_000_000L },
        )

        val result = repo.evaluate("+1 (555) 010-0111")

        assertEquals(CallScreeningAction.ALLOW, result?.recommendedAction)
        assertEquals("WHITELISTED", result?.category)
        assertEquals(0, result?.riskScore)
        assertEquals(1, logger.events.size)
        assertEquals("****0111", logger.events.first().phoneHashPrefix)
    }

    @Test
    fun blacklistTakesPrecedenceOverLowRiskReputation() = runBlocking {
        val number = "+15550100222"
        val repo = CallProtectionRepository(
            phoneListStore = FakePhoneListStore(
                mapOf(number to PhoneListEntry(number, PhoneListKind.BLACKLIST)),
            ),
            reputationCache = FakeReputationCache(
                mapOf(
                    number to PhoneReputationResult(
                        phoneNumberKey = number,
                        riskScore = 5,
                        category = "BENIGN",
                        confidence = "LOW",
                        recommendedAction = CallScreeningAction.ALLOW,
                        sourceFeed = "offline_cache",
                    ),
                ),
            ),
            autoBlockHighRisk = false,
        )

        val result = repo.evaluate(number)

        assertEquals(CallScreeningAction.BLOCK, result?.recommendedAction)
        assertEquals("USER_BLACKLISTED", result?.category)
        assertEquals(95, result?.riskScore)
    }

    @Test
    fun highRiskReputationSilencesByDefaultAndBlocksWhenEnabled() = runBlocking {
        val number = "+15550100333"
        val cache = FakeReputationCache(
            mapOf(
                number to PhoneReputationResult(
                    phoneNumberKey = number,
                    riskScore = 82,
                    category = "FRAUD_CALL",
                    confidence = "HIGH",
                    recommendedAction = CallScreeningAction.BLOCK,
                    sourceFeed = "threatshield_sync",
                ),
            ),
        )

        val defaultRepo = CallProtectionRepository(FakePhoneListStore(), cache, autoBlockHighRisk = false)
        assertEquals(CallScreeningAction.SILENCE, defaultRepo.evaluate(number)?.recommendedAction)

        val autoBlockRepo = CallProtectionRepository(FakePhoneListStore(), cache, autoBlockHighRisk = true)
        assertEquals(CallScreeningAction.BLOCK, autoBlockRepo.evaluate(number)?.recommendedAction)
    }

    @Test
    fun suspiciousReputationWarnsAndLogsRedactedEvent() = runBlocking {
        val number = "+15550100444"
        val logger = RecordingEventLogger()
        val repo = CallProtectionRepository(
            phoneListStore = FakePhoneListStore(),
            reputationCache = FakeReputationCache(
                mapOf(
                    number to PhoneReputationResult(
                        phoneNumberKey = number,
                        riskScore = 45,
                        category = "SPAM_CALL",
                        confidence = "MEDIUM",
                        recommendedAction = CallScreeningAction.ALLOW,
                        sourceFeed = "offline_cache",
                    ),
                ),
            ),
            eventLogger = logger,
        )

        val result = repo.evaluate(number)

        assertEquals(CallScreeningAction.WARN, result?.recommendedAction)
        assertEquals(1, logger.events.size)
        assertEquals("SUSPICIOUS", logger.events.first().riskLevel)
        assertTrue(logger.events.first().phoneHashPrefix.startsWith("****"))
    }

    @Test
    fun unknownAndInvalidNumbersReturnNullWithoutFakeVerdicts() = runBlocking {
        val repo = CallProtectionRepository(FakePhoneListStore(), FakeReputationCache())

        assertNull(repo.evaluate("+15550100999"))
        assertNull(repo.evaluate("private"))
        assertNull(repo.evaluate("123"))
    }
}

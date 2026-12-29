package com.threatshield.call

import com.threatshield.db.PhoneReputationDao
import com.threatshield.db.ThreatHistoryDao
import com.threatshield.db.ThreatHistoryEntity
import com.threatshield.db.UserPhoneListDao
import com.threatshield.db.UserPhoneListTypes

/**
 * Room DAO adapters connecting `:local-threat-db` to [CallProtectionRepository].
 */
class RoomPhoneListStore(
    private val dao: UserPhoneListDao,
) : PhoneListStore {
    override suspend fun findListEntry(normalizedNumber: String): PhoneListEntry? {
        val entity = dao.findByKey(normalizedNumber) ?: return null
        val kind = when (entity.listType.uppercase()) {
            UserPhoneListTypes.WHITELIST -> PhoneListKind.WHITELIST
            UserPhoneListTypes.BLACKLIST -> PhoneListKind.BLACKLIST
            else -> return null
        }
        return PhoneListEntry(
            phoneNumberKey = entity.phoneNumberKey,
            kind = kind,
            note = entity.note,
        )
    }
}

class RoomPhoneReputationCache(
    private val dao: PhoneReputationDao,
) : PhoneReputationCache {
    override suspend fun findReputation(normalizedNumber: String): PhoneReputationResult? {
        val entity = dao.findByKey(normalizedNumber) ?: return null
        val action = when (entity.recommendedAction.uppercase()) {
            "BLOCK" -> CallScreeningAction.BLOCK
            "SILENCE" -> CallScreeningAction.SILENCE
            "WARN" -> CallScreeningAction.WARN
            else -> CallScreeningAction.ALLOW
        }
        return PhoneReputationResult(
            phoneNumberKey = entity.phoneNumberKey,
            riskScore = entity.riskScore,
            category = entity.category,
            confidence = entity.confidence,
            recommendedAction = action,
            sourceFeed = entity.sourceFeed,
        )
    }
}

class RoomCallEventLogger(
    private val historyDao: ThreatHistoryDao,
) : CallEventLogger {
    override suspend fun record(event: CallScreeningRecord) {
        historyDao.insert(
            ThreatHistoryEntity(
                eventType = "CALL_SCREENING",
                category = event.category,
                riskScore = event.riskScore,
                riskLevel = event.riskLevel,
                confidence = event.confidence,
                recommendedAction = event.action.name,
                redactedSummary = "${event.phoneHashPrefix} - ${event.reason}",
                indicatorCount = 1,
                detectedAtEpochMs = event.timestampEpochMs,
            ),
        )
    }
}

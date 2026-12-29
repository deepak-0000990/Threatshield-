package com.threatshield.privacy

enum class PrivacyRiskLevel {
    LOW,
    SUSPICIOUS,
    HIGH,
}

enum class PrivacyRecommendedAction {
    ALLOW,
    REVIEW_PERMISSIONS,
    QUARANTINE,
}

data class PrivacyIndicator(
    val code: String,
    val description: String,
    val weight: Int,
)

data class PrivacyRiskReport(
    val packageName: String,
    val score: Int,
    val level: PrivacyRiskLevel,
    val indicators: List<PrivacyIndicator>,
    val recommendedAction: PrivacyRecommendedAction,
    val limitationsNote: String = DEFAULT_LIMITATIONS_NOTE,
)

/**
 * Evaluates declared Android permissions and sensitive capability combinations locally.
 *
 * Android sandboxing honesty:
 * - Threatshield CANNOT inspect another app's private data directory, memory, or
 *   encrypted network traffic.
 * - Declaring sensitive permissions does NOT prove spyware behavior by itself; legitimate
 *   apps (e.g., accessibility tools, navigation, dialers) may request them.
 * - Enforces Threatshield's multi-indicator rule: a single indicator alone is capped
 *   strictly below 70.
 */
class PrivacyRiskEvaluator(
    private val suspiciousMinScore: Int = 30,
    private val highMinScore: Int = 70,
) {
    fun evaluate(packageName: String, declaredPermissions: Set<String>): PrivacyRiskReport {
        val indicators = mutableListOf<PrivacyIndicator>()
        val hasInternet = PERM_INTERNET in declaredPermissions

        if (PERM_ACCESSIBILITY in declaredPermissions) {
            indicators += PrivacyIndicator(
                code = "ACCESSIBILITY_SERVICE_DECLARED",
                description = "Requests Accessibility Service binding capable of observing UI events when enabled by user",
                weight = 35,
            )
        }

        if (PERM_DEVICE_ADMIN in declaredPermissions) {
            indicators += PrivacyIndicator(
                code = "DEVICE_ADMIN_DECLARED",
                description = "Requests Device Admin privileges which can complicate removal if abused",
                weight = 30,
            )
        }

        if (PERM_SYSTEM_OVERLAY in declaredPermissions && PERM_INSTALL_PACKAGES in declaredPermissions) {
            indicators += PrivacyIndicator(
                code = "OVERLAY_PLUS_INSTALLER",
                description = "Combines draw-over-other-apps permission with package installation capability",
                weight = 40,
            )
        }

        val hasSmsAccess = PERM_READ_SMS in declaredPermissions || PERM_RECEIVE_SMS in declaredPermissions
        if (hasSmsAccess && hasInternet) {
            indicators += PrivacyIndicator(
                code = "SMS_EXFIL_CAPABILITY",
                description = "Combines SMS read/receive permissions with internet access",
                weight = 35,
            )
        }

        if (PERM_BACKGROUND_LOCATION in declaredPermissions && PERM_RECORD_AUDIO in declaredPermissions && hasInternet) {
            indicators += PrivacyIndicator(
                code = "SURVEILLANCE_PERMISSION_COMBO",
                description = "Combines background location, microphone recording, and internet access",
                weight = 45,
            )
        }

        val rawSum = indicators.sumOf { it.weight }.coerceAtMost(100)
        val score = if (indicators.size <= 1) {
            rawSum.coerceAtMost(highMinScore - 1)
        } else {
            rawSum
        }

        val level = when {
            score >= highMinScore -> PrivacyRiskLevel.HIGH
            score >= suspiciousMinScore -> PrivacyRiskLevel.SUSPICIOUS
            else -> PrivacyRiskLevel.LOW
        }

        val recommendedAction = when (level) {
            PrivacyRiskLevel.HIGH -> PrivacyRecommendedAction.QUARANTINE
            PrivacyRiskLevel.SUSPICIOUS -> PrivacyRecommendedAction.REVIEW_PERMISSIONS
            PrivacyRiskLevel.LOW -> PrivacyRecommendedAction.ALLOW
        }

        return PrivacyRiskReport(
            packageName = packageName,
            score = score,
            level = level,
            indicators = indicators,
            recommendedAction = recommendedAction,
        )
    }

    companion object {
        const val DEFAULT_LIMITATIONS_NOTE =
            "Based strictly on declared manifest permissions. Android sandboxing prevents inspecting private app data or guaranteeing complete spyware detection."

        private const val PERM_INTERNET = "android.permission.INTERNET"
        private const val PERM_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        private const val PERM_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
        private const val PERM_SYSTEM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
        private const val PERM_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
        private const val PERM_READ_SMS = "android.permission.READ_SMS"
        private const val PERM_RECEIVE_SMS = "android.permission.RECEIVE_SMS"
        private const val PERM_BACKGROUND_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
        private const val PERM_RECORD_AUDIO = "android.permission.RECORD_AUDIO"
    }
}

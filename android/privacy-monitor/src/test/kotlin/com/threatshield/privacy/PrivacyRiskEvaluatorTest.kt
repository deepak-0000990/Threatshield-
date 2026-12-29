package com.threatshield.privacy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyRiskEvaluatorTest {

    private val evaluator = PrivacyRiskEvaluator()

    @Test
    fun benignPermissionsScoreLow() {
        val report = evaluator.evaluate(
            packageName = "com.example.calculator",
            declaredPermissions = setOf("android.permission.VIBRATE"),
        )
        assertEquals(0, report.score)
        assertEquals(PrivacyRiskLevel.LOW, report.level)
        assertEquals(PrivacyRecommendedAction.ALLOW, report.recommendedAction)
    }

    @Test
    fun singleSensitivePermissionCannotClassifyHighRisk() {
        val report = evaluator.evaluate(
            packageName = "com.example.accessibility",
            declaredPermissions = setOf("android.permission.BIND_ACCESSIBILITY_SERVICE"),
        )
        assertEquals(1, report.indicators.size)
        assertTrue(report.score < 70)
        assertEquals(PrivacyRiskLevel.SUSPICIOUS, report.level)
        assertEquals(PrivacyRecommendedAction.REVIEW_PERMISSIONS, report.recommendedAction)
    }

    @Test
    fun surveillanceAndDropperCombinationScoresHigh() {
        val report = evaluator.evaluate(
            packageName = "com.example.suspect",
            declaredPermissions = setOf(
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ),
        )
        assertTrue(report.score >= 70)
        assertEquals(PrivacyRiskLevel.HIGH, report.level)
        assertEquals(PrivacyRecommendedAction.QUARANTINE, report.recommendedAction)
        assertTrue(report.limitationsNote.contains("sandboxing"))
    }
}

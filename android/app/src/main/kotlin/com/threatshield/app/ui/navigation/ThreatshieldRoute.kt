package com.threatshield.app.ui.navigation

/**
 * Defines all 13 Threatshield Android screens in the Phase 1 navigation contract.
 */
sealed class ThreatshieldRoute(
    val route: String,
    val title: String,
) {
    data object Splash : ThreatshieldRoute("splash", "Threatshield")
    data object Onboarding : ThreatshieldRoute("onboarding", "Welcome")
    data object PermissionSetup : ThreatshieldRoute("permission_setup", "Permission Setup")
    data object SecurityDashboard : ThreatshieldRoute("security_dashboard", "Security Dashboard")
    data object CallProtection : ThreatshieldRoute("call_protection", "Call Protection")
    data object SmsProtection : ThreatshieldRoute("sms_protection", "SMS Protection")
    data object MalwareScanner : ThreatshieldRoute("malware_scanner", "Malware Scanner")
    data object SpywareDetection : ThreatshieldRoute("spyware_detection", "Spyware Detection")
    data object PrivacyMonitor : ThreatshieldRoute("privacy_monitor", "Privacy Monitor")
    data object NetworkProtection : ThreatshieldRoute("network_protection", "Network Protection")
    data object ThreatHistory : ThreatshieldRoute("threat_history", "Threat History")
    data object ScanReports : ThreatshieldRoute("scan_reports", "Scan Reports")
    data object Settings : ThreatshieldRoute("settings", "Settings")

    companion object {
        val dashboardFeatures: List<ThreatshieldRoute> = listOf(
            CallProtection,
            SmsProtection,
            MalwareScanner,
            SpywareDetection,
            PrivacyMonitor,
            NetworkProtection,
            ThreatHistory,
            ScanReports,
            Settings,
        )
    }
}

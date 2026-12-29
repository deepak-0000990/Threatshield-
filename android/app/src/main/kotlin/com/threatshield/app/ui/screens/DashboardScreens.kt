package com.threatshield.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.threatshield.app.ui.navigation.ThreatshieldRoute
import com.threatshield.app.ui.theme.ThreatshieldColors
import com.threatshield.app.ui.viewmodel.ThreatshieldUiState

@Composable
fun SecurityDashboardScreen(
    uiState: ThreatshieldUiState,
    onOpenRoute: (ThreatshieldRoute) -> Unit,
    onSyncNow: () -> Unit,
) {
    val highRiskCount = uiState.recentHistory.count { it.riskLevel.equals("HIGH", ignoreCase = true) }
    val statusColor = when {
        highRiskCount > 0 -> ThreatshieldColors.ThreatRed
        uiState.vpnStats.isActive || uiState.preferences.callProtectionEnabled -> ThreatshieldColors.ProtectedGreen
        else -> ThreatshieldColors.SuspiciousAmber
    }
    val statusContainer = when {
        highRiskCount > 0 -> ThreatshieldColors.ThreatRedContainer
        uiState.vpnStats.isActive || uiState.preferences.callProtectionEnabled -> ThreatshieldColors.ProtectedGreenContainer
        else -> ThreatshieldColors.SuspiciousAmberContainer
    }
    val statusTitle = when {
        highRiskCount > 0 -> "$highRiskCount High-Risk Event(s) Recorded"
        uiState.recentReports.isEmpty() -> "No Scans Completed Yet"
        else -> "Local Protection Active"
    }
    val statusIcon = when {
        highRiskCount > 0 -> Icons.Filled.Warning
        uiState.recentReports.isEmpty() -> Icons.Filled.Info
        else -> Icons.Filled.CheckCircle
    }

    ThreatshieldScreenScaffold(
        title = "Security Dashboard",
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                StatusBannerCard(
                    title = statusTitle,
                    description = "Feed version: ${uiState.preferences.lastIntelFeedVersion} | DNS Guard: ${if (uiState.vpnStats.isActive) "Active" else "Inactive"}. Real local & backend state only.",
                    accentColor = statusColor,
                    containerColor = statusContainer,
                    icon = statusIcon,
                    badgeLabel = if (uiState.isAuthenticated) "SIGNED IN" else "LOCAL",
                )
            }
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricTile(
                        label = "Blocked Domains",
                        value = uiState.domainBlocklistCount.toString(),
                        accent = ThreatshieldColors.AccentCyan,
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        label = "Phone Intel",
                        value = uiState.phoneReputationCount.toString(),
                        accent = ThreatshieldColors.ProtectedGreen,
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        label = "Events",
                        value = uiState.historyCount.toString(),
                        accent = if (highRiskCount > 0) ThreatshieldColors.ThreatRed else ThreatshieldColors.SuspiciousAmber,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
            item {
                SecondaryActionButton(
                    label = if (uiState.isBusy) "Syncing Threat Feeds..." else "Sync Threat Intelligence Now",
                    onClick = onSyncNow,
                )
                val syncMsg = uiState.syncStatusMessage
                if (!syncMsg.isNullOrBlank()) {
                    Text(text = syncMsg, style = MaterialTheme.typography.bodyMedium)
                }
            }
            items(ThreatshieldRoute.dashboardFeatures) { feature ->
                DarkCard(onClick = { onOpenRoute(feature) }) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = if (feature == ThreatshieldRoute.Settings) {
                                Icons.Filled.Settings
                            } else {
                                Icons.Filled.Lock
                            },
                            contentDescription = null,
                            tint = ThreatshieldColors.AccentCyan,
                        )
                        Text(
                            text = feature.title,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.weight(1f),
                        )
                        StatusPill(
                            label = featureBadge(feature, uiState),
                            color = ThreatshieldColors.AccentCyan,
                            background = ThreatshieldColors.AccentCyanContainer,
                        )
                    }
                    Text(text = featureSummary(feature), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

private fun featureBadge(route: ThreatshieldRoute, state: ThreatshieldUiState): String = when (route) {
    ThreatshieldRoute.CallProtection -> if (state.preferences.callProtectionEnabled) "ON" else "OFF"
    ThreatshieldRoute.SmsProtection -> if (state.preferences.smsLocalScanningEnabled) "LOCAL" else "OFF"
    ThreatshieldRoute.NetworkProtection -> if (state.vpnStats.isActive) "DNS ON" else "IDLE"
    ThreatshieldRoute.ThreatHistory -> "${state.historyCount}"
    ThreatshieldRoute.ScanReports -> "${state.recentReports.size}"
    ThreatshieldRoute.Settings -> if (state.isAuthenticated) "AUTH" else "LOCAL"
    else -> "READY"
}

private fun featureSummary(route: ThreatshieldRoute): String = when (route) {
    ThreatshieldRoute.CallProtection -> "Whitelist/blacklist precedence & offline reputation lookup"
    ThreatshieldRoute.SmsProtection -> "Privacy-first SMS phishing & URL heuristics (zero raw storage)"
    ThreatshieldRoute.MalwareScanner -> "Safe static ZIP/APK inspector (never executes APKs)"
    ThreatshieldRoute.SpywareDetection -> "Multi-indicator permission combination evaluator"
    ThreatshieldRoute.PrivacyMonitor -> "Declared capability audit with sandboxing notes"
    ThreatshieldRoute.NetworkProtection -> "DNS-only VpnService blocking (no HTTPS/TLS interception)"
    ThreatshieldRoute.ThreatHistory -> "Redacted local security events from Room"
    ThreatshieldRoute.ScanReports -> "Risk scores, confidence, and recommended actions"
    ThreatshieldRoute.Settings -> "Protection toggles, API endpoint, auth session & sync"
    else -> ""
}

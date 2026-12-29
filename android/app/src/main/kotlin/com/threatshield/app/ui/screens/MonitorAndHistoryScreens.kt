package com.threatshield.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.threatshield.app.ui.theme.ThreatshieldColors
import com.threatshield.app.ui.viewmodel.ThreatshieldUiState

@Composable
fun PrivacyMonitorScreen(
    uiState: ThreatshieldUiState,
    onBack: () -> Unit,
) {
    val lastReport = uiState.lastPrivacyReport

    ThreatshieldScreenScaffold(
        title = "Privacy Monitor",
        onBack = onBack,
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                if (lastReport == null) {
                    StatusBannerCard(
                        title = "No Privacy Audit Run Yet",
                        description = "Use Spyware Detection to evaluate declared permission combinations locally.",
                        accentColor = ThreatshieldColors.AccentCyan,
                        containerColor = ThreatshieldColors.AccentCyanContainer,
                        icon = Icons.Filled.Info,
                    )
                } else {
                    val (accent, container) = riskPalette(lastReport.level.name)
                    StatusBannerCard(
                        title = "Latest Audit: ${lastReport.packageName}",
                        description = "Risk: ${lastReport.score}/100 (${lastReport.level.name}) | Recommended: ${lastReport.recommendedAction.name}\n${lastReport.limitationsNote}",
                        accentColor = accent,
                        containerColor = container,
                        icon = Icons.Filled.Warning,
                    )
                }
            }
            if (lastReport != null && lastReport.indicators.isNotEmpty()) {
                items(lastReport.indicators, key = { it.code }) { indicator ->
                    DarkCard {
                        Text(text = indicator.code, style = MaterialTheme.typography.titleMedium)
                        Text(text = indicator.description, style = MaterialTheme.typography.bodyMedium)
                        StatusPill(
                            label = "Weight ${indicator.weight}",
                            color = ThreatshieldColors.SuspiciousAmber,
                            background = ThreatshieldColors.SuspiciousAmberContainer,
                        )
                    }
                }
            }
            item {
                LimitationBanner(
                    "Android isolates app storage, memory, and encrypted network traffic. Threatshield audits declared metadata and capabilities only.",
                )
            }
        }
    }
}

@Composable
fun ThreatHistoryScreen(
    uiState: ThreatshieldUiState,
    onClearHistory: () -> Unit,
    onBack: () -> Unit,
) {
    ThreatshieldScreenScaffold(
        title = "Threat History",
        onBack = onBack,
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (uiState.recentHistory.isEmpty()) {
                item {
                    StatusBannerCard(
                        title = "0 Recorded Threat Events",
                        description = "No suspicious or high-risk events have been logged in Room yet.",
                        accentColor = ThreatshieldColors.ProtectedGreen,
                        containerColor = ThreatshieldColors.ProtectedGreenContainer,
                        icon = Icons.Filled.Info,
                    )
                }
            } else {
                items(uiState.recentHistory, key = { it.id }) { event ->
                    val (accent, container) = riskPalette(event.riskLevel)
                    StatusBannerCard(
                        title = "${event.eventType} — ${event.category} (${event.riskScore}/100)",
                        description = "${event.redactedSummary}\nAction: ${event.recommendedAction} | Confidence: ${event.confidence}",
                        accentColor = accent,
                        containerColor = container,
                        icon = Icons.Filled.Warning,
                        badgeLabel = event.riskLevel,
                    )
                }
                item {
                    SecondaryActionButton(
                        label = "Clear Local History & Reports",
                        tint = ThreatshieldColors.ThreatRed,
                        onClick = onClearHistory,
                    )
                }
            }
        }
    }
}

@Composable
fun ScanReportsScreen(
    uiState: ThreatshieldUiState,
    onBack: () -> Unit,
) {
    ThreatshieldScreenScaffold(
        title = "Scan Reports",
        onBack = onBack,
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (uiState.recentReports.isEmpty()) {
                item {
                    StatusBannerCard(
                        title = "No Scan Reports Generated",
                        description = "Run a local SMS, URL, APK, or Privacy check to generate a persisted redacted report.",
                        accentColor = ThreatshieldColors.AccentCyan,
                        containerColor = ThreatshieldColors.AccentCyanContainer,
                        icon = Icons.Filled.Info,
                    )
                }
            } else {
                items(uiState.recentReports, key = { it.id }) { report ->
                    val (accent, container) = riskPalette(report.riskLevel)
                    DarkCard {
                        StatusPill(
                            label = "${report.scanType} • ${report.riskLevel} ${report.riskScore}/100",
                            color = accent,
                            background = container,
                        )
                        Text(text = report.targetLabel, style = MaterialTheme.typography.titleMedium)
                        Text(text = report.reasonsSummary, style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = "Confidence: ${report.confidence} | Action: ${report.recommendedAction} | Status: ${report.status}",
                            style = MaterialTheme.typography.labelMedium,
                            color = ThreatshieldColors.TextSecondary,
                        )
                        if (!report.limitationsNote.isNullOrBlank()) {
                            Text(
                                text = report.limitationsNote!!,
                                style = MaterialTheme.typography.bodyMedium,
                                color = ThreatshieldColors.SuspiciousAmber,
                            )
                        }
                    }
                }
            }
        }
    }
}

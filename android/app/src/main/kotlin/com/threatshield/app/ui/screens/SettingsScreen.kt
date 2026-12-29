package com.threatshield.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.threatshield.app.ui.theme.ThreatshieldColors
import com.threatshield.app.ui.viewmodel.ThreatshieldUiState

@Composable
fun SettingsScreen(
    uiState: ThreatshieldUiState,
    onToggleCallProtection: (Boolean) -> Unit,
    onToggleAutoBlockCalls: (Boolean) -> Unit,
    onToggleSmsScanning: (Boolean) -> Unit,
    onTogglePrivacyAlerts: (Boolean) -> Unit,
    onToggleCloudLookup: (Boolean) -> Unit,
    onSaveApiBaseUrl: (String) -> Unit,
    onSyncNow: () -> Unit,
    onLogin: (String, String) -> Unit,
    onRegister: (String, String, String?) -> Unit,
    onLogout: () -> Unit,
    onBack: () -> Unit,
) {
    val prefs = uiState.preferences
    var apiUrlInput by remember(prefs.apiBaseUrl) { mutableStateOf(prefs.apiBaseUrl) }
    var emailInput by remember { mutableStateOf(prefs.userEmail.orEmpty()) }
    var passwordInput by remember { mutableStateOf("") }

    ThreatshieldScreenScaffold(
        title = "Settings",
        onBack = onBack,
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                DarkCard {
                    Text(text = "Protection Modules", style = MaterialTheme.typography.titleMedium)
                    SettingToggleRow(
                        title = "Call Protection",
                        subtitle = "Screen incoming calls against local lists & reputation",
                        checked = prefs.callProtectionEnabled,
                        onCheckedChange = onToggleCallProtection,
                    )
                    SettingToggleRow(
                        title = "Auto-Block High Risk Calls",
                        subtitle = "Reject score >= 70 instead of silencing",
                        checked = prefs.autoBlockHighRiskCalls,
                        onCheckedChange = onToggleAutoBlockCalls,
                    )
                    SettingToggleRow(
                        title = "Local SMS Scanning",
                        subtitle = "Run on-device phishing heuristics with zero raw storage",
                        checked = prefs.smsLocalScanningEnabled,
                        onCheckedChange = onToggleSmsScanning,
                    )
                    SettingToggleRow(
                        title = "Privacy Alerts",
                        subtitle = "Flag sensitive permission combinations",
                        checked = prefs.privacyAlertsEnabled,
                        onCheckedChange = onTogglePrivacyAlerts,
                    )
                    SettingToggleRow(
                        title = "Cloud Reputation Lookup (Opt-In)",
                        subtitle = "Consult Threatshield backend when signed in",
                        checked = prefs.cloudReputationLookupEnabled,
                        onCheckedChange = onToggleCloudLookup,
                    )
                }
            }
            item {
                DarkCard {
                    Text(text = "Backend Sync & Endpoint", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Current feed version: ${prefs.lastIntelFeedVersion}",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    ThreatshieldTextField(
                        value = apiUrlInput,
                        onValueChange = { apiUrlInput = it },
                        label = "HTTPS API Base URL",
                        placeholder = "https://api.threatshield.example/",
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        SecondaryActionButton(
                            label = "Save URL",
                            onClick = { onSaveApiBaseUrl(apiUrlInput) },
                            modifier = Modifier.weight(1f),
                        )
                        PrimaryActionButton(
                            label = "Sync Now",
                            onClick = onSyncNow,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (!uiState.syncStatusMessage.isNullOrBlank()) {
                        Text(text = uiState.syncStatusMessage!!, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            item {
                DarkCard {
                    Text(text = "Account (Keystore Encrypted Tokens)", style = MaterialTheme.typography.titleMedium)
                    if (uiState.isAuthenticated) {
                        StatusBannerCard(
                            title = "Signed In",
                            description = prefs.userEmail ?: "Active encrypted session",
                            accentColor = ThreatshieldColors.ProtectedGreen,
                            containerColor = ThreatshieldColors.ProtectedGreenContainer,
                            icon = Icons.Filled.CheckCircle,
                        )
                        SecondaryActionButton(
                            label = "Sign Out",
                            tint = ThreatshieldColors.ThreatRed,
                            onClick = onLogout,
                        )
                    } else {
                        ThreatshieldTextField(
                            value = emailInput,
                            onValueChange = { emailInput = it },
                            label = "Email",
                            placeholder = "user@example.com",
                        )
                        ThreatshieldTextField(
                            value = passwordInput,
                            onValueChange = { passwordInput = it },
                            label = "Password",
                            placeholder = "Minimum 10 characters",
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            PrimaryActionButton(
                                label = "Sign In",
                                onClick = {
                                    onLogin(emailInput, passwordInput)
                                    passwordInput = ""
                                },
                                modifier = Modifier.weight(1f),
                            )
                            SecondaryActionButton(
                                label = "Register",
                                onClick = {
                                    onRegister(emailInput, passwordInput, null)
                                    passwordInput = ""
                                },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    if (!uiState.authStatusMessage.isNullOrBlank()) {
                        Text(text = uiState.authStatusMessage!!, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            item {
                StatusBannerCard(
                    title = "Token Storage Policy",
                    description = "Access & refresh tokens are encrypted with Android Keystore AES-256-GCM. Never stored in DataStore or logged.",
                    accentColor = ThreatshieldColors.AccentCyan,
                    containerColor = ThreatshieldColors.AccentCyanContainer,
                    icon = Icons.Filled.Info,
                )
            }
        }
    }
}

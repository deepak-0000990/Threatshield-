package com.threatshield.app.ui.screens

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.threatshield.app.ui.theme.ThreatshieldColors
import com.threatshield.app.ui.viewmodel.ThreatshieldUiState
import com.threatshield.db.UserPhoneListTypes
import com.threatshield.privacy.ThreatshieldVpnService

@Composable
fun CallProtectionScreen(
    uiState: ThreatshieldUiState,
    onCheckPhone: (String) -> Unit,
    onAddPhoneList: (String, String, String?) -> Unit,
    onRemovePhoneList: (String) -> Unit,
    onBack: () -> Unit,
) {
    var phoneInput by remember { mutableStateOf("") }
    var noteInput by remember { mutableStateOf("") }

    ThreatshieldScreenScaffold(
        title = "Call Protection",
        onBack = onBack,
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                StatusBannerCard(
                    title = if (uiState.preferences.callProtectionEnabled) {
                        "Local Call Screening Enabled"
                    } else {
                        "Local Call Screening Disabled"
                    },
                    description = "Precedence: Whitelist > Blacklist > Reputation Cache > Unknown. Auto-block high risk: ${uiState.preferences.autoBlockHighRiskCalls}.",
                    accentColor = if (uiState.preferences.callProtectionEnabled) {
                        ThreatshieldColors.ProtectedGreen
                    } else {
                        ThreatshieldColors.SuspiciousAmber
                    },
                    containerColor = if (uiState.preferences.callProtectionEnabled) {
                        ThreatshieldColors.ProtectedGreenContainer
                    } else {
                        ThreatshieldColors.SuspiciousAmberContainer
                    },
                    icon = Icons.Filled.Lock,
                )
            }
            item {
                DarkCard {
                    Text(text = "Check or Manage Number", style = MaterialTheme.typography.titleMedium)
                    ThreatshieldTextField(
                        value = phoneInput,
                        onValueChange = { phoneInput = it },
                        label = "Phone Number (E.164)",
                        placeholder = "+15550100123",
                    )
                    ThreatshieldTextField(
                        value = noteInput,
                        onValueChange = { noteInput = it },
                        label = "Optional Note",
                        placeholder = "Trusted contact / robocall",
                    )
                    PrimaryActionButton(
                        label = "Lookup Reputation Locally",
                        onClick = { onCheckPhone(phoneInput) },
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        SecondaryActionButton(
                            label = "Whitelist",
                            tint = ThreatshieldColors.ProtectedGreen,
                            onClick = { onAddPhoneList(phoneInput, UserPhoneListTypes.WHITELIST, noteInput) },
                            modifier = Modifier.weight(1f),
                        )
                        SecondaryActionButton(
                            label = "Blacklist",
                            tint = ThreatshieldColors.ThreatRed,
                            onClick = { onAddPhoneList(phoneInput, UserPhoneListTypes.BLACKLIST, noteInput) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    val status = uiState.callStatusMessage
                    if (!status.isNullOrBlank()) {
                        Text(text = status, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            item {
                Text(
                    text = "Saved Phone Lists (${uiState.phoneList.size})",
                    style = MaterialTheme.typography.titleMedium,
                )
            }
            items(uiState.phoneList, key = { it.phoneNumberKey }) { entry ->
                val isWhitelist = entry.listType == UserPhoneListTypes.WHITELIST
                DarkCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f),
                        ) {
                            StatusPill(
                                label = entry.listType,
                                color = if (isWhitelist) ThreatshieldColors.ProtectedGreen else ThreatshieldColors.ThreatRed,
                                background = if (isWhitelist) ThreatshieldColors.ProtectedGreenContainer else ThreatshieldColors.ThreatRedContainer,
                            )
                            Text(text = entry.phoneNumberKey, style = MaterialTheme.typography.titleMedium)
                        }
                        IconButton(onClick = { onRemovePhoneList(entry.phoneNumberKey) }) {
                            Icon(
                                imageVector = Icons.Filled.Delete,
                                contentDescription = "Delete",
                                tint = ThreatshieldColors.TextSecondary,
                            )
                        }
                    }
                    if (!entry.note.isNullOrBlank()) {
                        Text(text = entry.note!!, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            item {
                LimitationBanner(
                    "Requires user grant of ROLE_CALL_SCREENING (API 29+). Subject to Telecom's ~5s deadline; Threatshield never records call audio.",
                )
            }
        }
    }
}

@Composable
fun SmsProtectionScreen(
    uiState: ThreatshieldUiState,
    onAnalyzeSms: (String) -> Unit,
    onAnalyzeUrl: (String) -> Unit,
    onBack: () -> Unit,
) {
    var smsInput by remember { mutableStateOf("") }
    var urlInput by remember { mutableStateOf("") }

    ThreatshieldScreenScaffold(
        title = "SMS & URL Protection",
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
                    Text(text = "Local SMS Phishing Check", style = MaterialTheme.typography.titleMedium)
                    ThreatshieldTextField(
                        value = smsInput,
                        onValueChange = { smsInput = it },
                        label = "Paste suspicious SMS text",
                        singleLine = false,
                        placeholder = "Message is analyzed locally and never stored",
                    )
                    PrimaryActionButton(
                        label = "Analyze SMS Locally",
                        onClick = { onAnalyzeSms(smsInput) },
                    )
                }
            }
            uiState.lastSmsResult?.let { result ->
                item {
                    val (accent, container) = riskPalette(result.riskLevel.name)
                    StatusBannerCard(
                        title = "SMS Result: ${result.riskLevel.name} (${result.score}/100)",
                        description = "Category: ${result.category.name} | Confidence: ${result.confidence.name} | Action: ${result.recommendedAction.name}\nDomains: ${result.extractedDomains.joinToString().ifBlank { "none" }}\nIndicators: ${result.indicators.joinToString { it.code }.ifBlank { "none" }}",
                        accentColor = accent,
                        containerColor = container,
                        icon = if (result.riskLevel.name == "LOW") Icons.Filled.CheckCircle else Icons.Filled.Warning,
                        badgeLabel = "REDACTED",
                    )
                }
            }
            item {
                DarkCard {
                    Text(text = "Local URL Reputation Check", style = MaterialTheme.typography.titleMedium)
                    ThreatshieldTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        label = "URL to inspect",
                        placeholder = "https://example.invalid/login",
                    )
                    SecondaryActionButton(
                        label = "Analyze URL Locally",
                        onClick = { onAnalyzeUrl(urlInput) },
                    )
                }
            }
            uiState.lastUrlResult?.let { result ->
                item {
                    val (accent, container) = riskPalette(result.riskLevel.name)
                    StatusBannerCard(
                        title = "URL Result: ${result.riskLevel.name} (${result.score}/100)",
                        description = "Host: ${result.extractedDomains.firstOrNull() ?: "invalid"}\nIndicators: ${result.indicators.joinToString { it.code }.ifBlank { "none" }}",
                        accentColor = accent,
                        containerColor = container,
                        icon = if (result.riskLevel.name == "LOW") Icons.Filled.CheckCircle else Icons.Filled.Warning,
                    )
                }
            }
            item {
                LimitationBanner(
                    "Play-restricted READ_SMS/RECEIVE_SMS permissions are NOT requested silently. Raw SMS bodies and query tokens are never persisted.",
                )
            }
        }
    }
}

@Composable
fun NetworkProtectionScreen(
    uiState: ThreatshieldUiState,
    onSetVpnPreference: (Boolean) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    var consentMessage by remember { mutableStateOf<String?>(null) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val startIntent = Intent(context, ThreatshieldVpnService::class.java)
                .setAction(ThreatshieldVpnService.ACTION_START)
            context.startService(startIntent)
            onSetVpnPreference(true)
            consentMessage = "DNS-only VPN started."
        } else {
            consentMessage = "VPN consent denied."
        }
    }

    ThreatshieldScreenScaffold(
        title = "Network Protection",
        onBack = onBack,
        isOfflineMode = uiState.isOfflineMode,
    ) { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                val active = uiState.vpnStats.isActive
                StatusBannerCard(
                    title = if (active) "DNS-Only Guard Active" else "DNS-Only Guard Inactive",
                    description = "Using RFC 1035 DNS query parsing to return NXDOMAIN for blocked domains in Room (${uiState.domainBlocklistCount} domains loaded).",
                    accentColor = if (active) ThreatshieldColors.ProtectedGreen else ThreatshieldColors.SuspiciousAmber,
                    containerColor = if (active) ThreatshieldColors.ProtectedGreenContainer else ThreatshieldColors.SuspiciousAmberContainer,
                    icon = if (active) Icons.Filled.CheckCircle else Icons.Filled.Lock,
                    badgeLabel = "DNS ONLY",
                )
            }
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricTile(
                        label = "DNS Queries",
                        value = uiState.vpnStats.queriesInspected.toString(),
                        accent = ThreatshieldColors.AccentCyan,
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        label = "Blocked",
                        value = uiState.vpnStats.domainsBlocked.toString(),
                        accent = ThreatshieldColors.ThreatRed,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
            item {
                DarkCard {
                    if (!uiState.vpnStats.lastBlockedDomain.isNullOrBlank()) {
                        Text(
                            text = "Last blocked domain: ${uiState.vpnStats.lastBlockedDomain}",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                    PrimaryActionButton(
                        label = if (uiState.vpnStats.isActive) "Stop DNS-Only VPN" else "Start DNS-Only VPN",
                        onClick = {
                            if (uiState.vpnStats.isActive) {
                                val stopIntent = Intent(context, ThreatshieldVpnService::class.java)
                                    .setAction(ThreatshieldVpnService.ACTION_STOP)
                                context.startService(stopIntent)
                                onSetVpnPreference(false)
                                consentMessage = "DNS-only VPN stopped."
                            } else {
                                val prepareIntent = VpnService.prepare(context)
                                if (prepareIntent == null) {
                                    val startIntent = Intent(context, ThreatshieldVpnService::class.java)
                                        .setAction(ThreatshieldVpnService.ACTION_START)
                                    context.startService(startIntent)
                                    onSetVpnPreference(true)
                                    consentMessage = "DNS-only VPN started."
                                } else {
                                    vpnPermissionLauncher.launch(prepareIntent)
                                }
                            }
                        },
                    )
                    if (!consentMessage.isNullOrBlank()) {
                        Text(text = consentMessage!!, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            item {
                LimitationBanner(
                    "NO private HTTPS/TLS interception. NO root CA certificates installed. Only one active VPN service is allowed at a time by Android.",
                )
            }
        }
    }
}

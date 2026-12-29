package com.threatshield.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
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
fun MalwareScannerScreen(
    uiState: ThreatshieldUiState,
    onInspectApkPath: (String) -> Unit,
    onBack: () -> Unit,
) {
    var apkPath by remember { mutableStateOf("") }

    ThreatshieldScreenScaffold(
        title = "Malware Scanner",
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
                    Text(text = "Safe Static APK Inspection", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Inspects ZIP structure, SHA-256 digest, dex/native inventory, and zip-bomb guards without extracting or executing APK code.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    ThreatshieldTextField(
                        value = apkPath,
                        onValueChange = { apkPath = it },
                        label = "Local APK File Path",
                        placeholder = "/storage/emulated/0/Download/sample.apk",
                    )
                    PrimaryActionButton(
                        label = if (uiState.isBusy) "Inspecting..." else "Run Static Inspection",
                        enabled = !uiState.isBusy,
                        onClick = { onInspectApkPath(apkPath) },
                    )
                    val msg = uiState.apkStatusMessage
                    if (!msg.isNullOrBlank()) {
                        Text(text = msg, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            uiState.lastApkReport?.let { report ->
                item {
                    val hasWarning = report.suspiciousEntries.isNotEmpty() || !report.hasAndroidManifest
                    StatusBannerCard(
                        title = if (hasWarning) "Suspicious Static Artifacts Found" else "Static Structure Looks Clean",
                        description = "SHA-256: ${report.sha256.take(16)}...\nEntries: ${report.entryCount} | DEX: ${report.dexFileCount} | Native libs: ${report.nativeLibraries.size}\nSuspicious entries: ${report.suspiciousEntries.joinToString().ifBlank { "none" }}",
                        accentColor = if (hasWarning) ThreatshieldColors.SuspiciousAmber else ThreatshieldColors.ProtectedGreen,
                        containerColor = if (hasWarning) ThreatshieldColors.SuspiciousAmberContainer else ThreatshieldColors.ProtectedGreenContainer,
                        icon = if (hasWarning) Icons.Filled.Warning else Icons.Filled.CheckCircle,
                        badgeLabel = "STATIC ONLY",
                    )
                }
            }
            item {
                LimitationBanner(
                    "APKs are NEVER executed on-device or on the API host. Deep YARA/Androguard scanning executes inside the isolated backend malware worker.",
                )
            }
        }
    }
}

@Composable
fun SpywareDetectionScreen(
    uiState: ThreatshieldUiState,
    onEvaluatePrivacy: (String, Set<String>) -> Unit,
    onBack: () -> Unit,
) {
    var packageName by remember { mutableStateOf("") }
    var useAccessibility by remember { mutableStateOf(false) }
    var useDeviceAdmin by remember { mutableStateOf(false) }
    var useSms by remember { mutableStateOf(false) }
    var useInternet by remember { mutableStateOf(true) }
    var useOverlay by remember { mutableStateOf(false) }
    var useInstaller by remember { mutableStateOf(false) }
    var useMic by remember { mutableStateOf(false) }
    var useBgLocation by remember { mutableStateOf(false) }

    ThreatshieldScreenScaffold(
        title = "Spyware Detection",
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
                    Text(text = "Permission Combination Check", style = MaterialTheme.typography.titleMedium)
                    ThreatshieldTextField(
                        value = packageName,
                        onValueChange = { packageName = it },
                        label = "Package Name",
                        placeholder = "com.example.suspect",
                    )
                    SettingToggleRow("Accessibility Service", "BIND_ACCESSIBILITY_SERVICE", useAccessibility) { useAccessibility = it }
                    SettingToggleRow("Device Admin", "BIND_DEVICE_ADMIN", useDeviceAdmin) { useDeviceAdmin = it }
                    SettingToggleRow("Read SMS", "READ_SMS", useSms) { useSms = it }
                    SettingToggleRow("Internet Access", "INTERNET", useInternet) { useInternet = it }
                    SettingToggleRow("Draw Overlay", "SYSTEM_ALERT_WINDOW", useOverlay) { useOverlay = it }
                    SettingToggleRow("Install Packages", "REQUEST_INSTALL_PACKAGES", useInstaller) { useInstaller = it }
                    SettingToggleRow("Record Audio", "RECORD_AUDIO", useMic) { useMic = it }
                    SettingToggleRow("Background Location", "ACCESS_BACKGROUND_LOCATION", useBgLocation) { useBgLocation = it }

                    PrimaryActionButton(
                        label = "Evaluate Spyware Risk",
                        onClick = {
                            val perms = buildSet {
                                if (useAccessibility) add("android.permission.BIND_ACCESSIBILITY_SERVICE")
                                if (useDeviceAdmin) add("android.permission.BIND_DEVICE_ADMIN")
                                if (useSms) add("android.permission.READ_SMS")
                                if (useInternet) add("android.permission.INTERNET")
                                if (useOverlay) add("android.permission.SYSTEM_ALERT_WINDOW")
                                if (useInstaller) add("android.permission.REQUEST_INSTALL_PACKAGES")
                                if (useMic) add("android.permission.RECORD_AUDIO")
                                if (useBgLocation) add("android.permission.ACCESS_BACKGROUND_LOCATION")
                            }
                            onEvaluatePrivacy(packageName.ifBlank { "unknown.package" }, perms)
                        },
                    )
                }
            }
            uiState.lastPrivacyReport?.let { report ->
                item {
                    val (accent, container) = riskPalette(report.level.name)
                    StatusBannerCard(
                        title = "${report.level.name} Risk (${report.score}/100)",
                        description = "Package: ${report.packageName}\nAction: ${report.recommendedAction.name}\nIndicators: ${report.indicators.joinToString { it.code }.ifBlank { "none" }}",
                        accentColor = accent,
                        containerColor = container,
                        icon = if (report.level.name == "LOW") Icons.Filled.CheckCircle else Icons.Filled.Warning,
                    )
                }
            }
            item {
                LimitationBanner(
                    "Sensitive permissions alone do NOT prove spyware. Android sandboxing prevents any app from guaranteeing complete spyware detection.",
                )
            }
        }
    }
}

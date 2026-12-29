package com.threatshield.app.ui.screens

import android.app.Activity
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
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

@Composable
fun SplashScreen(onContinue: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ThreatshieldColors.BackgroundNavy)
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(
            imageVector = Icons.Filled.Lock,
            contentDescription = "Threatshield Shield",
            tint = ThreatshieldColors.ProtectedGreen,
            modifier = Modifier.size(64.dp),
        )
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = "Threatshield",
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = "Anti-Malware, Anti-Spyware & Privacy Protection for Android",
            style = MaterialTheme.typography.bodyMedium,
        )
        Spacer(modifier = Modifier.height(32.dp))
        PrimaryActionButton(label = "Get Started", onClick = onContinue)
    }
}

@Composable
fun OnboardingScreen(onContinue: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ThreatshieldColors.BackgroundNavy)
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = "Transparent, Privacy-First Security",
            style = MaterialTheme.typography.headlineMedium,
        )
        StatusBannerCard(
            title = "Local-First Analysis",
            description = "SMS phishing heuristics, URL checks, SHA-256 hashing, and manifest audits execute on-device without storing raw SMS bodies or OTPs.",
            accentColor = ThreatshieldColors.ProtectedGreen,
            containerColor = ThreatshieldColors.ProtectedGreenContainer,
            icon = Icons.Filled.CheckCircle,
        )
        StatusBannerCard(
            title = "No Private HTTPS Interception",
            description = "Network protection uses DNS-only filtering via VpnService to block known malicious domains without decrypting encrypted app traffic.",
            accentColor = ThreatshieldColors.AccentCyan,
            containerColor = ThreatshieldColors.AccentCyanContainer,
            icon = Icons.Filled.Info,
        )
        StatusBannerCard(
            title = "Honest Risk Scoring",
            description = "Risk scores run 0–100 (0–29 Low, 30–69 Suspicious, 70–100 High). Single indicators alone never trigger High risk verdicts.",
            accentColor = ThreatshieldColors.SuspiciousAmber,
            containerColor = ThreatshieldColors.SuspiciousAmberContainer,
            icon = Icons.Filled.Warning,
        )
        Spacer(modifier = Modifier.height(8.dp))
        PrimaryActionButton(label = "Continue to Permissions", onClick = onContinue)
    }
}

@Composable
fun PermissionSetupScreen(
    onContinue: () -> Unit,
) {
    val context = LocalContext.current
    var callRoleStatus by remember { mutableStateOf("Optional — not requested yet") }
    var vpnStatus by remember { mutableStateOf("Optional — DNS-only consent not granted yet") }

    val callRoleLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        callRoleStatus = if (result.resultCode == Activity.RESULT_OK) {
            "Call screening role granted"
        } else {
            "Call screening role skipped or denied"
        }
    }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        vpnStatus = if (result.resultCode == Activity.RESULT_OK) {
            "DNS-only VPN permission granted"
        } else {
            "VPN permission skipped or denied"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ThreatshieldColors.BackgroundNavy)
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = "Optional Permission Setup",
            style = MaterialTheme.typography.headlineMedium,
        )
        Text(
            text = "Grant only the protections you want. Restricted permissions like READ_SMS or QUERY_ALL_PACKAGES are never requested silently.",
            style = MaterialTheme.typography.bodyMedium,
        )
        DarkCard {
            Text(text = "Call Screening Role", style = MaterialTheme.typography.titleMedium)
            Text(
                text = "Status: $callRoleStatus",
                style = MaterialTheme.typography.bodyMedium,
            )
            SecondaryActionButton(
                label = "Request Call Screening Role",
                onClick = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        val roleManager = context.getSystemService(Context.ROLE_SERVICE) as? RoleManager
                        val intent = roleManager?.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING)
                        if (intent != null) {
                            callRoleLauncher.launch(intent)
                        } else {
                            callRoleStatus = "Call screening role unavailable on this device"
                        }
                    } else {
                        callRoleStatus = "Requires Android 10+ (API 29) RoleManager"
                    }
                },
            )
        }
        DarkCard {
            Text(text = "DNS-Only VPN Guard", style = MaterialTheme.typography.titleMedium)
            Text(
                text = "Status: $vpnStatus",
                style = MaterialTheme.typography.bodyMedium,
            )
            SecondaryActionButton(
                label = "Prepare DNS-Only VPN",
                onClick = {
                    val intent: Intent? = VpnService.prepare(context)
                    if (intent == null) {
                        vpnStatus = "DNS-only VPN consent already granted"
                    } else {
                        vpnPrepareLauncher.launch(intent)
                    }
                },
            )
        }
        PrimaryActionButton(label = "Open Security Dashboard", onClick = onContinue)
    }
}

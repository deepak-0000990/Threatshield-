package com.threatshield.app

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.threatshield.app.ui.navigation.ThreatshieldRoute
import com.threatshield.app.ui.screens.CallProtectionScreen
import com.threatshield.app.ui.screens.MalwareScannerScreen
import com.threatshield.app.ui.screens.NetworkProtectionScreen
import com.threatshield.app.ui.screens.OnboardingScreen
import com.threatshield.app.ui.screens.PermissionSetupScreen
import com.threatshield.app.ui.screens.PrivacyMonitorScreen
import com.threatshield.app.ui.screens.ScanReportsScreen
import com.threatshield.app.ui.screens.SecurityDashboardScreen
import com.threatshield.app.ui.screens.SettingsScreen
import com.threatshield.app.ui.screens.SmsProtectionScreen
import com.threatshield.app.ui.screens.SplashScreen
import com.threatshield.app.ui.screens.SpywareDetectionScreen
import com.threatshield.app.ui.screens.ThreatHistoryScreen
import com.threatshield.app.ui.theme.ThreatshieldTheme
import com.threatshield.app.ui.viewmodel.ThreatshieldViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        val repository = (application as ThreatshieldApp).container.repository
        setContent {
            ThreatshieldTheme {
                val threatViewModel: ThreatshieldViewModel = viewModel(
                    factory = ThreatshieldViewModel.factory(repository),
                )
                ThreatshieldNavGraph(viewModel = threatViewModel)
            }
        }
    }
}

@Composable
private fun ThreatshieldNavGraph(viewModel: ThreatshieldViewModel) {
    val navController = rememberNavController()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val navigateBack: () -> Unit = { navController.popBackStack() }

    NavHost(
        navController = navController,
        startDestination = ThreatshieldRoute.Splash.route,
    ) {
        composable(ThreatshieldRoute.Splash.route) {
            SplashScreen(
                onContinue = {
                    val target = if (uiState.preferences.onboardingCompleted) {
                        ThreatshieldRoute.SecurityDashboard.route
                    } else {
                        ThreatshieldRoute.Onboarding.route
                    }
                    navController.navigate(target) {
                        popUpTo(ThreatshieldRoute.Splash.route) { inclusive = true }
                    }
                },
            )
        }
        composable(ThreatshieldRoute.Onboarding.route) {
            OnboardingScreen(
                onContinue = {
                    navController.navigate(ThreatshieldRoute.PermissionSetup.route) {
                        popUpTo(ThreatshieldRoute.Onboarding.route) { inclusive = true }
                    }
                },
            )
        }
        composable(ThreatshieldRoute.PermissionSetup.route) {
            PermissionSetupScreen(
                onContinue = {
                    viewModel.completeOnboarding()
                    navController.navigate(ThreatshieldRoute.SecurityDashboard.route) {
                        popUpTo(ThreatshieldRoute.PermissionSetup.route) { inclusive = true }
                    }
                },
            )
        }
        composable(ThreatshieldRoute.SecurityDashboard.route) {
            SecurityDashboardScreen(
                uiState = uiState,
                onOpenRoute = { destination -> navController.navigate(destination.route) },
                onSyncNow = viewModel::triggerSyncNow,
            )
        }
        composable(ThreatshieldRoute.CallProtection.route) {
            CallProtectionScreen(
                uiState = uiState,
                onCheckPhone = viewModel::checkPhoneNumber,
                onAddPhoneList = viewModel::addPhoneListEntry,
                onRemovePhoneList = viewModel::removePhoneListEntry,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.SmsProtection.route) {
            SmsProtectionScreen(
                uiState = uiState,
                onAnalyzeSms = viewModel::analyzeSms,
                onAnalyzeUrl = viewModel::analyzeUrl,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.MalwareScanner.route) {
            MalwareScannerScreen(
                uiState = uiState,
                onInspectApkPath = viewModel::inspectApkPath,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.SpywareDetection.route) {
            SpywareDetectionScreen(
                uiState = uiState,
                onEvaluatePrivacy = viewModel::evaluatePrivacy,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.PrivacyMonitor.route) {
            PrivacyMonitorScreen(
                uiState = uiState,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.NetworkProtection.route) {
            NetworkProtectionScreen(
                uiState = uiState,
                onSetVpnPreference = viewModel::setDnsVpnProtectionEnabled,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.ThreatHistory.route) {
            ThreatHistoryScreen(
                uiState = uiState,
                onClearHistory = viewModel::clearLocalHistory,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.ScanReports.route) {
            ScanReportsScreen(
                uiState = uiState,
                onBack = navigateBack,
            )
        }
        composable(ThreatshieldRoute.Settings.route) {
            SettingsScreen(
                uiState = uiState,
                onToggleCallProtection = viewModel::setCallProtectionEnabled,
                onToggleAutoBlockCalls = viewModel::setAutoBlockHighRiskCalls,
                onToggleSmsScanning = viewModel::setSmsLocalScanningEnabled,
                onTogglePrivacyAlerts = viewModel::setPrivacyAlertsEnabled,
                onToggleCloudLookup = viewModel::setCloudLookupEnabled,
                onSaveApiBaseUrl = viewModel::saveApiBaseUrl,
                onSyncNow = viewModel::triggerSyncNow,
                onLogin = viewModel::login,
                onRegister = viewModel::register,
                onLogout = viewModel::logout,
                onBack = navigateBack,
            )
        }
    }
}

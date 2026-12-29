package com.threatshield.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.threatshield.app.data.ThreatshieldRepository
import com.threatshield.call.PhoneReputationResult
import com.threatshield.db.ScanReportEntity
import com.threatshield.db.ThreatHistoryEntity
import com.threatshield.db.ThreatPreferencesState
import com.threatshield.db.UserPhoneListEntity
import com.threatshield.malware.SafeApkArchiveReport
import com.threatshield.privacy.DnsVpnStats
import com.threatshield.privacy.PrivacyRiskReport
import com.threatshield.privacy.ThreatshieldVpnService
import com.threatshield.sms.SmsAnalysisResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

data class ThreatshieldUiState(
    val preferences: ThreatPreferencesState = ThreatPreferencesState(),
    val isAuthenticated: Boolean = false,
    val isOfflineMode: Boolean = true,
    val domainBlocklistCount: Int = 0,
    val phoneReputationCount: Int = 0,
    val historyCount: Int = 0,
    val phoneList: List<UserPhoneListEntity> = emptyList(),
    val recentHistory: List<ThreatHistoryEntity> = emptyList(),
    val recentReports: List<ScanReportEntity> = emptyList(),
    val vpnStats: DnsVpnStats = DnsVpnStats(),
    val lastCallLookup: PhoneReputationResult? = null,
    val callStatusMessage: String? = null,
    val lastSmsResult: SmsAnalysisResult? = null,
    val lastUrlResult: SmsAnalysisResult? = null,
    val lastApkReport: SafeApkArchiveReport? = null,
    val apkStatusMessage: String? = null,
    val lastPrivacyReport: PrivacyRiskReport? = null,
    val syncStatusMessage: String? = null,
    val authStatusMessage: String? = null,
    val isBusy: Boolean = false,
)

private data class LocalActionState(
    val isAuthenticated: Boolean = false,
    val isOfflineMode: Boolean = true,
    val lastCallLookup: PhoneReputationResult? = null,
    val callStatusMessage: String? = null,
    val lastSmsResult: SmsAnalysisResult? = null,
    val lastUrlResult: SmsAnalysisResult? = null,
    val lastApkReport: SafeApkArchiveReport? = null,
    val apkStatusMessage: String? = null,
    val lastPrivacyReport: PrivacyRiskReport? = null,
    val syncStatusMessage: String? = null,
    val authStatusMessage: String? = null,
    val isBusy: Boolean = false,
)

class ThreatshieldViewModel(
    private val repository: ThreatshieldRepository,
) : ViewModel() {

    private val localState = MutableStateFlow(
        LocalActionState(isAuthenticated = repository.isAuthenticated()),
    )

    val uiState: StateFlow<ThreatshieldUiState> = combine(
        repository.preferences,
        repository.phoneList,
        repository.recentHistory,
        repository.recentReports,
        combine(
            repository.domainCount,
            repository.phoneReputationCount,
            repository.historyCount,
            ThreatshieldVpnService.stats,
            localState,
        ) { domains, phones, historyTotal, vpn, action ->
            CountsAndActions(domains, phones, historyTotal, vpn, action)
        },
    ) { prefs, phoneList, history, reports, tail ->
        ThreatshieldUiState(
            preferences = prefs,
            isAuthenticated = tail.action.isAuthenticated,
            isOfflineMode = tail.action.isOfflineMode,
            domainBlocklistCount = tail.domains,
            phoneReputationCount = tail.phones,
            historyCount = tail.historyTotal,
            phoneList = phoneList,
            recentHistory = history,
            recentReports = reports,
            vpnStats = tail.vpn,
            lastCallLookup = tail.action.lastCallLookup,
            callStatusMessage = tail.action.callStatusMessage,
            lastSmsResult = tail.action.lastSmsResult,
            lastUrlResult = tail.action.lastUrlResult,
            lastApkReport = tail.action.lastApkReport,
            apkStatusMessage = tail.action.apkStatusMessage,
            lastPrivacyReport = tail.action.lastPrivacyReport,
            syncStatusMessage = tail.action.syncStatusMessage,
            authStatusMessage = tail.action.authStatusMessage,
            isBusy = tail.action.isBusy,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000L),
        initialValue = ThreatshieldUiState(),
    )

    private data class CountsAndActions(
        val domains: Int,
        val phones: Int,
        val historyTotal: Int,
        val vpn: DnsVpnStats,
        val action: LocalActionState,
    )

    // --- Onboarding ---

    fun completeOnboarding() {
        viewModelScope.launch { repository.setOnboardingCompleted(true) }
    }

    // --- Call Protection ---

    fun checkPhoneNumber(rawNumber: String) {
        viewModelScope.launch {
            val result = repository.checkPhoneLocally(rawNumber)
            result.fold(
                onSuccess = { match ->
                    localState.update {
                        it.copy(
                            lastCallLookup = match,
                            callStatusMessage = if (match == null) {
                                "No match in local whitelist, blacklist, or reputation cache."
                            } else {
                                "Matched ${match.category} (${match.recommendedAction.name}, score ${match.riskScore})."
                            },
                        )
                    }
                },
                onFailure = { error ->
                    localState.update { it.copy(callStatusMessage = error.message ?: "Lookup failed.") }
                },
            )
        }
    }

    fun addPhoneListEntry(rawNumber: String, listType: String, note: String?) {
        viewModelScope.launch {
            val result = repository.upsertPhoneListEntry(rawNumber, listType, note)
            localState.update {
                it.copy(
                    callStatusMessage = result.fold(
                        onSuccess = { "Saved to $listType." },
                        onFailure = { err -> err.message ?: "Could not save phone number." },
                    ),
                )
            }
        }
    }

    fun removePhoneListEntry(phoneKey: String) {
        viewModelScope.launch {
            repository.removePhoneListEntry(phoneKey)
            localState.update { it.copy(callStatusMessage = "Removed entry from phone list.") }
        }
    }

    // --- SMS & URL Protection ---

    fun analyzeSms(rawText: String) {
        viewModelScope.launch {
            val result = repository.analyzeSmsLocally(rawText)
            localState.update { it.copy(lastSmsResult = result) }
        }
    }

    fun analyzeUrl(rawUrl: String) {
        viewModelScope.launch {
            val result = repository.analyzeUrlLocally(rawUrl)
            localState.update { it.copy(lastUrlResult = result) }
        }
    }

    // --- Malware & Privacy ---

    fun inspectApkPath(path: String) {
        viewModelScope.launch {
            val trimmed = path.trim()
            if (trimmed.isEmpty()) {
                localState.update { it.copy(apkStatusMessage = "Select an APK file path first.") }
                return@launch
            }
            val file = File(trimmed)
            if (!file.exists() || !file.isFile) {
                localState.update { it.copy(apkStatusMessage = "File not found or unreadable.") }
                return@launch
            }
            localState.update { it.copy(isBusy = true, apkStatusMessage = null) }
            val result = repository.inspectApkFile(file)
            localState.update {
                it.copy(
                    isBusy = false,
                    lastApkReport = result.getOrNull(),
                    apkStatusMessage = result.fold(
                        onSuccess = { report -> "Static inspection finished (${report.entryCount} entries)." },
                        onFailure = { err -> err.message ?: "APK inspection rejected." },
                    ),
                )
            }
        }
    }

    fun evaluatePrivacy(packageName: String, permissions: Set<String>) {
        viewModelScope.launch {
            val report = repository.evaluatePrivacyPermissions(packageName, permissions)
            localState.update { it.copy(lastPrivacyReport = report) }
        }
    }

    // --- Sync & Auth ---

    fun triggerSyncNow() {
        viewModelScope.launch {
            localState.update { it.copy(isBusy = true, syncStatusMessage = "Syncing threat feeds...") }
            val result = repository.syncThreatIntelligence()
            localState.update {
                it.copy(
                    isBusy = false,
                    isOfflineMode = result.isFailure,
                    syncStatusMessage = result.fold(
                        onSuccess = { out ->
                            "Synced ${out.feedVersion} (+${out.domainsAdded} domains, +${out.phonesAdded} phones)."
                        },
                        onFailure = { err ->
                            "Offline / sync unavailable: ${err.message ?: "connection failed"}"
                        },
                    ),
                )
            }
        }
    }

    fun login(email: String, password: String) {
        viewModelScope.launch {
            localState.update { it.copy(isBusy = true, authStatusMessage = null) }
            val result = repository.login(email, password)
            localState.update {
                it.copy(
                    isBusy = false,
                    isAuthenticated = result.isSuccess,
                    isOfflineMode = result.isFailure,
                    authStatusMessage = result.fold(
                        onSuccess = { session -> "Signed in as ${session.user.email}." },
                        onFailure = { err -> "Sign-in failed: ${err.message ?: "server unavailable"}" },
                    ),
                )
            }
        }
    }

    fun register(email: String, password: String, displayName: String?) {
        viewModelScope.launch {
            localState.update { it.copy(isBusy = true, authStatusMessage = null) }
            val result = repository.register(email, password, displayName)
            localState.update {
                it.copy(
                    isBusy = false,
                    isAuthenticated = result.isSuccess,
                    isOfflineMode = result.isFailure,
                    authStatusMessage = result.fold(
                        onSuccess = { session -> "Account created for ${session.user.email}." },
                        onFailure = { err -> "Registration failed: ${err.message ?: "server unavailable"}" },
                    ),
                )
            }
        }
    }

    fun logout() {
        viewModelScope.launch {
            repository.logout()
            localState.update {
                it.copy(
                    isAuthenticated = false,
                    authStatusMessage = "Signed out; local encrypted tokens cleared.",
                )
            }
        }
    }

    // --- Settings ---

    fun setCallProtectionEnabled(enabled: Boolean) {
        viewModelScope.launch { repository.setCallProtectionEnabled(enabled) }
    }

    fun setAutoBlockHighRiskCalls(enabled: Boolean) {
        viewModelScope.launch { repository.setAutoBlockHighRiskCalls(enabled) }
    }

    fun setSmsLocalScanningEnabled(enabled: Boolean) {
        viewModelScope.launch { repository.setSmsLocalScanningEnabled(enabled) }
    }

    fun setDnsVpnProtectionEnabled(enabled: Boolean) {
        viewModelScope.launch { repository.setDnsVpnProtectionEnabled(enabled) }
    }

    fun setPrivacyAlertsEnabled(enabled: Boolean) {
        viewModelScope.launch { repository.setPrivacyAlertsEnabled(enabled) }
    }

    fun setCloudLookupEnabled(enabled: Boolean) {
        viewModelScope.launch { repository.setCloudReputationLookupEnabled(enabled) }
    }

    fun saveApiBaseUrl(url: String) {
        viewModelScope.launch {
            repository.setApiBaseUrl(url)
            localState.update { it.copy(syncStatusMessage = "Saved API endpoint URL.") }
        }
    }

    fun clearLocalHistory() {
        viewModelScope.launch { repository.clearLocalHistory() }
    }

    companion object {
        fun factory(repository: ThreatshieldRepository): ViewModelProvider.Factory {
            return object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    return ThreatshieldViewModel(repository) as T
                }
            }
        }
    }
}

package com.threatshield.app

import android.app.Application
import android.content.Context
import com.threatshield.app.data.ThreatshieldRepository
import com.threatshield.app.network.KeystoreTokenStore
import com.threatshield.app.network.TokenStore
import com.threatshield.app.sync.ThreatIntelSyncWorker
import com.threatshield.db.ThreatDatabase
import com.threatshield.db.ThreatPreferencesRepository
import com.threatshield.db.ThreatPreferencesStore
import com.threatshield.db.threatshieldPreferencesDataStore
import com.threatshield.malware.ApkInspector
import com.threatshield.malware.DefaultApkMetadataInspector
import com.threatshield.malware.SafeApkArchiveInspector
import com.threatshield.privacy.PrivacyRiskEvaluator
import com.threatshield.sms.LocalSmsAnalyzer

/**
 * Manual dependency container wiring Room, DataStore, Keystore token storage,
 * local security analyzers, and the offline-first [ThreatshieldRepository].
 */
class ThreatshieldContainer(context: Context) {
    private val appContext = context.applicationContext

    val threatDatabase: ThreatDatabase by lazy {
        ThreatDatabase.getInstance(appContext)
    }

    val preferencesStore: ThreatPreferencesStore by lazy {
        ThreatPreferencesRepository(appContext.threatshieldPreferencesDataStore)
    }

    val tokenStore: TokenStore by lazy {
        KeystoreTokenStore(appContext)
    }

    val localSmsAnalyzer: LocalSmsAnalyzer by lazy {
        LocalSmsAnalyzer()
    }

    val apkInspector: ApkInspector by lazy {
        DefaultApkMetadataInspector(appContext)
    }

    val safeArchiveInspector: SafeApkArchiveInspector by lazy {
        SafeApkArchiveInspector()
    }

    val privacyRiskEvaluator: PrivacyRiskEvaluator by lazy {
        PrivacyRiskEvaluator()
    }

    val repository: ThreatshieldRepository by lazy {
        ThreatshieldRepository(
            database = threatDatabase,
            preferencesStore = preferencesStore,
            tokenStore = tokenStore,
            smsAnalyzer = localSmsAnalyzer,
            apkInspector = apkInspector,
            safeArchiveInspector = safeArchiveInspector,
            privacyEvaluator = privacyRiskEvaluator,
        )
    }
}

class ThreatshieldApp : Application() {
    lateinit var container: ThreatshieldContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = ThreatshieldContainer(this)
        ThreatIntelSyncWorker.schedulePeriodicSync(this)
    }
}

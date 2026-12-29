//! Shared application state injected into Axum route handlers.

use std::sync::Arc;
use std::time::Duration;

use redis::aio::ConnectionManager;
use sqlx::PgPool;
use threatshield_auth::JwtManager;
use threatshield_call_engine::DefaultCallAnalyzer;
use threatshield_database::{create_pg_pool, create_redis_client};
use threatshield_malware_engine::DefaultMalwareAnalyzer;
use threatshield_privacy_engine::DefaultPrivacyAnalyzer;
use threatshield_risk_engine::RiskEngine;
use threatshield_sms_engine::{DefaultSmsAnalyzer, DefaultUrlAnalyzer};
use threatshield_threat_intelligence::{
    IntelClientConfig, IntelligenceRegistry, IntelligenceSource, PhishTankSource,
    SafeBrowsingSource, UrlhausSource, VirusTotalSource,
};

use crate::config::{AppConfig, AppEnv};
use crate::error::AppError;
use crate::metrics::MetricsRegistry;
use crate::object_store::ObjectStore;

/// Cheaply cloneable state shared across all HTTP request tasks.
#[derive(Clone)]
pub struct AppState {
    pub env: AppEnv,
    pub version: &'static str,
    pub config: Arc<AppConfig>,
    pub risk_engine: Arc<RiskEngine>,
    pub call_analyzer: Arc<DefaultCallAnalyzer>,
    pub sms_analyzer: Arc<DefaultSmsAnalyzer>,
    pub url_analyzer: Arc<DefaultUrlAnalyzer>,
    pub malware_analyzer: Arc<DefaultMalwareAnalyzer>,
    pub privacy_analyzer: Arc<DefaultPrivacyAnalyzer>,
    pub jwt_manager: Option<Arc<JwtManager>>,
    pub db_pool: Option<PgPool>,
    pub redis_client: Option<ConnectionManager>,
    pub object_store: Option<Arc<ObjectStore>>,
    pub intel_registry: IntelligenceRegistry,
    pub metrics: Arc<MetricsRegistry>,
}

impl AppState {
    /// Builds [`AppState`] from validated [`AppConfig`], connecting to
    /// PostgreSQL, Redis, and optional S3-compatible quarantine storage.
    pub async fn from_config(config: &AppConfig) -> Result<Self, anyhow::Error> {
        let risk_engine = Arc::new(RiskEngine::default());
        let call_analyzer = Arc::new(DefaultCallAnalyzer::new((*risk_engine).clone()));
        let sms_analyzer = Arc::new(DefaultSmsAnalyzer::new((*risk_engine).clone()));
        let url_analyzer = Arc::new(DefaultUrlAnalyzer::new((*risk_engine).clone()));
        let malware_analyzer = Arc::new(DefaultMalwareAnalyzer::new((*risk_engine).clone()));
        let privacy_analyzer = Arc::new(DefaultPrivacyAnalyzer::new((*risk_engine).clone()));
        let metrics = Arc::new(MetricsRegistry::new());

        let jwt_manager = match &config.jwt {
            Some(jwt_cfg) => Some(Arc::new(JwtManager::new(jwt_cfg.clone())?)),
            None => None,
        };

        let db_pool = match &config.database {
            Some(db_cfg) => match create_pg_pool(db_cfg).await {
                Ok(pool) => {
                    tracing::info!(
                        max_connections = db_cfg.max_connections,
                        "connected to PostgreSQL pool"
                    );
                    Some(pool)
                }
                Err(err) if config.env.is_production() => {
                    return Err(anyhow::anyhow!("failed to connect to PostgreSQL: {err}"));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "PostgreSQL unavailable; continuing in non-production mode");
                    None
                }
            },
            None => None,
        };

        let redis_client = match &config.redis {
            Some(redis_cfg) => match create_redis_client(redis_cfg).await {
                Ok(client) => {
                    tracing::info!("connected to Redis client");
                    Some(client)
                }
                Err(err) if config.env.is_production() => {
                    return Err(anyhow::anyhow!("failed to connect to Redis: {err}"));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Redis unavailable; continuing in non-production mode");
                    None
                }
            },
            None => None,
        };

        let object_store = match &config.s3 {
            Some(s3_cfg) => Some(Arc::new(ObjectStore::from_s3_config(
                s3_cfg,
                config.max_upload_bytes,
            )?)),
            None => None,
        };

        let intel_client_cfg = IntelClientConfig {
            timeout: Duration::from_secs(config.threat_intel.timeout_secs),
            ..IntelClientConfig::default()
        };
        let intel_registry = build_intel_registry(config, intel_client_cfg)?;

        Ok(Self {
            env: config.env,
            version: env!("CARGO_PKG_VERSION"),
            config: Arc::new(config.clone()),
            risk_engine,
            call_analyzer,
            sms_analyzer,
            url_analyzer,
            malware_analyzer,
            privacy_analyzer,
            jwt_manager,
            db_pool,
            redis_client,
            object_store,
            intel_registry,
            metrics,
        })
    }

    /// Creates a minimal stateless [`AppState`] without live external
    /// connections (for unit and router tests).
    pub fn minimal(env: AppEnv) -> Self {
        let risk_engine = Arc::new(RiskEngine::default());
        let config = AppConfig {
            env,
            bind_addr: "127.0.0.1:0"
                .parse()
                .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            http_max_body_bytes: 1024 * 1024,
            max_upload_bytes: 5 * 1024 * 1024,
            http_request_timeout_secs: 10,
            rate_limit_per_minute: 120,
            cors_allowed_origins: Vec::new(),
            enable_metrics: true,
            worker_queue_key: "threatshield:queue:malware_scans".to_string(),
            jwt: None,
            database: None,
            redis: None,
            s3: None,
            threat_intel: crate::config::ThreatIntelKeys::default(),
        };

        Self {
            env,
            version: env!("CARGO_PKG_VERSION"),
            config: Arc::new(config),
            call_analyzer: Arc::new(DefaultCallAnalyzer::new((*risk_engine).clone())),
            sms_analyzer: Arc::new(DefaultSmsAnalyzer::new((*risk_engine).clone())),
            url_analyzer: Arc::new(DefaultUrlAnalyzer::new((*risk_engine).clone())),
            malware_analyzer: Arc::new(DefaultMalwareAnalyzer::new((*risk_engine).clone())),
            privacy_analyzer: Arc::new(DefaultPrivacyAnalyzer::new((*risk_engine).clone())),
            risk_engine,
            jwt_manager: None,
            db_pool: None,
            redis_client: None,
            object_store: None,
            intel_registry: IntelligenceRegistry::default(),
            metrics: Arc::new(MetricsRegistry::new()),
        }
    }

    pub fn require_db(&self) -> Result<&PgPool, AppError> {
        self.db_pool.as_ref().ok_or_else(|| {
            AppError::ServiceUnavailable("PostgreSQL database is not connected".to_string())
        })
    }

    pub fn require_jwt(&self) -> Result<&JwtManager, AppError> {
        self.jwt_manager.as_deref().ok_or_else(|| {
            AppError::ServiceUnavailable("authentication service is not configured".to_string())
        })
    }

    pub fn redis_conn(&self) -> Option<ConnectionManager> {
        self.redis_client.clone()
    }
}

fn build_intel_registry(
    config: &AppConfig,
    client_cfg: IntelClientConfig,
) -> Result<IntelligenceRegistry, anyhow::Error> {
    let sb = SafeBrowsingSource::new(
        config.threat_intel.safe_browsing_api_key.clone(),
        client_cfg.clone(),
    )?;
    let uh = UrlhausSource::new(config.threat_intel.urlhaus_auth_key.clone(), client_cfg.clone())?;
    let pt = PhishTankSource::new(
        config.threat_intel.phishtank_api_key.clone(),
        client_cfg.clone(),
    )?;
    let vt = VirusTotalSource::new(config.threat_intel.virustotal_api_key.clone(), client_cfg)?;

    let sources: Vec<Arc<dyn IntelligenceSource>> = vec![
        Arc::new(sb),
        Arc::new(uh),
        Arc::new(pt),
        Arc::new(vt),
    ];

    Ok(IntelligenceRegistry::new(sources))
}

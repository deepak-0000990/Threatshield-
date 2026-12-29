//! Privacy-first SMS phishing analysis and URL reputation routes.
//!
//! Privacy invariant:
//! - Raw SMS bodies are analyzed strictly in memory and NEVER logged, echoed
//!   back, or persisted to PostgreSQL/Redis.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use threatshield_auth::sha256_hex;
use threatshield_database::cache::{
    domain_cache_key, get_json_cache, set_json_cache, url_cache_key,
};
use threatshield_database::models::{DomainReputationRow, UrlReputationRow};
use threatshield_database::repositories::{
    get_domain_reputation, get_url_reputation, insert_security_event, InsertSecurityEventParams,
};
use threatshield_risk_engine::RiskLevel;
use threatshield_sms_engine::{
    canonicalize_url_without_query, SmsAnalysisRequest, SmsAnalyzer, UrlAnalysisRequest,
    UrlAnalysisResponse, UrlAnalyzer,
};
use threatshield_threat_intelligence::ThreatIntelError;
use uuid::Uuid;

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::routes::{
    confidence_level_str, recommended_action_str, risk_level_str, threat_category_str,
};
use crate::state::AppState;

const URL_CACHE_TTL_SECS: u64 = 300;

#[derive(Deserialize)]
pub struct AnalyzeSmsBody {
    pub sender: String,
    pub body: String,
    pub sender_reputation_score: Option<u8>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct AnalyzeUrlBody {
    pub url: String,
    #[serde(default)]
    pub check_upstream_feeds: bool,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct FeedCheckNote {
    pub provider: &'static str,
    pub status: &'static str,
    pub malicious: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct UrlAnalyzeApiResponse {
    #[serde(flatten)]
    pub analysis: UrlAnalysisResponse,
    pub cache_hit: bool,
    pub upstream_checks: Vec<FeedCheckNote>,
}

pub async fn analyze_sms(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<AnalyzeSmsBody>,
) -> Result<impl IntoResponse, AppError> {
    if req.sender.trim().is_empty() {
        return Err(AppError::Validation("sender must not be empty".to_string()));
    }

    let result = state
        .sms_analyzer
        .analyze(&SmsAnalysisRequest {
            sender: req.sender,
            body: req.body,
            sender_reputation_score: req.sender_reputation_score,
        })
        .map_err(|e| AppError::Validation(e.to_string()))?;

    state.metrics.record_scan_submitted("sms_heuristic");
    if result.assessment.level != RiskLevel::Low {
        state.metrics.record_threat_detected(
            threat_category_str(result.assessment.category),
            risk_level_str(result.assessment.level),
        );
    }

    if let Some(pool) = &state.db_pool {
        let codes: Vec<&str> = result.indicators.iter().map(|i| i.code.as_str()).collect();
        let _ = insert_security_event(
            pool,
            &InsertSecurityEventParams {
                user_id: Some(user.user_id),
                device_id: req.device_id.or(user.device_id),
                event_type: "sms_analyzed".to_string(),
                threat_category: threat_category_str(result.assessment.category).to_string(),
                risk_score: i16::from(result.assessment.score),
                risk_level: risk_level_str(result.assessment.level).to_string(),
                confidence_level: confidence_level_str(result.assessment.confidence).to_string(),
                recommended_action: recommended_action_str(result.assessment.recommended_action)
                    .to_string(),
                indicator_sha256: Some(result.message_sha256.clone()),
                indicator_codes: json!(codes),
                reasons: json!(result.assessment.reasons),
                metadata: json!({
                    "sender_sha256": result.sender_sha256,
                    "redacted_preview": result.redacted_preview,
                    "extracted_domains": result.extracted_domains,
                }),
            },
        )
        .await;
    }

    Ok((StatusCode::OK, Json(ApiResponse::ok(result))))
}

pub async fn analyze_url_endpoint(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<AnalyzeUrlBody>,
) -> Result<impl IntoResponse, AppError> {
    let (canonical_url, domain, _, _) =
        canonicalize_url_without_query(&req.url).map_err(|e| AppError::Validation(e.to_string()))?;
    let url_hash = sha256_hex(&canonical_url);

    let mut cache_hit = false;
    let mut upstream_score: Option<u8> = None;
    let mut is_blocklisted = false;
    let mut upstream_source: Option<String> = None;

    if let Some(mut conn) = state.redis_conn() {
        if let Ok(Some(cached_url)) =
            get_json_cache::<UrlReputationRow>(&mut conn, &url_cache_key(&url_hash)).await
        {
            cache_hit = true;
            upstream_score = Some(cached_url.risk_score.clamp(0, 100) as u8);
            upstream_source = Some("url_reputation_cache".to_string());
        } else if let Ok(Some(cached_domain)) =
            get_json_cache::<DomainReputationRow>(&mut conn, &domain_cache_key(&domain)).await
        {
            cache_hit = true;
            is_blocklisted = cached_domain.is_blocklisted;
            upstream_score = Some(cached_domain.risk_score.clamp(0, 100) as u8);
            upstream_source = Some("domain_reputation_cache".to_string());
        }
    }

    if !cache_hit {
        if let Some(pool) = &state.db_pool {
            if let Ok(Some(url_row)) = get_url_reputation(pool, &url_hash).await {
                upstream_score = Some(url_row.risk_score.clamp(0, 100) as u8);
                upstream_source = Some("url_reputation_db".to_string());
                if let Some(mut conn) = state.redis_conn() {
                    let _ = set_json_cache(
                        &mut conn,
                        &url_cache_key(&url_hash),
                        &url_row,
                        URL_CACHE_TTL_SECS,
                    )
                    .await;
                }
            } else if let Ok(Some(domain_row)) = get_domain_reputation(pool, &domain).await {
                is_blocklisted = domain_row.is_blocklisted;
                upstream_score = Some(domain_row.risk_score.clamp(0, 100) as u8);
                upstream_source = Some("domain_reputation_db".to_string());
                if let Some(mut conn) = state.redis_conn() {
                    let _ = set_json_cache(
                        &mut conn,
                        &domain_cache_key(&domain),
                        &domain_row,
                        URL_CACHE_TTL_SECS,
                    )
                    .await;
                }
            }
        }
    }

    let mut upstream_checks = Vec::new();
    if req.check_upstream_feeds {
        for src in state.intel_registry.sources() {
            let provider_name = src.provider().as_str();
            if !src.is_enabled() {
                upstream_checks.push(FeedCheckNote {
                    provider: provider_name,
                    status: "not_configured",
                    malicious: None,
                });
                continue;
            }
            match src.lookup_url(&canonical_url).await {
                Ok(hit) => {
                    if hit.malicious {
                        is_blocklisted = true;
                        let new_score = hit.confidence.max(upstream_score.unwrap_or(0));
                        upstream_score = Some(new_score);
                        upstream_source = Some(provider_name.to_string());
                    }
                    upstream_checks.push(FeedCheckNote {
                        provider: provider_name,
                        status: "checked",
                        malicious: Some(hit.malicious),
                    });
                }
                Err(ThreatIntelError::NotConfigured { .. }) => {
                    upstream_checks.push(FeedCheckNote {
                        provider: provider_name,
                        status: "not_configured",
                        malicious: None,
                    });
                }
                Err(err) => {
                    tracing::warn!(provider = provider_name, error = %err, "upstream URL check failed");
                    upstream_checks.push(FeedCheckNote {
                        provider: provider_name,
                        status: "error",
                        malicious: None,
                    });
                }
            }
        }
    }

    let analysis = state
        .url_analyzer
        .analyze_url(&UrlAnalysisRequest {
            url: req.url,
            upstream_reputation_score: upstream_score,
            is_blocklisted,
            upstream_source,
        })
        .map_err(|e| AppError::Validation(e.to_string()))?;

    state.metrics.record_scan_submitted("url_scan");
    if analysis.assessment.level != RiskLevel::Low {
        state.metrics.record_threat_detected(
            threat_category_str(analysis.assessment.category),
            risk_level_str(analysis.assessment.level),
        );
    }

    if let Some(pool) = &state.db_pool {
        let codes: Vec<&str> = analysis.indicators.iter().map(|i| i.code.as_str()).collect();
        let _ = insert_security_event(
            pool,
            &InsertSecurityEventParams {
                user_id: Some(user.user_id),
                device_id: req.device_id.or(user.device_id),
                event_type: "url_checked".to_string(),
                threat_category: threat_category_str(analysis.assessment.category).to_string(),
                risk_score: i16::from(analysis.assessment.score),
                risk_level: risk_level_str(analysis.assessment.level).to_string(),
                confidence_level: confidence_level_str(analysis.assessment.confidence).to_string(),
                recommended_action: recommended_action_str(analysis.assessment.recommended_action)
                    .to_string(),
                indicator_sha256: Some(analysis.url_sha256.clone()),
                indicator_codes: json!(codes),
                reasons: json!(analysis.assessment.reasons),
                metadata: json!({
                    "domain": analysis.domain,
                    "cache_hit": cache_hit,
                }),
            },
        )
        .await;
    }

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(UrlAnalyzeApiResponse {
            analysis,
            cache_hit,
            upstream_checks,
        })),
    ))
}

//! Call protection routes: analyze, reputation lookup, spam reporting, and personal lists.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use threatshield_auth::sha256_hex;
use threatshield_call_engine::{
    normalize_e164, CallAnalysisRequest, CallAnalyzer, CallReputationSignal,
};
use threatshield_database::cache::{get_json_cache, phone_cache_key, set_json_cache};
use threatshield_database::models::PhoneReputationRow;
use threatshield_database::repositories::{
    create_threat_report, delete_user_phone_list, get_phone_reputation, get_user_phone_list_entry,
    insert_security_event, list_user_phone_lists, upsert_phone_report, upsert_user_phone_list,
    InsertSecurityEventParams,
};
use threatshield_risk_engine::RiskLevel;
use uuid::Uuid;

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::routes::{
    confidence_level_str, recommended_action_str, risk_level_str, threat_category_str,
};
use crate::state::AppState;

const PHONE_CACHE_TTL_SECS: u64 = 300;

#[derive(Debug, Deserialize)]
pub struct AnalyzeCallBody {
    pub phone_number: String,
    pub default_country_code: Option<String>,
    pub caller_display_name: Option<String>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct PhoneQuery {
    pub phone: String,
    pub default_country_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReportCallBody {
    pub phone_number: String,
    pub default_country_code: Option<String>,
    pub category: String,
    pub notes: Option<String>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct PhoneListQuery {
    pub list_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertPhoneListBody {
    pub phone_number: String,
    pub default_country_code: Option<String>,
    pub list_type: String,
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReputationLookupResponse {
    pub normalized_number: String,
    pub found: bool,
    pub reputation: Option<PhoneReputationRow>,
}

pub async fn analyze_call(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<AnalyzeCallBody>,
) -> Result<impl IntoResponse, AppError> {
    let normalized = normalize_e164(&req.phone_number, req.default_country_code.as_deref())
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let mut is_whitelisted = false;
    let mut is_blacklisted = false;
    let mut rep_row: Option<PhoneReputationRow> = None;

    if let Some(mut conn) = state.redis_conn() {
        let key = phone_cache_key(&normalized);
        if let Ok(Some(cached)) = get_json_cache::<PhoneReputationRow>(&mut conn, &key).await {
            rep_row = Some(cached);
        }
    }

    if let Some(pool) = &state.db_pool {
        if let Ok(Some(entry)) = get_user_phone_list_entry(pool, user.user_id, &normalized).await {
            is_whitelisted = entry.list_type == "whitelist";
            is_blacklisted = entry.list_type == "blacklist";
        }
        if rep_row.is_none() {
            if let Ok(found) = get_phone_reputation(pool, &normalized).await {
                if let Some(ref row) = found {
                    if let Some(mut conn) = state.redis_conn() {
                        let _ = set_json_cache(
                            &mut conn,
                            &phone_cache_key(&normalized),
                            row,
                            PHONE_CACHE_TTL_SECS,
                        )
                        .await;
                    }
                }
                rep_row = found;
            }
        }
    }

    let signal = rep_row.as_ref().map(|r| CallReputationSignal {
        report_count: r.report_count.max(0) as u32,
        upstream_score: r.risk_score.clamp(0, 100) as u8,
        source: "phone_reputation_db".to_string(),
        suspected_fraud: r.threat_category == "fraud_call",
        attestation_failed: false,
    });

    let result = state
        .call_analyzer
        .analyze(&CallAnalysisRequest {
            phone_number: normalized.clone(),
            default_country_code: req.default_country_code,
            caller_display_name: req.caller_display_name,
            is_whitelisted,
            is_blacklisted,
            reputation: signal,
        })
        .map_err(|e| AppError::Validation(e.to_string()))?;

    state.metrics.record_scan_submitted("call_lookup");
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
                event_type: "call_screened".to_string(),
                threat_category: threat_category_str(result.assessment.category).to_string(),
                risk_score: i16::from(result.assessment.score),
                risk_level: risk_level_str(result.assessment.level).to_string(),
                confidence_level: confidence_level_str(result.assessment.confidence).to_string(),
                recommended_action: recommended_action_str(result.assessment.recommended_action)
                    .to_string(),
                indicator_sha256: Some(sha256_hex(&normalized)),
                indicator_codes: json!(codes),
                reasons: json!(result.assessment.reasons),
                metadata: json!({ "list_override": result.list_override }),
            },
        )
        .await;
    }

    Ok((StatusCode::OK, Json(ApiResponse::ok(result))))
}

pub async fn get_reputation(
    State(state): State<AppState>,
    AuthenticatedUser(_user): AuthenticatedUser,
    Query(query): Query<PhoneQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let normalized = normalize_e164(&query.phone, query.default_country_code.as_deref())
        .map_err(|e| AppError::Validation(e.to_string()))?;

    if let Some(mut conn) = state.redis_conn() {
        if let Ok(Some(cached)) =
            get_json_cache::<PhoneReputationRow>(&mut conn, &phone_cache_key(&normalized)).await
        {
            return Ok((
                StatusCode::OK,
                Json(ApiResponse::ok(ReputationLookupResponse {
                    normalized_number: normalized,
                    found: true,
                    reputation: Some(cached),
                })),
            ));
        }
    }

    let reputation = get_phone_reputation(pool, &normalized)
        .await
        .map_err(|_| AppError::Internal)?;

    if let Some(ref row) = reputation {
        if let Some(mut conn) = state.redis_conn() {
            let _ = set_json_cache(
                &mut conn,
                &phone_cache_key(&normalized),
                row,
                PHONE_CACHE_TTL_SECS,
            )
            .await;
        }
    }

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(ReputationLookupResponse {
            normalized_number: normalized,
            found: reputation.is_some(),
            reputation,
        })),
    ))
}

pub async fn report_call(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<ReportCallBody>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let normalized = normalize_e164(&req.phone_number, req.default_country_code.as_deref())
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let category = req.category.trim().to_ascii_lowercase();
    if !matches!(
        category.as_str(),
        "spam_call" | "fraud_call" | "fake_banking" | "otp_phishing" | "delivery_scam"
    ) {
        return Err(AppError::Validation(
            "unsupported call report category".to_string(),
        ));
    }

    let notes = req.notes.as_deref().map(|n| n.chars().take(500).collect::<String>());
    let initial_score: i16 = if category == "fraud_call" { 45 } else { 35 };

    let reputation = upsert_phone_report(
        pool,
        &normalized,
        None,
        &category,
        initial_score,
        "suspicious",
        "low",
    )
    .await
    .map_err(|_| AppError::Internal)?;

    let report = create_threat_report(
        pool,
        Some(user.user_id),
        req.device_id.or(user.device_id),
        "phone",
        &sha256_hex(&normalized),
        Some(&normalized),
        &category,
        notes.as_deref(),
    )
    .await
    .map_err(|_| AppError::Internal)?;

    if let Some(mut conn) = state.redis_conn() {
        let _ = set_json_cache(
            &mut conn,
            &phone_cache_key(&normalized),
            &reputation,
            PHONE_CACHE_TTL_SECS,
        )
        .await;
    }

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::ok(json!({
            "report": report,
            "reputation": reputation
        }))),
    ))
}

pub async fn list_phone_lists(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<PhoneListQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let filter = query.list_type.as_deref().map(|s| s.trim().to_ascii_lowercase());
    if let Some(ref lt) = filter {
        if !matches!(lt.as_str(), "whitelist" | "blacklist") {
            return Err(AppError::Validation(
                "list_type must be 'whitelist' or 'blacklist'".to_string(),
            ));
        }
    }

    let rows = list_user_phone_lists(pool, user.user_id, filter.as_deref())
        .await
        .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(rows))))
}

pub async fn upsert_phone_list(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<UpsertPhoneListBody>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let normalized = normalize_e164(&req.phone_number, req.default_country_code.as_deref())
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let list_type = req.list_type.trim().to_ascii_lowercase();
    if !matches!(list_type.as_str(), "whitelist" | "blacklist") {
        return Err(AppError::Validation(
            "list_type must be 'whitelist' or 'blacklist'".to_string(),
        ));
    }
    let note = req.note.as_deref().map(|n| n.chars().take(240).collect::<String>());

    let row = upsert_user_phone_list(pool, user.user_id, &normalized, &list_type, note.as_deref())
        .await
        .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(row))))
}

pub async fn delete_phone_list(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<PhoneQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let normalized = normalize_e164(&query.phone, query.default_country_code.as_deref())
        .map_err(|e| AppError::Validation(e.to_string()))?;

    let deleted = delete_user_phone_list(pool, user.user_id, &normalized)
        .await
        .map_err(|_| AppError::Internal)?;

    if !deleted {
        return Err(AppError::NotFound("phone list entry not found".to_string()));
    }

    Ok((StatusCode::OK, Json(ApiResponse::ok(json!({ "deleted": true })))))
}

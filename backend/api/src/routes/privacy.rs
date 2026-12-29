//! Privacy and spyware-risk audit routes.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use threatshield_auth::sha256_hex;
use threatshield_database::repositories::{
    insert_security_event, list_security_events, InsertSecurityEventParams,
};
use threatshield_privacy_engine::{AppPrivacySnapshot, PrivacyAnalyzer};
use threatshield_risk_engine::RiskLevel;
use uuid::Uuid;

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::routes::{
    confidence_level_str, recommended_action_str, risk_level_str, threat_category_str,
};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct PrivacyAnalyzeRequest {
    pub package_name: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub accessibility_enabled: bool,
    #[serde(default)]
    pub device_admin_enabled: bool,
    #[serde(default)]
    pub hidden_launcher_icon: bool,
    #[serde(default)]
    pub unknown_installer_source: bool,
    #[serde(default)]
    pub persistent_background_activity: bool,
    pub android_api_level: Option<u32>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ReportsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn analyze_privacy(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<PrivacyAnalyzeRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pkg = req.package_name.trim();
    if pkg.is_empty() || pkg.len() > 255 {
        return Err(AppError::Validation(
            "package_name must be between 1 and 255 characters".to_string(),
        ));
    }

    let snapshot = AppPrivacySnapshot {
        package_name: pkg.to_string(),
        permissions: req.permissions,
        accessibility_enabled: req.accessibility_enabled,
        device_admin_enabled: req.device_admin_enabled,
        hidden_launcher_icon: req.hidden_launcher_icon,
        unknown_installer_source: req.unknown_installer_source,
        persistent_background_activity: req.persistent_background_activity,
        android_api_level: req.android_api_level,
    };

    let result = state.privacy_analyzer.analyze(&snapshot);

    state.metrics.record_scan_submitted("privacy_audit");
    if result.assessment.level != RiskLevel::Low {
        state.metrics.record_threat_detected(
            threat_category_str(result.assessment.category),
            risk_level_str(result.assessment.level),
        );
    }

    if let Some(pool) = &state.db_pool {
        let codes: Vec<&str> = result.indicators.iter().map(|i| i.code.as_str()).collect();
        let event_type = if threat_category_str(result.assessment.category) == "spyware" {
            "spyware_alert"
        } else {
            "privacy_risk"
        };
        let _ = insert_security_event(
            pool,
            &InsertSecurityEventParams {
                user_id: Some(user.user_id),
                device_id: req.device_id.or(user.device_id),
                event_type: event_type.to_string(),
                threat_category: threat_category_str(result.assessment.category).to_string(),
                risk_score: i16::from(result.assessment.score),
                risk_level: risk_level_str(result.assessment.level).to_string(),
                confidence_level: confidence_level_str(result.assessment.confidence).to_string(),
                recommended_action: recommended_action_str(result.assessment.recommended_action)
                    .to_string(),
                indicator_sha256: Some(sha256_hex(pkg)),
                indicator_codes: json!(codes),
                reasons: json!(result.assessment.reasons),
                metadata: json!({
                    "package_name": pkg,
                    "limitations_count": result.limitations.len(),
                }),
            },
        )
        .await;
    }

    Ok((StatusCode::OK, Json(ApiResponse::ok(result))))
}

pub async fn list_reports(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<ReportsQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let rows = list_security_events(pool, user.user_id, Some("privacy_risk"), None, limit, offset)
        .await
        .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(rows))))
}

//! Threat intelligence feed version, update history, and sync trigger routes.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use threatshield_database::repositories::{
    get_latest_intelligence_version, list_intelligence_updates, record_intelligence_update,
};
use threatshield_threat_intelligence::ThreatIntelError;

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct UpdatesQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ProviderSyncOutcome {
    pub provider: &'static str,
    pub status: &'static str,
    pub records_fetched: usize,
    pub message: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IntelligenceVersionResponse {
    pub feeds: Vec<threatshield_database::models::IntelligenceVersionInfo>,
    pub configured_providers: Vec<threatshield_threat_intelligence::ProviderStatus>,
}

pub async fn get_version(State(state): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let feeds = match &state.db_pool {
        Some(pool) => get_latest_intelligence_version(pool)
            .await
            .map_err(|_| AppError::Internal)?,
        None => Vec::new(),
    };

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(IntelligenceVersionResponse {
            feeds,
            configured_providers: state.intel_registry.statuses(),
        })),
    ))
}

pub async fn get_updates(
    State(state): State<AppState>,
    AuthenticatedUser(_user): AuthenticatedUser,
    Query(query): Query<UpdatesQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let updates = list_intelligence_updates(pool, limit)
        .await
        .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(updates))))
}

pub async fn trigger_sync(
    State(state): State<AppState>,
    AuthenticatedUser(_user): AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let db_sources = get_latest_intelligence_version(pool)
        .await
        .map_err(|_| AppError::Internal)?;

    let mut outcomes = Vec::new();

    for src in state.intel_registry.sources() {
        let key = src.provider().as_str();
        if !src.is_enabled() {
            outcomes.push(ProviderSyncOutcome {
                provider: key,
                status: "not_configured",
                records_fetched: 0,
                message: Some("provider disabled or missing API key".to_string()),
            });
            continue;
        }

        let db_source_id = db_sources
            .iter()
            .find(|s| s.source_key == key)
            .map(|s| s.source_id);

        match src.fetch_updates(None).await {
            Ok(update) => {
                let count = update.indicators.len();
                if let Some(source_id) = db_source_id {
                    let _ = record_intelligence_update(
                        pool,
                        source_id,
                        &update.version.version,
                        "succeeded",
                        count as i32,
                        0,
                        0,
                        update.checksum_sha256.as_deref(),
                        None,
                    )
                    .await;
                }
                outcomes.push(ProviderSyncOutcome {
                    provider: key,
                    status: "succeeded",
                    records_fetched: count,
                    message: None,
                });
            }
            Err(ThreatIntelError::NotConfigured { .. }) => {
                outcomes.push(ProviderSyncOutcome {
                    provider: key,
                    status: "not_configured",
                    records_fetched: 0,
                    message: Some("missing required API key".to_string()),
                });
            }
            Err(err) => {
                let msg = err.to_string();
                if let Some(source_id) = db_source_id {
                    let _ = record_intelligence_update(
                        pool,
                        source_id,
                        "sync-error",
                        "failed",
                        0,
                        0,
                        0,
                        None,
                        Some(&msg),
                    )
                    .await;
                }
                outcomes.push(ProviderSyncOutcome {
                    provider: key,
                    status: "failed",
                    records_fetched: 0,
                    message: Some(msg),
                });
            }
        }
    }

    Ok((StatusCode::OK, Json(ApiResponse::ok(outcomes))))
}

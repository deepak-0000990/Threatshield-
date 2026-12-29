//! Liveness and readiness endpoints for container orchestrators and monitoring.

use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use serde::Serialize;

use crate::error::ApiResponse;
use crate::state::AppState;

/// Component health state reported honestly without faking connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyStatus {
    Up,
    Down,
    NotConfigured,
}

#[derive(Debug, Clone, Serialize)]
pub struct LivenessPayload {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    pub environment: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessPayload {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    pub environment: &'static str,
    pub database: DependencyStatus,
    pub redis: DependencyStatus,
    pub threat_intel_enabled_providers: usize,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health/live", get(liveness))
        .route("/health/ready", get(readiness))
}

async fn liveness(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(ApiResponse::ok(LivenessPayload {
            status: "ok",
            service: "threatshield-api",
            version: state.version,
            environment: state.env.as_str(),
        })),
    )
}

async fn readiness(State(state): State<AppState>) -> impl IntoResponse {
    let database = match &state.db_pool {
        None => DependencyStatus::NotConfigured,
        Some(pool) => match sqlx::query("SELECT 1").execute(pool).await {
            Ok(_) => DependencyStatus::Up,
            Err(err) => {
                tracing::warn!(error = %err, "database readiness probe failed");
                DependencyStatus::Down
            }
        },
    };

    let redis = match &state.redis_client {
        None => DependencyStatus::NotConfigured,
        Some(client) => {
            let mut conn = client.clone();
            match redis::cmd("PING").query_async::<String>(&mut conn).await {
                Ok(_) => DependencyStatus::Up,
                Err(err) => {
                    tracing::warn!(error = %err, "redis readiness probe failed");
                    DependencyStatus::Down
                }
            }
        }
    };

    let any_down = database == DependencyStatus::Down || redis == DependencyStatus::Down;
    let missing_required_in_prod = state.env.is_production()
        && (database == DependencyStatus::NotConfigured
            || redis == DependencyStatus::NotConfigured);
    let is_ready = !any_down && !missing_required_in_prod;

    let status_code = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let payload = ReadinessPayload {
        status: if is_ready { "ready" } else { "not_ready" },
        service: "threatshield-api",
        version: state.version,
        environment: state.env.as_str(),
        database,
        redis,
        threat_intel_enabled_providers: state.intel_registry.enabled_providers().len(),
    };

    (status_code, Json(ApiResponse::ok(payload)))
}

//! Prometheus `/metrics` endpoint (internal network only; denied externally by Nginx).

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use threatshield_database::{cache::read_worker_telemetry, ping_postgres, ping_redis};

use crate::state::AppState;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub fn router() -> Router<AppState> {
    Router::new().route("/metrics", get(metrics_handler))
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    if !state.config.enable_metrics {
        return (StatusCode::NOT_FOUND, "metrics disabled").into_response();
    }

    let db_up = match &state.db_pool {
        Some(pool) => ping_postgres(pool).await.is_ok(),
        None => false,
    };
    state.metrics.set_db_up(db_up);

    let mut redis_up = false;
    if let Some(mut conn) = state.redis_conn() {
        redis_up = ping_redis(&mut conn).await.is_ok();
        if redis_up {
            if let Ok(telemetry) = read_worker_telemetry(&mut conn).await {
                let hb = telemetry.heartbeat_ts.unwrap_or(0);
                let active = telemetry.active_jobs.unwrap_or(0).max(0) as u64;
                state.metrics.set_worker_telemetry(hb, active);
            }
        }
    }
    state.metrics.set_redis_up(redis_up);

    let body = state.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
        .into_response()
}

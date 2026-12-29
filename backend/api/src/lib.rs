//! Threatshield HTTP API gateway library.
//!
//! Security boundary: `threatshield-api` orchestrates authentication,
//! reputation lookups, risk scoring, metrics, and job dispatch. It MUST NEVER
//! inspect or execute untrusted APK bytecode directly; APK static analysis runs
//! only inside the isolated `threatshield-worker` container.

pub mod config;
pub mod error;
pub mod metrics;
pub mod middleware;
pub mod object_store;
pub mod routes;
pub mod state;

use std::time::Duration;

use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::{middleware as axum_middleware, Router};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;
use tracing_subscriber::EnvFilter;

use crate::middleware::rate_limit::{metrics_middleware, rate_limit_middleware};
use crate::state::AppState;

/// Initializes structured JSON tracing.
///
/// Request headers, request bodies, passwords, JWTs, and SMS bodies are never
/// emitted by middleware spans.
pub fn init_tracing(default_filter: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_filter));

    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_target(true)
        .with_current_span(true)
        .with_span_list(false)
        .flatten_event(true)
        .try_init();
}

/// Builds the configured Axum [`Router`] with security, rate-limit, and
/// observability middleware.
pub fn build_router(
    state: AppState,
    max_body_bytes: usize,
    request_timeout: Duration,
    cors_allowed_origins: &[String],
) -> Router {
    let x_request_id = HeaderName::from_static("x-request-id");
    let cors = build_cors_layer(cors_allowed_origins, &x_request_id);

    let max_upload_b64 = state
        .config
        .max_upload_bytes
        .saturating_mul(4)
        .saturating_div(3)
        .saturating_add(64 * 1024);
    let outer_limit = max_body_bytes.max(max_upload_b64);

    Router::new()
        .merge(routes::health::router())
        .merge(routes::metrics::router())
        .nest("/api/v1", routes::v1::router(max_upload_b64))
        .layer(axum_middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(axum_middleware::from_fn_with_state(
            state.clone(),
            metrics_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(outer_limit))
        .layer(TimeoutLayer::new(request_timeout))
        .layer(cors)
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(
                    DefaultMakeSpan::new()
                        .level(Level::INFO)
                        .include_headers(false),
                )
                .on_response(
                    DefaultOnResponse::new()
                        .level(Level::INFO)
                        .include_headers(false),
                ),
        )
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid))
        .with_state(state)
}

fn build_cors_layer(allowed_origins: &[String], x_request_id: &HeaderName) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|raw| HeaderValue::from_str(raw).ok())
        .collect();

    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            x_request_id.clone(),
        ])
        .expose_headers([x_request_id.clone()]);

    if origins.is_empty() {
        base
    } else {
        base.allow_origin(AllowOrigin::list(origins))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use threatshield_risk_engine::{
        ConfidenceLevel, Indicator, RecommendedAction, RiskLevel, ThreatCategory,
    };
    use tower::ServiceExt;

    use crate::config::AppEnv;

    #[test]
    fn app_state_risk_engine_integration() {
        let state = AppState::minimal(AppEnv::Development);
        let indicators = vec![
            Indicator {
                code: "URL_KNOWN_PHISH".to_string(),
                description: "Matched phishing feed".to_string(),
                weight: 45,
                source: "phishtank".to_string(),
                severity: RiskLevel::High,
            },
            Indicator {
                code: "SMS_OTP_BAIT".to_string(),
                description: "OTP theft lure pattern".to_string(),
                weight: 35,
                source: "sms_heuristic".to_string(),
                severity: RiskLevel::High,
            },
        ];

        let assessment = state
            .risk_engine
            .evaluate(ThreatCategory::OtpPhishing, &indicators);
        assert_eq!(assessment.score, 80);
        assert_eq!(assessment.level, RiskLevel::High);
        assert_eq!(assessment.confidence, ConfidenceLevel::High);
        assert_eq!(assessment.recommended_action, RecommendedAction::Block);
    }

    #[tokio::test]
    async fn health_live_and_metrics_return_200() {
        let app = build_router(
            AppState::minimal(AppEnv::Development),
            1024 * 1024,
            Duration::from_secs(10),
            &[],
        );

        let live_req = Request::builder()
            .uri("/health/live")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("request build failed: {e}"));
        let live_resp = app
            .clone()
            .oneshot(live_req)
            .await
            .unwrap_or_else(|e| panic!("live request failed: {e}"));
        assert_eq!(live_resp.status(), StatusCode::OK);
        assert!(live_resp.headers().contains_key("x-request-id"));

        let metrics_req = Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("request build failed: {e}"));
        let metrics_resp = app
            .oneshot(metrics_req)
            .await
            .unwrap_or_else(|e| panic!("metrics request failed: {e}"));
        assert_eq!(metrics_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_ready_production_requires_datastores() {
        let app = build_router(
            AppState::minimal(AppEnv::Production),
            1024 * 1024,
            Duration::from_secs(10),
            &[],
        );

        let req = Request::builder()
            .uri("/health/ready")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("request build failed: {e}"));

        let response = app
            .oneshot(req)
            .await
            .unwrap_or_else(|e| panic!("request failed: {e}"));

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn protected_v1_route_rejects_missing_auth_when_jwt_unavailable() {
        let app = build_router(
            AppState::minimal(AppEnv::Development),
            1024 * 1024,
            Duration::from_secs(10),
            &[],
        );

        let sms_req = Request::builder()
            .method("POST")
            .uri("/api/v1/sms/analyze")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("request build failed: {e}"));
        let sms_resp = app
            .oneshot(sms_req)
            .await
            .unwrap_or_else(|e| panic!("sms request failed: {e}"));
        assert_eq!(sms_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

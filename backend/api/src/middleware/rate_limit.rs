//! Redis-backed fixed-window rate limiting and HTTP request metrics middleware.

use std::time::Instant;

use axum::{
    extract::{Request, State},
    http::{header, HeaderValue},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use threatshield_auth::sha256_hex;
use threatshield_database::cache::check_rate_limit;

use crate::error::AppError;
use crate::state::AppState;

const RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Enforces per-client fixed-window rate limits via Redis.
///
/// Fails open with a warning log if Redis is transiently unavailable so legitimate
/// protection requests are not hard-blocked by a cache outage.
pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    if path == "/health/live" || path == "/health/ready" || path == "/metrics" {
        return next.run(req).await;
    }

    let limit = state.config.rate_limit_per_minute;
    let client_key = derive_client_key(&req);
    let bucket = (Utc::now().timestamp().max(0) as u64) / RATE_LIMIT_WINDOW_SECS;

    let mut remaining_header: Option<u64> = None;

    if let Some(mut conn) = state.redis_conn() {
        match check_rate_limit(&mut conn, &client_key, bucket, limit, RATE_LIMIT_WINDOW_SECS).await
        {
            Ok(decision) => {
                remaining_header = Some(decision.remaining);
                if !decision.allowed {
                    state.metrics.record_rate_limited();
                    let mut resp = AppError::RateLimited.into_response();
                    attach_rate_limit_headers(resp.headers_mut(), limit, 0);
                    return resp;
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Redis rate limit check failed; allowing request");
            }
        }
    }

    let mut response = next.run(req).await;
    if let Some(remaining) = remaining_header {
        attach_rate_limit_headers(response.headers_mut(), limit, remaining);
    }
    response
}

/// Records Prometheus HTTP request count and duration histogram metrics.
pub async fn metrics_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = normalize_metric_path(req.uri().path());
    if path == "/metrics" {
        return next.run(req).await;
    }

    let start = Instant::now();
    let response = next.run(req).await;
    let elapsed_secs = start.elapsed().as_secs_f64();
    let status = response.status().as_u16();

    state
        .metrics
        .record_http_request(&method, &path, status, elapsed_secs);

    response
}

fn derive_client_key(req: &Request) -> String {
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth.strip_prefix("Bearer ").map(str::trim) {
            if !token.is_empty() {
                let digest = sha256_hex(token);
                let short = &digest[..16];
                return format!("tok:{short}");
            }
        }
    }

    let ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            req.headers()
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("unknown");

    let hashed = sha256_hex(ip);
    let short = &hashed[..16];
    format!("ip:{short}")
}

fn normalize_metric_path(path: &str) -> String {
    if path.starts_with("/api/v1/malware/scan/") {
        return "/api/v1/malware/scan/:scan_id".to_string();
    }
    path.to_string()
}

fn attach_rate_limit_headers(headers: &mut axum::http::HeaderMap, limit: u64, remaining: u64) {
    if let Ok(val) = HeaderValue::from_str(&limit.to_string()) {
        headers.insert("x-ratelimit-limit", val);
    }
    if let Ok(val) = HeaderValue::from_str(&remaining.to_string()) {
        headers.insert("x-ratelimit-remaining", val);
    }
}

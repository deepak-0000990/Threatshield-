//! Dashboard overview, threat events, notifications, and scan history routes.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use threatshield_database::models::{
    DashboardOverview, NotificationRow, ScanHistoryRow, SecurityEventRow,
};
use threatshield_database::repositories::{
    get_dashboard_overview, list_notifications, list_scan_history, list_security_events,
};

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ThreatsQuery {
    pub event_type: Option<String>,
    pub risk_level: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct DashboardOverviewResponse {
    pub summary: DashboardOverview,
    pub recent_notifications: Vec<NotificationRow>,
}

#[derive(Debug, Serialize)]
pub struct HistoryResponse {
    pub scans: Vec<ScanHistoryRow>,
    pub events: Vec<SecurityEventRow>,
}

pub async fn overview(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let summary = get_dashboard_overview(pool, user.user_id)
        .await
        .map_err(|_| AppError::Internal)?;
    let recent_notifications = list_notifications(pool, user.user_id, false, 10)
        .await
        .map_err(|_| AppError::Internal)?;

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(DashboardOverviewResponse {
            summary,
            recent_notifications,
        })),
    ))
}

pub async fn threats(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<ThreatsQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let event_type = query
        .event_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let risk_level = query
        .risk_level
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let events = list_security_events(
        pool,
        user.user_id,
        event_type.as_deref(),
        risk_level.as_deref(),
        limit,
        offset,
    )
    .await
    .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(events))))
}

pub async fn history(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<HistoryQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let scans = list_scan_history(pool, user.user_id, limit, offset)
        .await
        .map_err(|_| AppError::Internal)?;
    let events = list_security_events(pool, user.user_id, None, None, limit, offset)
        .await
        .map_err(|_| AppError::Internal)?;

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(HistoryResponse { scans, events })),
    ))
}

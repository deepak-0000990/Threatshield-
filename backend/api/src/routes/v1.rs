//! Versioned `/api/v1` router wiring all live Threatshield API endpoints.
//!
//! Uses Axum 0.7 path parameter syntax (`:scan_id`).

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};

use crate::routes::{auth, calls, dashboard, devices, intelligence, malware, privacy, sms};
use crate::state::AppState;

/// Builds the live `/api/v1` router.
pub fn router(max_upload_body_bytes: usize) -> Router<AppState> {
    let malware_scan_route = post(malware::submit_scan)
        .layer(DefaultBodyLimit::max(max_upload_body_bytes));

    Router::new()
        // Authentication
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/logout", post(auth::logout))
        // Devices & Settings
        .route(
            "/devices",
            get(devices::list_devices).post(devices::register_device),
        )
        .route(
            "/settings",
            get(devices::get_settings).put(devices::put_settings),
        )
        // Call Protection
        .route("/calls/analyze", post(calls::analyze_call))
        .route("/calls/reputation", get(calls::get_reputation))
        .route("/calls/report", post(calls::report_call))
        .route(
            "/calls/lists",
            get(calls::list_phone_lists)
                .post(calls::upsert_phone_list)
                .delete(calls::delete_phone_list),
        )
        // SMS & URL Protection
        .route("/sms/analyze", post(sms::analyze_sms))
        .route("/urls/analyze", post(sms::analyze_url_endpoint))
        // Malware Analysis (strictly dispatches to isolated worker, never executes APKs)
        .route("/malware/scan", malware_scan_route)
        .route("/malware/scan/:scan_id", get(malware::get_scan_status))
        .route("/malware/signatures", get(malware::list_signatures))
        // Privacy & Spyware Analysis
        .route("/privacy/analyze", post(privacy::analyze_privacy))
        .route("/privacy/reports", get(privacy::list_reports))
        // Threat Intelligence
        .route("/intelligence/version", get(intelligence::get_version))
        .route("/intelligence/updates", get(intelligence::get_updates))
        .route("/intelligence/sync", post(intelligence::trigger_sync))
        // Dashboard & Reporting
        .route("/dashboard/overview", get(dashboard::overview))
        .route("/dashboard/threats", get(dashboard::threats))
        .route("/dashboard/history", get(dashboard::history))
}

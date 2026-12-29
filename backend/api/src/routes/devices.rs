//! Device management and user privacy/protection settings routes.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Deserialize;
use threatshield_database::repositories::{
    get_or_create_user_settings, list_user_devices, update_user_settings, upsert_device,
    UpdateUserSettingsParams, UpsertDeviceParams,
};

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct RegisterDeviceRequest {
    pub device_fingerprint: String,
    pub device_name: String,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub android_api_level: Option<i32>,
    pub app_version: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSettingsRequest {
    pub call_protection_enabled: bool,
    pub sms_protection_enabled: bool,
    pub malware_scan_enabled: bool,
    pub privacy_monitor_enabled: bool,
    pub dns_filtering_enabled: bool,
    pub auto_block_high_risk_calls: bool,
    pub alert_min_risk_level: String,
    pub share_anonymized_telemetry: bool,
    pub data_retention_days: i32,
}

pub async fn list_devices(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let devices = list_user_devices(pool, user.user_id)
        .await
        .map_err(|_| AppError::Internal)?;
    Ok((StatusCode::OK, Json(ApiResponse::ok(devices))))
}

pub async fn register_device(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<RegisterDeviceRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    if req.device_fingerprint.trim().is_empty()
        || req.device_name.trim().is_empty()
        || req.app_version.trim().is_empty()
    {
        return Err(AppError::Validation(
            "device_fingerprint, device_name, and app_version are required".to_string(),
        ));
    }
    if let Some(level) = req.android_api_level {
        if !(21..=50).contains(&level) {
            return Err(AppError::Validation(
                "android_api_level must be between 21 and 50".to_string(),
            ));
        }
    }

    let device = upsert_device(
        pool,
        &UpsertDeviceParams {
            user_id: user.user_id,
            device_fingerprint: req.device_fingerprint.trim().to_string(),
            device_name: req.device_name.trim().to_string(),
            manufacturer: req.manufacturer,
            model: req.model,
            android_api_level: req.android_api_level,
            app_version: req.app_version.trim().to_string(),
        },
    )
    .await
    .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(device))))
}

pub async fn get_settings(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let settings = get_or_create_user_settings(pool, user.user_id)
        .await
        .map_err(|_| AppError::Internal)?;
    Ok((StatusCode::OK, Json(ApiResponse::ok(settings))))
}

pub async fn put_settings(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let alert_level = req.alert_min_risk_level.trim().to_ascii_lowercase();
    if !matches!(alert_level.as_str(), "low" | "suspicious" | "high") {
        return Err(AppError::Validation(
            "alert_min_risk_level must be 'low', 'suspicious', or 'high'".to_string(),
        ));
    }
    if !(7..=365).contains(&req.data_retention_days) {
        return Err(AppError::Validation(
            "data_retention_days must be between 7 and 365".to_string(),
        ));
    }

    let settings = update_user_settings(
        pool,
        user.user_id,
        &UpdateUserSettingsParams {
            call_protection_enabled: req.call_protection_enabled,
            sms_protection_enabled: req.sms_protection_enabled,
            malware_scan_enabled: req.malware_scan_enabled,
            privacy_monitor_enabled: req.privacy_monitor_enabled,
            dns_filtering_enabled: req.dns_filtering_enabled,
            auto_block_high_risk_calls: req.auto_block_high_risk_calls,
            alert_min_risk_level: alert_level,
            share_anonymized_telemetry: req.share_anonymized_telemetry,
            data_retention_days: req.data_retention_days,
        },
    )
    .await
    .map_err(|_| AppError::Internal)?;

    Ok((StatusCode::OK, Json(ApiResponse::ok(settings))))
}

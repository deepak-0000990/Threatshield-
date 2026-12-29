//! Authentication routes: register, login, refresh rotation, and logout.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use threatshield_auth::{
    hash_password, is_refresh_token_reused, new_token_family_id, sha256_hex,
    validate_password_strength, verify_password,
};
use threatshield_database::repositories::{
    create_user, find_refresh_token_by_hash, find_user_by_email, find_user_by_id,
    insert_audit_log, revoke_all_user_tokens, revoke_refresh_token_family, rotate_refresh_token,
    store_refresh_token, touch_user_last_login,
};
use uuid::Uuid;

use crate::error::{ApiResponse, AppError};
use crate::middleware::auth::AuthenticatedUser;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub all_devices: bool,
}

#[derive(Debug, Serialize)]
pub struct UserSummaryDto {
    pub id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub user: UserSummaryDto,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let jwt = state.require_jwt()?;

    let email = req.email.trim().to_ascii_lowercase();
    if email.len() < 4 || !email.contains('@') || !email.contains('.') {
        state.metrics.record_auth_attempt("register", "failure");
        return Err(AppError::Validation("invalid email address".to_string()));
    }

    if let Err(err) = validate_password_strength(&req.password) {
        state.metrics.record_auth_attempt("register", "failure");
        return Err(AppError::Validation(err.to_string()));
    }

    if find_user_by_email(pool, &email)
        .await
        .map_err(|_| AppError::Internal)?
        .is_some()
    {
        state.metrics.record_auth_attempt("register", "failure");
        return Err(AppError::Conflict(
            "an account with this email already exists".to_string(),
        ));
    }

    let password_hash = hash_password(&req.password).map_err(|_| AppError::Internal)?;
    let user = create_user(pool, &email, &password_hash, req.display_name.as_deref(), "user")
        .await
        .map_err(|_| AppError::Internal)?;

    let family_id = new_token_family_id();
    let pair = jwt
        .issue_token_pair_with_context(user.id, Some(&user.email), None, &user.role, family_id)
        .map_err(|_| AppError::Internal)?;

    let refresh_expires_at = DateTime::<Utc>::from_timestamp(pair.refresh_expires_at, 0)
        .ok_or(AppError::Internal)?;

    store_refresh_token(
        pool,
        user.id,
        &pair.refresh_token_hash,
        family_id,
        None,
        refresh_expires_at,
    )
    .await
    .map_err(|_| AppError::Internal)?;

    let _ = insert_audit_log(
        pool,
        Some(user.id),
        "user",
        "auth.register",
        "user",
        Some(&user.id.to_string()),
        "success",
        None,
        None,
        json!({}),
    )
    .await;

    state.metrics.record_auth_attempt("register", "success");

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::ok(AuthResponse {
            user: UserSummaryDto {
                id: user.id,
                email: user.email,
                display_name: user.display_name,
                role: user.role,
            },
            access_token: pair.access_token,
            refresh_token: pair.refresh_token,
            token_type: pair.token_type,
            access_expires_at: pair.access_expires_at,
            refresh_expires_at: pair.refresh_expires_at,
        })),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let jwt = state.require_jwt()?;

    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || req.password.is_empty() {
        state.metrics.record_auth_attempt("login", "failure");
        return Err(AppError::Validation(
            "email and password are required".to_string(),
        ));
    }

    let Some(user) = find_user_by_email(pool, &email)
        .await
        .map_err(|_| AppError::Internal)?
    else {
        state.metrics.record_auth_attempt("login", "failure");
        return Err(AppError::Unauthorized);
    };

    if !user.is_active {
        state.metrics.record_auth_attempt("login", "failure");
        return Err(AppError::Forbidden);
    }

    let matched = verify_password(&req.password, &user.password_hash).unwrap_or(false);
    if !matched {
        let _ = insert_audit_log(
            pool,
            Some(user.id),
            "user",
            "auth.login",
            "user",
            Some(&user.id.to_string()),
            "denied",
            None,
            None,
            json!({ "reason": "invalid_credentials" }),
        )
        .await;
        state.metrics.record_auth_attempt("login", "failure");
        return Err(AppError::Unauthorized);
    }

    let _ = touch_user_last_login(pool, user.id).await;

    let family_id = new_token_family_id();
    let pair = jwt
        .issue_token_pair_with_context(
            user.id,
            Some(&user.email),
            req.device_id,
            &user.role,
            family_id,
        )
        .map_err(|_| AppError::Internal)?;

    let refresh_expires_at = DateTime::<Utc>::from_timestamp(pair.refresh_expires_at, 0)
        .ok_or(AppError::Internal)?;

    store_refresh_token(
        pool,
        user.id,
        &pair.refresh_token_hash,
        family_id,
        req.device_id,
        refresh_expires_at,
    )
    .await
    .map_err(|_| AppError::Internal)?;

    let _ = insert_audit_log(
        pool,
        Some(user.id),
        "user",
        "auth.login",
        "user",
        Some(&user.id.to_string()),
        "success",
        None,
        None,
        json!({ "device_id": req.device_id }),
    )
    .await;

    state.metrics.record_auth_attempt("login", "success");

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(AuthResponse {
            user: UserSummaryDto {
                id: user.id,
                email: user.email,
                display_name: user.display_name,
                role: user.role,
            },
            access_token: pair.access_token,
            refresh_token: pair.refresh_token,
            token_type: pair.token_type,
            access_expires_at: pair.access_expires_at,
            refresh_expires_at: pair.refresh_expires_at,
        })),
    ))
}

pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;
    let jwt = state.require_jwt()?;

    let claims = jwt
        .decode_refresh_token(&req.refresh_token)
        .map_err(|_| {
            state.metrics.record_auth_attempt("refresh", "failure");
            AppError::Unauthorized
        })?;

    let token_hash = sha256_hex(&req.refresh_token);
    let Some(stored) = find_refresh_token_by_hash(pool, &token_hash)
        .await
        .map_err(|_| AppError::Internal)?
    else {
        state.metrics.record_auth_attempt("refresh", "failure");
        return Err(AppError::Unauthorized);
    };

    if is_refresh_token_reused(stored.revoked_at, stored.replaced_by) {
        let _ = revoke_refresh_token_family(pool, stored.family_id).await;
        let _ = insert_audit_log(
            pool,
            Some(stored.user_id),
            "user",
            "auth.refresh.reuse_detected",
            "refresh_token_family",
            Some(&stored.family_id.to_string()),
            "denied",
            None,
            None,
            json!({}),
        )
        .await;
        state.metrics.record_auth_attempt("refresh", "failure");
        return Err(AppError::Unauthorized);
    }

    if stored.expires_at <= Utc::now() {
        state.metrics.record_auth_attempt("refresh", "failure");
        return Err(AppError::Unauthorized);
    }

    let Some(user) = find_user_by_id(pool, claims.sub)
        .await
        .map_err(|_| AppError::Internal)?
    else {
        state.metrics.record_auth_attempt("refresh", "failure");
        return Err(AppError::Unauthorized);
    };

    if !user.is_active {
        let _ = revoke_refresh_token_family(pool, stored.family_id).await;
        state.metrics.record_auth_attempt("refresh", "failure");
        return Err(AppError::Forbidden);
    }

    let pair = jwt
        .issue_token_pair_with_context(
            user.id,
            Some(&user.email),
            stored.device_id,
            &user.role,
            stored.family_id,
        )
        .map_err(|_| AppError::Internal)?;

    let new_expires_at = DateTime::<Utc>::from_timestamp(pair.refresh_expires_at, 0)
        .ok_or(AppError::Internal)?;

    rotate_refresh_token(
        pool,
        stored.id,
        user.id,
        stored.family_id,
        stored.device_id,
        &pair.refresh_token_hash,
        new_expires_at,
    )
    .await
    .map_err(|_| AppError::Internal)?;

    state.metrics.record_auth_attempt("refresh", "success");

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(AuthResponse {
            user: UserSummaryDto {
                id: user.id,
                email: user.email,
                display_name: user.display_name,
                role: user.role,
            },
            access_token: pair.access_token,
            refresh_token: pair.refresh_token,
            token_type: pair.token_type,
            access_expires_at: pair.access_expires_at,
            refresh_expires_at: pair.refresh_expires_at,
        })),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<LogoutRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.require_db()?;

    let revoked = if req.all_devices {
        revoke_all_user_tokens(pool, user.user_id)
            .await
            .map_err(|_| AppError::Internal)?
    } else if let Some(refresh_token) = req.refresh_token.as_deref() {
        let token_hash = sha256_hex(refresh_token);
        if let Some(stored) = find_refresh_token_by_hash(pool, &token_hash)
            .await
            .map_err(|_| AppError::Internal)?
        {
            if stored.user_id == user.user_id {
                revoke_refresh_token_family(pool, stored.family_id)
                    .await
                    .map_err(|_| AppError::Internal)?
            } else {
                0
            }
        } else {
            0
        }
    } else {
        revoke_all_user_tokens(pool, user.user_id)
            .await
            .map_err(|_| AppError::Internal)?
    };

    let _ = insert_audit_log(
        pool,
        Some(user.user_id),
        "user",
        "auth.logout",
        "refresh_token",
        None,
        "success",
        None,
        None,
        json!({ "revoked_tokens": revoked }),
    )
    .await;

    state.metrics.record_auth_attempt("logout", "success");

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(json!({ "revoked_tokens": revoked }))),
    ))
}

//! JWT Bearer extractor validating access tokens (`TokenKind::Access`).

use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{header, request::Parts},
};
use threatshield_auth::AuthUser;

use crate::error::AppError;
use crate::state::AppState;

/// Authenticated caller extracted from `Authorization: Bearer <access_token>`.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser(pub AuthUser);

#[async_trait]
impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(jwt_manager) = &state.jwt_manager else {
            return Err(AppError::ServiceUnavailable(
                "authentication service is not configured".to_string(),
            ));
        };

        let header_val = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(AppError::Unauthorized)?;

        let token = header_val
            .strip_prefix("Bearer ")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(AppError::Unauthorized)?;

        let claims = jwt_manager
            .decode_access_token(token)
            .map_err(|_| AppError::Unauthorized)?;

        Ok(Self(AuthUser::from(claims)))
    }
}

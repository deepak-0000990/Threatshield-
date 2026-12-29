//! Authentication primitives for Threatshield.
//!
//! Provides:
//! - Argon2id password hashing and verification (`hash_password`, `verify_password`)
//! - Password strength validation (`validate_password_strength`)
//! - HS256 JWT access and refresh token encoding/decoding
//! - SHA-256 hex digest helper and token-family rotation checks
//! - Authenticated user context (`AuthUser`)
//!
//! Raw passwords, JWT signing secrets, and plaintext refresh tokens are never
//! included in error messages or `Debug` output.

use std::fmt;

use argon2::{
    password_hash::{rand_core::OsRng, Error as PasswordHashError, PasswordHash, SaltString},
    Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version,
};
use chrono::{DateTime, Utc};
use jsonwebtoken::{
    decode, encode, Algorithm as JwtAlgorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Minimum recommended byte length for HS256 JWT signing secrets.
pub const MIN_JWT_SECRET_LEN: usize = 32;

/// Minimum character length for user passwords.
pub const MIN_PASSWORD_LEN: usize = 10;

/// Maximum accepted password length in bytes to prevent hashing DoS.
pub const MAX_PASSWORD_LEN_BYTES: usize = 1024;

/// Errors returned by authentication helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("password exceeds maximum allowed length of {MAX_PASSWORD_LEN_BYTES} bytes")]
    PasswordTooLong,
    #[error("password does not meet strength requirements: {0}")]
    WeakPassword(&'static str),
    #[error("failed to initialize password hasher")]
    HasherConfig,
    #[error("password hashing failed")]
    HashFailed,
    #[error("stored password hash format is invalid")]
    InvalidPasswordHash,
    #[error("password verification failed")]
    VerifyFailed,
    #[error("invalid JWT configuration: {0}")]
    InvalidJwtConfig(&'static str),
    #[error("failed to encode JWT")]
    TokenEncodeFailed,
    #[error("invalid or expired JWT")]
    TokenInvalid,
    #[error("refresh token reuse detected; token family revoked")]
    TokenReuseDetected,
    #[error("unexpected token type: expected {expected:?}, got {actual:?}")]
    UnexpectedTokenKind {
        expected: TokenKind,
        actual: TokenKind,
    },
}

/// Discriminates access tokens from refresh tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Access,
    Refresh,
}

/// JWT claims embedded in Threatshield access and refresh tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: Uuid,
    pub jti: Uuid,
    pub token_type: TokenKind,
    pub iss: String,
    pub aud: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub device_id: Option<Uuid>,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_id: Option<Uuid>,
}

/// Authenticated caller context extracted from a verified access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub email: Option<String>,
    pub device_id: Option<Uuid>,
    pub role: String,
    pub token_id: Uuid,
}

impl From<TokenClaims> for AuthUser {
    fn from(claims: TokenClaims) -> Self {
        Self {
            user_id: claims.sub,
            email: claims.email,
            device_id: claims.device_id,
            role: claims.role,
            token_id: claims.jti,
        }
    }
}

/// Metadata describing a refresh token rotation decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTokenRotation {
    pub family_id: Uuid,
    pub old_token_hash: String,
    pub new_token_hash: String,
    pub new_refresh_expires_at: DateTime<Utc>,
}

/// Generates a new UUID identifier for a refresh-token rotation family.
pub fn new_token_family_id() -> Uuid {
    Uuid::new_v4()
}

/// Returns `true` when presenting a previously revoked or already-rotated
/// refresh token, signalling potential token theft/replay.
pub fn is_refresh_token_reused(
    revoked_at: Option<DateTime<Utc>>,
    replaced_by: Option<Uuid>,
) -> bool {
    revoked_at.is_some() || replaced_by.is_some()
}

/// Configuration for JWT issuance and validation.
#[derive(Clone, PartialEq, Eq)]
pub struct JwtConfig {
    pub secret: String,
    pub issuer: String,
    pub audience: String,
    pub access_ttl_secs: i64,
    pub refresh_ttl_secs: i64,
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("access_ttl_secs", &self.access_ttl_secs)
            .field("refresh_ttl_secs", &self.refresh_ttl_secs)
            .finish()
    }
}

impl JwtConfig {
    /// Validates JWT configuration before constructing a [`JwtManager`].
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.secret.len() < MIN_JWT_SECRET_LEN {
            return Err(AuthError::InvalidJwtConfig(
                "secret must be at least 32 bytes",
            ));
        }
        if self.issuer.trim().is_empty() {
            return Err(AuthError::InvalidJwtConfig("issuer must not be empty"));
        }
        if self.audience.trim().is_empty() {
            return Err(AuthError::InvalidJwtConfig("audience must not be empty"));
        }
        if self.access_ttl_secs <= 0 {
            return Err(AuthError::InvalidJwtConfig(
                "access_ttl_secs must be positive",
            ));
        }
        if self.refresh_ttl_secs <= self.access_ttl_secs {
            return Err(AuthError::InvalidJwtConfig(
                "refresh_ttl_secs must exceed access_ttl_secs",
            ));
        }
        Ok(())
    }
}

/// Issued access/refresh token pair along with the SHA-256 hash of the refresh
/// token suitable for persistent storage and rotation checks.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub refresh_token_hash: String,
    pub family_id: Uuid,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
    pub token_type: String,
}

impl fmt::Debug for TokenPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPair")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("refresh_token_hash", &self.refresh_token_hash)
            .field("family_id", &self.family_id)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("token_type", &self.token_type)
            .finish()
    }
}

/// Issues and verifies Threatshield JWT access and refresh tokens.
#[derive(Clone)]
pub struct JwtManager {
    config: JwtConfig,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl fmt::Debug for JwtManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtManager")
            .field("config", &self.config)
            .finish()
    }
}

impl JwtManager {
    /// Creates a new [`JwtManager`] after validating configuration.
    pub fn new(config: JwtConfig) -> Result<Self, AuthError> {
        config.validate()?;
        let encoding_key = EncodingKey::from_secret(config.secret.as_bytes());
        let decoding_key = DecodingKey::from_secret(config.secret.as_bytes());
        Ok(Self {
            config,
            encoding_key,
            decoding_key,
        })
    }

    /// Issues a new access and refresh token pair starting a fresh token family.
    pub fn issue_token_pair(
        &self,
        user_id: Uuid,
        device_id: Option<Uuid>,
        role: &str,
    ) -> Result<TokenPair, AuthError> {
        self.issue_token_pair_with_context(user_id, None, device_id, role, new_token_family_id())
    }

    /// Issues a new access and refresh token pair carrying email and an explicit
    /// refresh-token rotation `family_id`.
    pub fn issue_token_pair_with_context(
        &self,
        user_id: Uuid,
        email: Option<&str>,
        device_id: Option<Uuid>,
        role: &str,
        family_id: Uuid,
    ) -> Result<TokenPair, AuthError> {
        let now = Utc::now().timestamp();
        let access_exp = now.saturating_add(self.config.access_ttl_secs);
        let refresh_exp = now.saturating_add(self.config.refresh_ttl_secs);
        let email_owned = email.map(|e| e.to_string());

        let access_claims = TokenClaims {
            sub: user_id,
            jti: Uuid::new_v4(),
            token_type: TokenKind::Access,
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            iat: now,
            nbf: now,
            exp: access_exp,
            device_id,
            role: role.to_string(),
            email: email_owned.clone(),
            family_id: Some(family_id),
        };

        let refresh_claims = TokenClaims {
            sub: user_id,
            jti: Uuid::new_v4(),
            token_type: TokenKind::Refresh,
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            iat: now,
            nbf: now,
            exp: refresh_exp,
            device_id,
            role: role.to_string(),
            email: email_owned,
            family_id: Some(family_id),
        };

        let access_token = self.encode_claims(&access_claims)?;
        let refresh_token = self.encode_claims(&refresh_claims)?;
        let refresh_token_hash = sha256_hex(&refresh_token);

        Ok(TokenPair {
            access_token,
            refresh_token,
            refresh_token_hash,
            family_id,
            access_expires_at: access_exp,
            refresh_expires_at: refresh_exp,
            token_type: "Bearer".to_string(),
        })
    }

    /// Encodes arbitrary [`TokenClaims`] with HS256.
    pub fn encode_claims(&self, claims: &TokenClaims) -> Result<String, AuthError> {
        encode(&Header::new(JwtAlgorithm::HS256), claims, &self.encoding_key)
            .map_err(|_| AuthError::TokenEncodeFailed)
    }

    /// Decodes and validates an access token, rejecting refresh tokens.
    pub fn decode_access_token(&self, token: &str) -> Result<TokenClaims, AuthError> {
        let claims = self.decode_inner(token)?;
        if claims.token_type != TokenKind::Access {
            return Err(AuthError::UnexpectedTokenKind {
                expected: TokenKind::Access,
                actual: claims.token_type,
            });
        }
        Ok(claims)
    }

    /// Decodes and validates a refresh token, rejecting access tokens.
    pub fn decode_refresh_token(&self, token: &str) -> Result<TokenClaims, AuthError> {
        let claims = self.decode_inner(token)?;
        if claims.token_type != TokenKind::Refresh {
            return Err(AuthError::UnexpectedTokenKind {
                expected: TokenKind::Refresh,
                actual: claims.token_type,
            });
        }
        Ok(claims)
    }

    fn decode_inner(&self, token: &str) -> Result<TokenClaims, AuthError> {
        let mut validation = Validation::new(JwtAlgorithm::HS256);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.set_audience(&[self.config.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "sub", "iss", "aud", "jti", "nbf"]);

        decode::<TokenClaims>(token, &self.decoding_key, &validation)
            .map(|data| data.claims)
            .map_err(|_| AuthError::TokenInvalid)
    }
}

/// Encodes [`TokenClaims`] using HS256 and the provided secret bytes.
pub fn encode_token(claims: &TokenClaims, secret: &str) -> Result<String, AuthError> {
    if secret.len() < MIN_JWT_SECRET_LEN {
        return Err(AuthError::InvalidJwtConfig(
            "secret must be at least 32 bytes",
        ));
    }
    let key = EncodingKey::from_secret(secret.as_bytes());
    encode(&Header::new(JwtAlgorithm::HS256), claims, &key)
        .map_err(|_| AuthError::TokenEncodeFailed)
}

/// Decodes and validates a JWT against issuer, audience, expiry, and `nbf`.
pub fn decode_token(
    token: &str,
    secret: &str,
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<TokenClaims, AuthError> {
    if secret.len() < MIN_JWT_SECRET_LEN {
        return Err(AuthError::InvalidJwtConfig(
            "secret must be at least 32 bytes",
        ));
    }
    let mut validation = Validation::new(JwtAlgorithm::HS256);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(&[expected_audience]);
    validation.set_required_spec_claims(&["exp", "sub", "iss", "aud", "jti", "nbf"]);

    let key = DecodingKey::from_secret(secret.as_bytes());
    decode::<TokenClaims>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|_| AuthError::TokenInvalid)
}

/// Validates baseline password strength before hashing on account registration.
pub fn validate_password_strength(password: &str) -> Result<(), AuthError> {
    if password.is_empty() {
        return Err(AuthError::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_LEN_BYTES {
        return Err(AuthError::PasswordTooLong);
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(AuthError::WeakPassword(
            "must be at least 10 characters long",
        ));
    }
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit_or_symbol = password
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_ascii_punctuation());
    if !has_lower || !has_upper || !has_digit_or_symbol {
        return Err(AuthError::WeakPassword(
            "must contain lowercase, uppercase, and at least one digit or symbol",
        ));
    }
    Ok(())
}

/// Hashes a plaintext password using Argon2id (OWASP-aligned baseline parameters:
/// 19 MiB memory, 2 iterations, 1 lane).
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.is_empty() {
        return Err(AuthError::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_LEN_BYTES {
        return Err(AuthError::PasswordTooLong);
    }

    let argon2 = build_argon2()?;
    let salt = SaltString::generate(&mut OsRng);

    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| AuthError::HashFailed)
}

/// Verifies a plaintext password against an Argon2id PHC string.
///
/// Returns `Ok(false)` when the password does not match, and an error only when
/// the input or stored hash is invalid.
pub fn verify_password(password: &str, password_hash: &str) -> Result<bool, AuthError> {
    if password.is_empty() {
        return Err(AuthError::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_LEN_BYTES {
        return Err(AuthError::PasswordTooLong);
    }

    let parsed_hash =
        PasswordHash::new(password_hash).map_err(|_| AuthError::InvalidPasswordHash)?;
    let argon2 = build_argon2()?;

    match argon2.verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(PasswordHashError::Password) => Ok(false),
        Err(_) => Err(AuthError::VerifyFailed),
    }
}

/// Computes a lowercase hexadecimal SHA-256 digest (used for storing hashed
/// refresh tokens for rotation and revocation checks).
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn build_argon2() -> Result<Argon2<'static>, AuthError> {
    let params = Params::new(19_456, 2, 1, None).map_err(|_| AuthError::HasherConfig)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "unit_test_only_signing_secret_32bytes_min!";

    fn test_jwt_config() -> JwtConfig {
        JwtConfig {
            secret: TEST_SECRET.to_string(),
            issuer: "threatshield-test".to_string(),
            audience: "threatshield-app".to_string(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 86_400,
        }
    }

    #[test]
    fn password_strength_validation() {
        assert_eq!(validate_password_strength(""), Err(AuthError::EmptyPassword));
        assert!(matches!(
            validate_password_strength("Short1!"),
            Err(AuthError::WeakPassword(_))
        ));
        assert!(matches!(
            validate_password_strength("alllowercase123"),
            Err(AuthError::WeakPassword(_))
        ));
        assert!(matches!(
            validate_password_strength("NoDigitsOrSymbols"),
            Err(AuthError::WeakPassword(_))
        ));
        assert!(validate_password_strength("StrongPass123!").is_ok());
    }

    #[test]
    fn password_hash_and_verify_round_trip() {
        let password = "CorrectHorseBattery9!";
        let hash = hash_password(password).unwrap_or_else(|err| panic!("hash failed: {err}"));
        assert!(hash.starts_with("$argon2id$"));
        assert_eq!(verify_password(password, &hash), Ok(true));
        assert_eq!(verify_password("WrongPassword9!", &hash), Ok(false));
    }

    #[test]
    fn password_validation_rejects_empty_and_oversized() {
        assert_eq!(hash_password(""), Err(AuthError::EmptyPassword));
        let huge = "a".repeat(MAX_PASSWORD_LEN_BYTES + 1);
        assert_eq!(hash_password(&huge), Err(AuthError::PasswordTooLong));
        assert_eq!(
            verify_password("secret", "not-a-valid-phc-hash"),
            Err(AuthError::InvalidPasswordHash)
        );
    }

    #[test]
    fn jwt_manager_issues_and_validates_token_kinds_and_family() {
        let manager =
            JwtManager::new(test_jwt_config()).unwrap_or_else(|err| panic!("config failed: {err}"));
        let user_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let family_id = new_token_family_id();

        let pair = manager
            .issue_token_pair_with_context(
                user_id,
                Some("analyst@example.com"),
                Some(device_id),
                "user",
                family_id,
            )
            .unwrap_or_else(|err| panic!("issue failed: {err}"));

        assert_eq!(pair.family_id, family_id);
        assert_eq!(pair.refresh_token_hash, sha256_hex(&pair.refresh_token));
        assert_eq!(pair.refresh_token_hash.len(), 64);

        let access = manager
            .decode_access_token(&pair.access_token)
            .unwrap_or_else(|err| panic!("decode access failed: {err}"));
        assert_eq!(access.sub, user_id);
        assert_eq!(access.device_id, Some(device_id));
        assert_eq!(access.email.as_deref(), Some("analyst@example.com"));
        assert_eq!(access.family_id, Some(family_id));
        assert_eq!(access.token_type, TokenKind::Access);

        let auth_user = AuthUser::from(access);
        assert_eq!(auth_user.user_id, user_id);
        assert_eq!(auth_user.email.as_deref(), Some("analyst@example.com"));

        let refresh = manager
            .decode_refresh_token(&pair.refresh_token)
            .unwrap_or_else(|err| panic!("decode refresh failed: {err}"));
        assert_eq!(refresh.sub, user_id);
        assert_eq!(refresh.family_id, Some(family_id));
        assert_eq!(refresh.token_type, TokenKind::Refresh);

        assert!(matches!(
            manager.decode_access_token(&pair.refresh_token),
            Err(AuthError::UnexpectedTokenKind { .. })
        ));
        assert!(matches!(
            manager.decode_refresh_token(&pair.access_token),
            Err(AuthError::UnexpectedTokenKind { .. })
        ));
    }

    #[test]
    fn refresh_token_reuse_detection() {
        assert!(!is_refresh_token_reused(None, None));
        assert!(is_refresh_token_reused(Some(Utc::now()), None));
        assert!(is_refresh_token_reused(None, Some(Uuid::new_v4())));
    }

    #[test]
    fn jwt_debug_redacts_secrets_and_tokens() {
        let cfg = test_jwt_config();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(TEST_SECRET));
        assert!(dbg.contains("[REDACTED]"));

        let manager = JwtManager::new(cfg).unwrap_or_else(|err| panic!("config failed: {err}"));
        let pair = manager
            .issue_token_pair(Uuid::new_v4(), None, "user")
            .unwrap_or_else(|err| panic!("issue failed: {err}"));
        let pair_dbg = format!("{pair:?}");
        assert!(!pair_dbg.contains(&pair.access_token));
        assert!(!pair_dbg.contains(&pair.refresh_token));
    }

    #[test]
    fn jwt_config_rejects_short_secret() {
        let mut cfg = test_jwt_config();
        cfg.secret = "too-short".to_string();
        assert!(matches!(
            JwtManager::new(cfg),
            Err(AuthError::InvalidJwtConfig(_))
        ));
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

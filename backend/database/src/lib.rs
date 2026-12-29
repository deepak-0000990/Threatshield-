//! Database connection management, SQLx schema migrations, typed models,
//! runtime repositories, and Redis cache/queue helpers for Threatshield.
//!
//! Security notes:
//! - Connection strings are redacted in `Debug` implementations to prevent
//!   accidental credential leakage in structured logs.
//! - Pool acquisition uses explicit timeouts so API/worker tasks fail fast
//!   instead of hanging indefinitely when PostgreSQL is unavailable.

pub mod cache;
pub mod models;
pub mod repositories;

use std::fmt;
use std::time::Duration;

use redis::aio::ConnectionManager;
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use thiserror::Error;

/// Default connection acquisition timeout in seconds.
const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 10;

/// Default idle connection timeout in seconds.
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;

/// Configuration for the PostgreSQL connection pool.
#[derive(Clone, Deserialize)]
pub struct DatabaseConfig {
    /// PostgreSQL connection URL (supplied via environment, never hardcoded).
    pub url: String,
    /// Maximum number of concurrent connections in the pool.
    pub max_connections: u32,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

/// Configuration for the Redis connection manager.
#[derive(Clone, Deserialize)]
pub struct RedisConfig {
    /// Redis connection URL (supplied via environment, never hardcoded).
    pub url: String,
}

impl fmt::Debug for RedisConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConfig")
            .field("url", &"[REDACTED]")
            .finish()
    }
}

/// Errors produced during database or cache initialization and migrations.
#[derive(Debug, Error)]
pub enum DatabaseError {
    /// Invalid configuration before attempting a network connection.
    #[error("invalid database configuration: {0}")]
    InvalidConfig(String),

    /// PostgreSQL driver or pool error.
    #[error("postgresql error: {0}")]
    Postgres(#[from] sqlx::Error),

    /// SQLx schema migration error.
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Redis client or connection manager error.
    #[error("redis error: {0}")]
    Redis(#[from] redis::RedisError),
}

/// Creates a tuned PostgreSQL connection pool from `DatabaseConfig`.
pub async fn create_pg_pool(config: &DatabaseConfig) -> Result<PgPool, DatabaseError> {
    if config.url.trim().is_empty() {
        return Err(DatabaseError::InvalidConfig(
            "DATABASE_URL must not be empty".to_string(),
        ));
    }
    if config.max_connections == 0 {
        return Err(DatabaseError::InvalidConfig(
            "max_connections must be greater than zero".to_string(),
        ));
    }

    tracing::info!(
        max_connections = config.max_connections,
        "Initializing PostgreSQL connection pool"
    );

    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(DEFAULT_ACQUIRE_TIMEOUT_SECS))
        .idle_timeout(Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS))
        .connect(&config.url)
        .await?;

    Ok(pool)
}

/// Creates a multiplexed Redis `ConnectionManager` with automatic reconnection.
pub async fn create_redis_client(config: &RedisConfig) -> Result<ConnectionManager, DatabaseError> {
    if config.url.trim().is_empty() {
        return Err(DatabaseError::InvalidConfig(
            "REDIS_URL must not be empty".to_string(),
        ));
    }

    tracing::info!("Initializing Redis connection manager");

    let client = redis::Client::open(config.url.as_str())?;
    let manager = ConnectionManager::new(client).await?;

    Ok(manager)
}

/// Runs embedded SQLx PostgreSQL migrations from `backend/database/migrations`.
pub async fn run_migrations(pool: &PgPool) -> Result<(), DatabaseError> {
    tracing::info!("Running PostgreSQL schema migrations");
    sqlx::migrate!("./migrations").run(pool).await?;
    tracing::info!("PostgreSQL schema migrations completed successfully");
    Ok(())
}

/// Executes a lightweight PostgreSQL readiness probe (`SELECT 1`).
pub async fn ping_postgres(pool: &PgPool) -> Result<(), DatabaseError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool)
        .await?;
    Ok(())
}

/// Executes a lightweight Redis readiness probe (`PING`).
pub async fn ping_redis(manager: &mut ConnectionManager) -> Result<(), DatabaseError> {
    let pong: String = redis::cmd("PING").query_async(manager).await?;
    if !pong.eq_ignore_ascii_case("PONG") {
        return Err(DatabaseError::InvalidConfig(
            "unexpected Redis PING response".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_config_debug_redacts_url() {
        let cfg = DatabaseConfig {
            url: "postgres://user:supersecret@localhost:5432/threatshield".to_string(),
            max_connections: 10,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("supersecret"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("10"));
    }

    #[test]
    fn redis_config_debug_redacts_url() {
        let cfg = RedisConfig {
            url: "redis://:supersecret@localhost:6379/0".to_string(),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("supersecret"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn create_pg_pool_rejects_empty_url() {
        let cfg = DatabaseConfig {
            url: "   ".to_string(),
            max_connections: 5,
        };
        let err = create_pg_pool(&cfg).await;
        assert!(matches!(err, Err(DatabaseError::InvalidConfig(_))));
    }

    #[tokio::test]
    async fn create_pg_pool_rejects_zero_connections() {
        let cfg = DatabaseConfig {
            url: "postgres://localhost/threatshield".to_string(),
            max_connections: 0,
        };
        let err = create_pg_pool(&cfg).await;
        assert!(matches!(err, Err(DatabaseError::InvalidConfig(_))));
    }

    #[tokio::test]
    async fn create_redis_client_rejects_empty_url() {
        let cfg = RedisConfig {
            url: String::new(),
        };
        let err = create_redis_client(&cfg).await;
        assert!(matches!(err, Err(DatabaseError::InvalidConfig(_))));
    }
}

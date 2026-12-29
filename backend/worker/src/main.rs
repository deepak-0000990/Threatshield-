//! Entrypoint for the isolated Threatshield malware analysis worker.
//!
//! This binary intentionally exposes NO public HTTP listener. It reads
//! configuration from environment variables, initializes structured JSON
//! tracing, connects to PostgreSQL/Redis, runs the bounded Redis `BLPOP` +
//! DB job consumer loop with periodic Redis heartbeats, and drains gracefully
//! on SIGINT/SIGTERM.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use threatshield_database::{create_pg_pool, create_redis_client, DatabaseConfig, RedisConfig};
use threatshield_worker::queue::{run_worker_loop, QueueLoopConfig};
use threatshield_worker::storage::ObjectReader;
use threatshield_worker::{WorkerConfig, WorkerRuntime};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().json())
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "Failed to install SIGINT handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "Failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("Received SIGINT, initiating graceful shutdown"),
        _ = terminate => tracing::info!("Received SIGTERM, initiating graceful shutdown"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    init_tracing();

    let config = WorkerConfig::from_env()?;
    tracing::info!(
        worker_id = %config.worker_id,
        max_apk_bytes = config.max_apk_bytes,
        max_concurrent_jobs = config.max_concurrent_jobs,
        job_timeout_secs = config.job_timeout_secs,
        "Starting isolated Threatshield malware analysis worker (no public HTTP port)"
    );

    let storage = Arc::new(ObjectReader::new(config.object_storage_config())?);
    if !storage.is_configured() {
        tracing::warn!(
            "Neither S3_ENDPOINT/S3_BUCKET nor WORKER_LOCAL_STORAGE_DIR is set; jobs requiring artifact fetch will fail cleanly"
        );
    }

    let pg_pool = match config.database_url.as_deref() {
        Some(url) => {
            let db_cfg = DatabaseConfig {
                url: url.to_string(),
                max_connections: 4,
            };
            let pool = create_pg_pool(&db_cfg).await?;
            tracing::info!("Worker connected to PostgreSQL");
            Some(pool)
        }
        None => {
            tracing::warn!("DATABASE_URL not set; running worker in idle mode");
            None
        }
    };

    let redis_conn = match config.redis_url.as_deref() {
        Some(url) => {
            let redis_cfg = RedisConfig {
                url: url.to_string(),
            };
            let conn = create_redis_client(&redis_cfg).await?;
            tracing::info!("Worker connected to Redis");
            Some(conn)
        }
        None => {
            tracing::warn!("REDIS_URL not set; running worker in idle mode");
            None
        }
    };

    let runtime = WorkerRuntime::new(config.clone());

    match (pg_pool, redis_conn) {
        (Some(pool), Some(conn)) => {
            let loop_cfg = QueueLoopConfig {
                max_apk_bytes: config.max_apk_bytes,
                max_concurrent_jobs: config.max_concurrent_jobs,
                job_timeout_secs: config.job_timeout_secs,
                poll_timeout_secs: config.poll_timeout_secs,
                heartbeat_interval_secs: config.heartbeat_interval_secs,
            };
            run_worker_loop(
                pool,
                conn,
                storage,
                runtime.metrics(),
                config.worker_id.clone(),
                loop_cfg,
                shutdown_signal(),
            )
            .await;
        }
        _ => {
            let mut heartbeat =
                tokio::time::interval(Duration::from_secs(config.heartbeat_interval_secs));
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let shutdown = shutdown_signal();
            tokio::pin!(shutdown);

            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        runtime.mark_draining();
                        break;
                    }
                    _ = heartbeat.tick() => {
                        let health = runtime.health_status();
                        tracing::info!(
                            worker_id = %health.worker_id,
                            ready = health.ready,
                            jobs_completed = health.jobs_completed,
                            jobs_failed = health.jobs_failed,
                            "Worker idle heartbeat"
                        );
                    }
                }
            }
        }
    }

    let final_health = runtime.health_status();
    tracing::info!(
        worker_id = %final_health.worker_id,
        ready = final_health.ready,
        active_jobs = final_health.active_jobs,
        jobs_completed = final_health.jobs_completed,
        jobs_failed = final_health.jobs_failed,
        "Worker drained cleanly and exiting"
    );

    Ok(())
}

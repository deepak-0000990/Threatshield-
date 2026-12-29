//! Binary entry point for the Threatshield API gateway.

use std::time::Duration;

use threatshield_api::{build_router, config::AppConfig, init_tracing, state::AppState};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    init_tracing("info,threatshield_api=debug,tower_http=info");

    let config = AppConfig::from_env()?;
    tracing::info!(
        env = config.env.as_str(),
        bind_addr = %config.bind_addr,
        max_body_bytes = config.http_max_body_bytes,
        max_upload_bytes = config.max_upload_bytes,
        rate_limit_per_minute = config.rate_limit_per_minute,
        timeout_secs = config.http_request_timeout_secs,
        "loaded Threatshield API configuration"
    );

    let state = AppState::from_config(&config).await?;
    let app = build_router(
        state,
        config.http_max_body_bytes,
        Duration::from_secs(config.http_request_timeout_secs),
        &config.cors_allowed_origins,
    );

    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %config.bind_addr, "threatshield-api listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("threatshield-api shut down gracefully");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

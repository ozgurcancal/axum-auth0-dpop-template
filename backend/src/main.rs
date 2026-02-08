mod app;
mod route_config;
mod routes;

use app::AppState;
use auth_template_backend::config;
use axum::{
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::IntoResponse,
    routing::get,
    Router,
};
use axum_extra::headers::HeaderName;
use dotenvy::dotenv;
use std::sync::Once;
use tokio::{net::TcpListener, signal};
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    dotenv().ok();
    init_tracing();

    let api_config = config::load_api_config().unwrap_or_else(|err| {
        error!(error = %err, "Invalid API configuration");
        panic!("Invalid API configuration: {err}");
    });

    let route_config = route_config::load_auth_route_config().unwrap_or_else(|err| {
        error!(error = %err, "Invalid auth route configuration");
        panic!("Invalid auth route configuration: {err}");
    });

    let state = AppState::new().unwrap_or_else(|err| {
        error!(error = ?err, "Failed to initialize application state");
        panic!("Failed to initialize application state: {err:?}");
    });

    let app = Router::new()
        .route("/health", get(routes::health))
        .route(&route_config.mobile_check_path, get(routes::mobile_check))
        .route(&route_config.m2m_check_path, get(routes::m2m_check))
        .fallback(not_found)
        .layer(
            CorsLayer::new()
                .allow_methods([Method::GET])
                .allow_origin(Any)
                .allow_headers([AUTHORIZATION, CONTENT_TYPE, HeaderName::from_static("dpop")]),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr = api_config.socket_addr();
    info!(
        %addr,
        base_url = %api_config.base_url,
        mobile_check_path = %route_config.mobile_check_path,
        m2m_check_path = %route_config.m2m_check_path,
        "Auth template backend listening"
    );

    let listener = TcpListener::bind(addr).await.unwrap_or_else(|err| {
        error!(%addr, error = %err, "Failed to bind TCP listener");
        panic!("Failed to bind TCP listener on {addr}: {err}");
    });

    if let Err(err) = axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(async {
            shutdown_signal().await;
            info!("Shutdown signal received, starting graceful shutdown");
        })
        .await
    {
        error!(error = %err, "Server error");
    }
}

fn init_tracing() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let env_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info"));
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_target(false)
            .compact()
            .init();
    });
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn not_found() -> impl IntoResponse {
    StatusCode::NOT_FOUND
}

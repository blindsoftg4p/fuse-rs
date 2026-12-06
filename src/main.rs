//! Fuse — a Rust port of the Node.js file-sharing service.
//!
//! The browser still encrypts every file with the Web Crypto API (AES-256-GCM,
//! v2 STREAM framing) before upload; this binary stores and serves ciphertext
//! only. It speaks the same HTTP API and uses the same SQLite schema as the
//! Node implementation.

#![forbid(unsafe_code)]

mod config;
mod db;
mod error;
mod ip;
mod limits;
mod routes;
mod security;
mod state;
mod time;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use config::Config;
use db::Db;
use state::AppState;

#[tokio::main]
async fn main() {
    if let Err(message) = run().await {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    dotenvy::dotenv().ok();

    let config = Config::from_env();

    if let Err(problems) = config.validate() {
        eprintln!("Refusing to start: {}.", problems.join("; "));
        eprintln!(
            "Generate one with: openssl rand -hex 32  (or: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\")"
        );
        eprintln!("For local development only, set FUSE_ALLOW_INSECURE_DEFAULTS=true.");
        return Err("configuration is invalid".to_string());
    }

    if config.token_pepper.is_empty() {
        eprintln!("FUSE_TOKEN_PEPPER is not set. Set it in .env for stronger token hashing.");
    }
    if config.account_pepper.is_empty() {
        eprintln!("FUSE_ACCOUNT_PEPPER is not set. Set it in .env for stronger account hashing.");
    }
    if !config.session_secret_from_env {
        eprintln!(
            "FUSE_SESSION_SECRET is not set. Using a random secret; account sessions will not survive a restart."
        );
    }

    std::fs::create_dir_all(&config.upload_dir)
        .map_err(|err| format!("could not create {}: {err}", config.upload_dir.display()))?;
    std::fs::create_dir_all(&config.chunk_upload_dir).map_err(|err| {
        format!(
            "could not create {}: {err}",
            config.chunk_upload_dir.display()
        )
    })?;

    let db = Db::open(&config.db_path)
        .map_err(|err| format!("could not open {}: {err}", config.db_path.display()))?;

    // Precomputed once so a login for a non-existent account still pays the full
    // Argon2 cost; otherwise response timing would reveal which numbers exist.
    let decoy_secret = security::random_hex(32);
    let decoy_verify_hash = tokio::task::spawn_blocking(move || {
        security::argon2_hash(
            &decoy_secret,
            security::LIGHT_MEMORY_KIB,
            security::LIGHT_TIME_COST,
        )
    })
    .await
    .map_err(|err| format!("could not prepare the verification decoy: {err}"))?
    .map_err(|err| format!("could not prepare the verification decoy: {err}"))?;

    let state = Arc::new(AppState::new(config.clone(), db, decoy_verify_hash));

    // Uploads that outlived a restart count against the budget from the first
    // request, not only once their next chunk arrives.
    routes::upload::seed_chunk_sessions(&state);

    run_cleanup(&state);
    spawn_cleanup_tasks(Arc::clone(&state));

    let app = routes::build_router(Arc::clone(&state));
    let address = SocketAddr::from(([0, 0, 0, 0], config.port));

    let tls_configured = config.ssl_cert.is_some() && config.ssl_key.is_some();

    #[cfg(not(feature = "tls"))]
    if tls_configured {
        eprintln!(
            "FUSE_SSL_CERT/FUSE_SSL_KEY are set, but this build has no TLS support. Rebuild with `cargo build --features tls`, or unset them to serve plain HTTP."
        );
    }

    let scheme = if tls_configured && cfg!(feature = "tls") {
        "https"
    } else {
        "http"
    };

    println!(
        "{} is running at {scheme}://localhost:{}",
        config.instance_name, config.port
    );
    println!("Max file size: {} MB", config.max_file_size / 1024 / 1024);
    println!(
        "Upload request timeout: {}",
        config
            .upload_timeout
            .map(|timeout| format!("{} minutes", timeout.as_secs() / 60))
            .unwrap_or_else(|| "disabled".to_string())
    );

    #[cfg(feature = "tls")]
    if let (Some(cert), Some(key)) = (&config.ssl_cert, &config.ssl_key) {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
            .await
            .map_err(|err| format!("could not load the TLS certificate or key: {err}"))?;
        return axum_server::bind_rustls(address, tls)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .map_err(|err| err.to_string());
    }

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|err| format!("could not bind {address}: {err}"))?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|err| err.to_string())
}

fn spawn_cleanup_tasks(state: Arc<AppState>) {
    let cleanup_state = Arc::clone(&state);
    tokio::spawn(async move {
        let interval = cleanup_state.config.cleanup_interval;
        loop {
            tokio::time::sleep(interval).await;
            run_cleanup(&cleanup_state);
        }
    });

    // Limiter windows are 15 minutes; sweep their maps far more often than the
    // full cleanup pass so idle keys are dropped promptly.
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            state.prune_limiters();
        }
    });
}

fn run_cleanup(state: &Arc<AppState>) {
    match state.db.get_expired() {
        Ok(expired) => {
            for fuse in expired {
                println!(
                    "Blowing fuse: {} ({})",
                    fuse.id,
                    routes::safe_log_value(&fuse.original_name)
                );
                routes::fuse::cleanup_fuse(state, &fuse);
            }
        }
        Err(err) => eprintln!("cleanup error: {err}"),
    }

    routes::upload::cleanup_expired_chunk_uploads(state);
    state.prune_limiters();
}

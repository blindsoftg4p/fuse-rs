//! Router assembly and the two cross-cutting behaviours: base-path rewriting
//! plus security headers, and the shared Argon2 gate.

pub mod account;
pub mod fuse;
pub mod pages;
pub mod upload;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tower_http::services::ServeDir;
use tower_http::timeout::TimeoutLayer;

use crate::error::ApiError;
use crate::ip::{resolve_client_ip, strip_base_path};
use crate::state::AppState;

/// Conservative policy for pages that render user-supplied filenames. The client
/// uses no inline scripts, so no nonces or hashes are needed.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
     style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; \
     object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

/// A JSON upload body is a handful of short fields; cap it before the
/// extractor buffers it in memory, since `DefaultBodyLimit` is disabled for the
/// multipart routes below.
const JSON_BODY_LIMIT: usize = 64 * 1024;

pub fn build_router(state: Arc<AppState>) -> Router {
    // The multipart handlers take a file, so they lift the default cap and
    // enforce an explicit byte limit while streaming instead. The JSON handlers
    // take no file, so they keep a small explicit cap of their own.
    let mut upload_routes = Router::new()
        .route("/api/upload/chunk", post(upload::chunk))
        .route("/api/upload", post(upload::single))
        .layer(DefaultBodyLimit::disable())
        .merge(
            Router::new()
                .route(
                    "/api/upload/start",
                    post(upload::start).layer(DefaultBodyLimit::max(JSON_BODY_LIMIT)),
                )
                .route(
                    "/api/upload/complete",
                    post(upload::complete).layer(DefaultBodyLimit::max(JSON_BODY_LIMIT)),
                ),
        );

    if let Some(timeout) = state.config.upload_timeout {
        upload_routes = upload_routes.layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ));
    }

    let public_dir = state.config.public_dir.clone();

    let base_path = state.config.base_path.clone();

    let mut router = Router::new()
        .route("/api/config", get(config_handler))
        .merge(upload_routes)
        .route("/api/fuse/{id}", get(fuse::info))
        .route("/api/fuse/{id}/revoke", post(fuse::revoke))
        .route("/api/fuse/{id}/download", post(fuse::download))
        .route("/api/account/create", post(account::create))
        .route("/api/account/login", post(account::login))
        .route("/api/account/fuses", get(account::list_fuses))
        .route("/api/account/fuses/{id}/blow", post(account::blow))
        .route("/api/account/vault", post(account::vault))
        .route("/api/account/delete", post(account::delete))
        .route("/", get(pages::index))
        .route("/d/{id}", get(pages::download_page))
        .route("/revoke/{id}", get(pages::revoke_page))
        .route("/account", get(pages::account_page))
        .fallback_service(ServeDir::new(public_dir).append_index_html_on_directories(false));

    // `nest` at `/fuse` matches `/fuse` but not `/fuse/`, while `<base href>`
    // points the browser at the trailing-slash form.
    if !base_path.is_empty() {
        router = router.route(&format!("{base_path}/"), get(pages::index));
    }

    let router = router
        .with_state(Arc::clone(&state))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), app_middleware));

    // Middleware added with `Router::layer` runs only after a route has already
    // been matched, so it cannot make `/fuse/api/config` hit `/api/config`.
    // Nesting strips the prefix before matching, and keeping the un-nested
    // router available means the app works both when a proxy forwards the
    // mount point and when it strips it.
    let base_path = state.config.base_path.clone();
    if base_path.is_empty() {
        router
    } else {
        let mounted = router.clone();
        router.nest(&base_path, mounted)
    }
}

async fn config_handler(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "instanceName": state.config.instance_name,
        "maxFileSize": state.config.max_file_size,
        "uploadChunkSize": state.config.upload_chunk_size_bytes,
        "requireClaimCodeDefault": state.config.require_claim_code_default,
        "accountNumberDigits": state.config.account_number_digits,
        "rememberDays": state.config.account_remember_days,
    }))
}

/// Runs before routing, so a sub-path mount works exactly like Express's
/// `req.url` rewrite, and it stamps the headers every response needs.
async fn app_middleware(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);

    let client_ip = resolve_client_ip(&state.config, request.headers(), peer);
    request.extensions_mut().insert(client_ip);

    if let Some(rewritten) = strip_base_path(request.uri(), &state.config.base_path) {
        *request.uri_mut() = rewritten;
    }
    let is_api = request.uri().path().starts_with("/api/");

    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // API responses carry account data (fuse names among it), so they must not
    // be stored by a browser or an intermediary at all. Assets are revalidated
    // instead of cached blind, so a redeploy's updated client code is picked
    // up: a stale app.js/crypto.js silently breaks decryption when the format
    // changes.
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if is_api { "no-store" } else { "no-cache" }),
    );

    if state.config.hsts_enabled {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }

    response
}

/// Runs one expensive verification inside the shared Argon2 pool. Returns `None`
/// when the pool and its queue are full; callers answer 503.
pub async fn with_argon2<T, F>(state: &AppState, work: F) -> Result<Option<T>, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let Some(permit) = state.argon2_gate.acquire().await else {
        return Ok(None);
    };
    let joined = tokio::task::spawn_blocking(work).await;
    drop(permit);
    joined
        .map(Some)
        .map_err(|err| ApiError::internal(format!("verification task failed: {err}")))
}

pub fn busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "The server is busy. Please try again in a moment.",
    )
}

/// Formats a byte count the way the Node server does (`1.5 MB`, `2.00 GB`, ...).
pub fn format_bytes(bytes: i64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1_048_576 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1_073_741_824 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{:.2} GB", bytes as f64 / 1_073_741_824.0)
    }
}

/// Strips control characters and bounds a user-supplied value before logging.
pub fn safe_log_value(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .take(200)
        .collect()
}

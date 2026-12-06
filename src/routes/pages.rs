//! HTML entry points.
//!
//! Each page gets a path-only `<base>` element injected into `<head>`, so the
//! same markup works whether Fuse is mounted at the root or under `FUSE_BASE_PATH`.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

pub async fn index(State(state): State<Arc<AppState>>) -> Response {
    send_html(&state, "index.html").await
}

pub async fn download_page(State(state): State<Arc<AppState>>) -> Response {
    send_html(&state, "index.html").await
}

pub async fn revoke_page(State(state): State<Arc<AppState>>) -> Response {
    send_html(&state, "revoke.html").await
}

pub async fn account_page(State(state): State<Arc<AppState>>) -> Response {
    send_html(&state, "account.html").await
}

async fn send_html(state: &AppState, filename: &str) -> Response {
    let path = state.config.public_dir.join(filename);
    match tokio::fs::read_to_string(&path).await {
        Ok(html) => {
            let base = format!("{}/", state.config.base_path);
            let injected = html.replacen("<head>", &format!("<head>\n  <base href=\"{base}\">"), 1);
            let mut response = injected.into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            response
        }
        Err(err) => {
            eprintln!("Failed to read {filename}: {err}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Page unavailable.").into_response()
        }
    }
}

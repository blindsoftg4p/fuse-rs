//! Share-link endpoints: metadata, emergency revoke, and the download itself.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Extension;
use axum::Json;
use futures_util::Stream;
use serde_json::{json, Value};
use tokio_util::io::ReaderStream;

use crate::db::FuseRow;
use crate::error::ApiError;
use crate::ip::ClientIp;
use crate::routes::upload::encode_uri_component;
use crate::routes::{busy, with_argon2};
use crate::security::{hash_owner_token, safe_hash_equals, verify_claim_code};
use crate::state::AppState;

fn gone(message: &str) -> ApiError {
    ApiError::new(StatusCode::GONE, message)
}

/// Shared availability gate for metadata, downloads and the dashboard: missing,
/// blown, expired or fully-consumed fuses are unavailable, and the last two are
/// purged on the spot.
pub fn check_available(state: &AppState, fuse: Option<FuseRow>) -> Result<FuseRow, ApiError> {
    let Some(fuse) = fuse else {
        return Err(ApiError::not_found("Share link not found."));
    };

    if fuse.blown != 0 {
        return Err(gone("This share link has expired."));
    }

    if let Some(expires_at) = fuse.expires_at.as_deref() {
        if let Some(deadline) = parse_sqlite_datetime(expires_at) {
            if deadline <= chrono::Utc::now().naive_utc() {
                cleanup_fuse(state, &fuse);
                return Err(gone("This share link has expired."));
            }
        }
    }

    if let Some(max_downloads) = fuse.max_downloads {
        if fuse.download_count >= max_downloads {
            cleanup_fuse(state, &fuse);
            return Err(gone("This share link has reached its download limit."));
        }
    }

    Ok(fuse)
}

fn parse_sqlite_datetime(value: &str) -> Option<chrono::NaiveDateTime> {
    chrono::NaiveDateTime::parse_from_str(value.trim(), "%Y-%m-%d %H:%M:%S").ok()
}

/// Marks the fuse blown immediately, but defers the unlink while a response still
/// streams the file: the winner of the last download slot may not have opened it
/// yet, and unlinking underneath it turns a served download into a 500.
pub fn cleanup_fuse(state: &AppState, fuse: &FuseRow) {
    let _ = state.db.blow_fuse(&fuse.id);

    let active = state
        .active_downloads
        .lock()
        .unwrap()
        .get(&fuse.id)
        .copied()
        .unwrap_or(0);
    if active > 0 {
        return;
    }
    remove_file(&fuse.file_path);
}

fn remove_file(path: &str) {
    if !path.is_empty() {
        if let Err(err) = std::fs::remove_file(path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                eprintln!("could not remove {path}: {err}");
            }
        }
    }
}

fn begin_download(state: &AppState, fuse_id: &str) {
    *state
        .active_downloads
        .lock()
        .unwrap()
        .entry(fuse_id.to_string())
        .or_insert(0) += 1;
}

/// Decrements the in-flight counter when the response body is finished or
/// dropped, then blows/cleans the fuse if that was its last permitted download.
struct DownloadGuard {
    state: Arc<AppState>,
    fuse_id: String,
}

impl Drop for DownloadGuard {
    fn drop(&mut self) {
        let remaining = {
            let mut active = self.state.active_downloads.lock().unwrap();
            match active.get_mut(&self.fuse_id) {
                Some(count) => {
                    *count = count.saturating_sub(1);
                    let remaining = *count;
                    if remaining == 0 {
                        active.remove(&self.fuse_id);
                    }
                    remaining
                }
                None => 0,
            }
        };

        if remaining > 0 {
            return;
        }

        if let Ok(Some(latest)) = self.state.db.get_by_id(&self.fuse_id) {
            let over_limit = latest
                .max_downloads
                .map(|max| latest.download_count >= max)
                .unwrap_or(false);
            if latest.blown != 0 || over_limit {
                cleanup_fuse(&self.state, &latest);
            }
        }
    }
}

/// Keeps the download guard alive for exactly as long as the response body.
struct GuardedStream<S> {
    inner: S,
    _guard: DownloadGuard,
}

impl<S: Stream + Unpin> Stream for GuardedStream<S> {
    type Item = S::Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().inner).poll_next(cx)
    }
}

pub async fn info(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let fuse = check_available(&state, state.db.get_by_id(&id).ok().flatten())?;

    Ok(Json(json!({
        "id": fuse.id,
        "originalName": fuse.original_name,
        "size": fuse.size,
        "hasPassword": fuse.password_hash.is_some(),
        "maxDownloads": fuse.max_downloads,
        "downloadCount": fuse.download_count,
        "expiresAt": fuse.expires_at,
        "createdAt": fuse.created_at,
        "claimRequired": fuse.claim_required != 0,
        "claimed": fuse.claimed != 0,
    })))
}

pub async fn revoke(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<Value>>,
) -> Result<Json<Value>, ApiError> {
    let fuse = state
        .db
        .get_by_id(&id)
        .ok()
        .flatten()
        .ok_or_else(|| ApiError::not_found("Share link not found."))?;

    let body = body.map(|Json(value)| value).unwrap_or(Value::Null);
    let owner_token = body
        .get("ownerToken")
        .and_then(Value::as_str)
        .unwrap_or("");

    if owner_token.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Owner token required.",
        ));
    }

    match fuse.owner_token_hash.as_deref() {
        Some(stored) => {
            let provided = hash_owner_token(&state.config.token_pepper, owner_token);
            if !safe_hash_equals(&provided, stored) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "Owner token is invalid.",
                ));
            }
        }
        None => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Owner token is invalid.",
            ))
        }
    }

    cleanup_fuse(&state, &fuse);
    Ok(Json(json!({ "ok": true, "message": "Fuse blown." })))
}

pub async fn download(
    State(state): State<Arc<AppState>>,
    Extension(client): Extension<ClientIp>,
    Path(id): Path<String>,
    body: Option<Json<Value>>,
) -> Result<Response, ApiError> {
    let body = body.map(|Json(value)| value).unwrap_or(Value::Null);
    let fuse = check_available(&state, state.db.get_by_id(&id).ok().flatten())?;

    if fuse.claim_required != 0 && fuse.claimed == 0 {
        let attempt_key = format!("{}:{}", fuse.id, client.requester);

        if state.claim_attempts.is_blocked(&attempt_key) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many incorrect claim code attempts. Please try again later.",
            )
            .with("needsClaimCode", true));
        }

        let claim_code = body
            .get("claimCode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_uppercase();

        if claim_code.is_empty() {
            return Err(ApiError::new(
                StatusCode::LOCKED,
                "Claim code required before first download.",
            )
            .with("needsClaimCode", true));
        }

        let Some(stored_hash) = fuse.claim_code_hash.clone() else {
            return Err(ApiError::internal(
                "The claim code could not be verified.",
            ));
        };

        let code = claim_code.clone();
        let verified = with_argon2(&state, move || verify_claim_code(&code, &stored_hash))
            .await?
            .ok_or_else(busy)?;

        if !verified {
            state.claim_attempts.register_failure(&attempt_key);
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Claim code is incorrect.",
            )
            .with("needsClaimCode", true));
        }

        state.claim_attempts.reset(&attempt_key);
        state
            .db
            .mark_claimed(&fuse.id)
            .map_err(|err| ApiError::internal(format!("claim update failed: {err}")))?;
    }

    if let Some(stored_hash) = fuse.password_hash.clone() {
        let password = match body.get("password") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) if value.is_empty() => None,
            Some(Value::String(value)) => Some(value.clone()),
            Some(_) => {
                return Err(ApiError::bad_request("Password must be text.")
                    .with("needsPassword", true))
            }
        };

        let Some(password) = password else {
            return Err(
                ApiError::new(StatusCode::UNAUTHORIZED, "Password required.")
                    .with("needsPassword", true),
            );
        };

        let attempt_key = format!("{}:{}", fuse.id, client.requester);

        if state.password_attempts.is_blocked(&attempt_key) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many incorrect password attempts. Please try again later.",
            )
            .with("needsPassword", true));
        }

        let verified = with_argon2(&state, move || {
            crate::security::argon2_verify(&stored_hash, &password)
        })
        .await?
        .ok_or_else(busy)?;

        if !verified {
            state.password_attempts.register_failure(&attempt_key);
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "The password is incorrect. Please try again.",
            ));
        }

        state.password_attempts.reset(&attempt_key);
    }

    // Reserve the download slot atomically. Password/claim verification above
    // awaits, so a read-then-increment would let concurrent requests exceed
    // maxDownloads. The in-flight count is taken first so a concurrent cleanup
    // defers the unlink until this response has finished with the file.
    begin_download(&state, &fuse.id);
    let guard = DownloadGuard {
        state: Arc::clone(&state),
        fuse_id: fuse.id.clone(),
    };

    let reserved = state
        .db
        .reserve_download_slot(&fuse.id)
        .map_err(|err| ApiError::internal(format!("download reservation failed: {err}")))?;

    if !reserved {
        if let Ok(Some(latest)) = state.db.get_by_id(&fuse.id) {
            if latest.blown == 0 {
                cleanup_fuse(&state, &latest);
            }
        }
        return Err(gone("This share link is no longer available."));
    }

    if !tokio::fs::try_exists(&fuse.file_path).await.unwrap_or(false) {
        return Err(gone("The file is no longer available."));
    }

    let file = tokio::fs::File::open(&fuse.file_path)
        .await
        .map_err(|_| gone("The file is no longer available."))?;

    let disposition = format!(
        "attachment; filename=\"{}\"",
        encode_uri_component(&fuse.original_name)
    );

    let mut response = Response::new(Body::from_stream(GuardedStream {
        inner: ReaderStream::new(file),
        _guard: guard,
    }));

    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    if let Ok(value) = HeaderValue::from_str(&fuse.size.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_datetime_parsing_is_strict() {
        assert!(parse_sqlite_datetime("2026-01-02 03:04:05").is_some());
        assert!(parse_sqlite_datetime("2026-01-02T03:04:05Z").is_none());
        assert!(parse_sqlite_datetime("").is_none());
    }
}

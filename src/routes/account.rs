//! Optional, zero-knowledge accounts.
//!
//! The browser generates the account number and derives a login authenticator
//! from it; the server only ever sees the authenticator. It stores a peppered
//! HMAC for O(1) lookup and an Argon2id hash for verification, so a database
//! breach reveals neither the number nor a usable credential.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Extension;
use axum::Json;
use serde_json::{json, Value};

use crate::db::InsertAccount;
use crate::error::ApiError;
use crate::ip::ClientIp;
use crate::routes::fuse::{check_available, cleanup_fuse};
use crate::routes::{busy, with_argon2};
use crate::security::{
    argon2_hash, argon2_verify, bearer_token, hash_account_lookup, issue_session_token,
    nanoid, normalize_authenticator, verify_session_token, LIGHT_MEMORY_KIB, LIGHT_TIME_COST,
};
use crate::state::AppState;

fn needs_login() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "Account session is invalid or expired.",
    )
    .with("needsLogin", true)
}

fn require_account(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    let token = bearer_token(headers).ok_or_else(needs_login)?;
    let session = verify_session_token(&state.config.session_secret, &token).ok_or_else(needs_login)?;

    // Tokens are stateless, so check the account still exists: deleting an
    // account must invalidate its outstanding sessions immediately.
    if state
        .db
        .get_account_by_id(&session.account_id)
        .ok()
        .flatten()
        .is_none()
    {
        return Err(needs_login());
    }

    Ok(session.account_id)
}

fn authenticator_from(body: &Value) -> Option<String> {
    body.get("authenticator")
        .and_then(Value::as_str)
        .and_then(normalize_authenticator)
}

fn remember_requested(state: &AppState, body: &Value) -> bool {
    body.get("remember").and_then(Value::as_bool).unwrap_or(false)
        && state.config.remember_enabled()
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    Extension(client): Extension<ClientIp>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    state
        .limit_account_create
        .check(&client.anonymous)
        .map_err(|retry| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests. Please try again later.",
            )
            .retry_after(retry)
        })?;

    let authenticator = authenticator_from(&body)
        .ok_or_else(|| ApiError::bad_request("A valid account authenticator is required."))?;

    let id = nanoid(16);
    let owned = authenticator.clone();
    let verify_hash = with_argon2(&state, move || {
        argon2_hash(&owned, LIGHT_MEMORY_KIB, LIGHT_TIME_COST)
    })
    .await?
    .ok_or_else(busy)?
    .map_err(|err| {
        eprintln!("account hashing error: {err}");
        ApiError::internal("Could not create account. Please try again.")
    })?;

    let lookup_hash = hash_account_lookup(&state.config.account_pepper, &authenticator);

    match state
        .db
        .insert_account(&id, &lookup_hash, &verify_hash)
        .map_err(|err| ApiError::internal(format!("account insert failed: {err}")))?
    {
        InsertAccount::Duplicate => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "This account already exists.",
            )
            .with("duplicate", true))
        }
        InsertAccount::Created => {}
    }

    let ttl = if remember_requested(&state, &body) {
        state.config.remember_duration()
    } else {
        state.config.account_session_ttl
    };

    println!("Account created: {id}");
    Ok(Json(issue_session_token(
        &state.config.session_secret,
        &id,
        ttl,
    )))
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Extension(client): Extension<ClientIp>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if state.login_attempts.is_blocked(&client.requester) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts. Please try again later.",
        ));
    }

    let Some(authenticator) = authenticator_from(&body) else {
        state.login_attempts.register_failure(&client.requester);
        return Err(ApiError::bad_request(
            "A valid account authenticator is required.",
        ));
    };

    // Look up by deterministic HMAC, then verify. Verification always runs argon2
    // (against a decoy when the row is missing), so a wrong credential and a
    // non-existent one are indistinguishable by timing or response.
    let account = state
        .db
        .get_account_by_lookup(&hash_account_lookup(
            &state.config.account_pepper,
            &authenticator,
        ))
        .map_err(|err| ApiError::internal(format!("account lookup failed: {err}")))?;

    let hash_to_check = account
        .as_ref()
        .map(|row| row.verify_hash.clone())
        .unwrap_or_else(|| state.decoy_verify_hash.clone());

    let candidate = authenticator.clone();
    let matches = with_argon2(&state, move || argon2_verify(&hash_to_check, &candidate))
        .await?
        .ok_or_else(busy)?;

    if !(account.is_some() && matches) {
        state.login_attempts.register_failure(&client.requester);
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Account number is incorrect.",
        ));
    }

    let account = account.expect("checked above");
    state.login_attempts.reset(&client.requester);

    let ttl = if remember_requested(&state, &body) {
        state.config.remember_duration()
    } else {
        state.config.account_session_ttl
    };

    Ok(Json(issue_session_token(
        &state.config.session_secret,
        &account.id,
        ttl,
    )))
}

pub async fn list_fuses(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let account_id = require_account(&state, &headers)?;

    let mut fuses = Vec::new();
    for fuse in state
        .db
        .active_fuses_by_account(&account_id)
        .map_err(|err| ApiError::internal(format!("dashboard query failed: {err}")))?
    {
        // Reuse the download availability check; it also purges expired or
        // over-limit fuses, which is the "expired fuses auto-removed" behaviour.
        let Ok(fuse) = check_available(&state, Some(fuse)) else {
            continue;
        };

        fuses.push(json!({
            "id": fuse.id,
            "originalName": fuse.original_name,
            "size": fuse.size,
            "maxDownloads": fuse.max_downloads,
            "downloadCount": fuse.download_count,
            "expiresAt": fuse.expires_at,
            "createdAt": fuse.created_at,
            "claimRequired": fuse.claim_required != 0,
            "claimed": fuse.claimed != 0,
            "vaultBlob": fuse.vault_blob,
        }));
    }

    Ok(Json(json!({ "fuses": fuses })))
}

pub async fn blow(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<Value>, ApiError> {
    let account_id = require_account(&state, &headers)?;

    let fuse = state
        .db
        .fuse_by_id_and_account(&id, &account_id)
        .map_err(|err| ApiError::internal(format!("dashboard query failed: {err}")))?
        .ok_or_else(|| ApiError::not_found("Fuse not found for this account."))?;

    if fuse.blown == 0 {
        cleanup_fuse(&state, &fuse);
    }

    Ok(Json(json!({ "ok": true, "message": "Fuse blown." })))
}

pub async fn vault(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let account_id = require_account(&state, &headers)?;

    let fuse_id = body.get("fuseId").and_then(Value::as_str);
    let blob = body.get("blob").and_then(Value::as_str);

    // The blob is opaque client-encrypted ciphertext; the server only checks it
    // is a small string it can store, and never reads it.
    let (Some(fuse_id), Some(blob)) = (fuse_id, blob) else {
        return Err(ApiError::bad_request("Invalid vault entry."));
    };
    if blob.is_empty() || blob.len() > 8192 {
        return Err(ApiError::bad_request("Invalid vault entry."));
    }

    if state
        .db
        .fuse_by_id_and_account(fuse_id, &account_id)
        .map_err(|err| ApiError::internal(format!("vault lookup failed: {err}")))?
        .is_none()
    {
        return Err(ApiError::not_found("Fuse not found for this account."));
    }

    state
        .db
        .set_fuse_vault(blob, fuse_id, &account_id)
        .map_err(|err| ApiError::internal(format!("vault write failed: {err}")))?;

    Ok(Json(json!({ "ok": true })))
}

pub async fn delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let account_id = require_account(&state, &headers)?;

    let account = state
        .db
        .get_account_by_id(&account_id)
        .map_err(|err| ApiError::internal(format!("account lookup failed: {err}")))?
        .ok_or_else(|| ApiError::not_found("Account not found."))?;

    // Re-authenticate with the account number (the client sends the authenticator
    // derived from it): an irreversible, destructive action must not be possible
    // with only a borrowed session token.
    let Some(authenticator) = authenticator_from(&body) else {
        return Err(ApiError::bad_request(
            "Re-enter your account number to confirm deletion.",
        ));
    };

    let hash_to_check = account.verify_hash.clone();
    let candidate = authenticator.clone();
    let matches = with_argon2(&state, move || argon2_verify(&hash_to_check, &candidate))
        .await?
        .ok_or_else(busy)?;

    if !matches {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Account number is incorrect.",
        ));
    }

    // Crypto-shred: unlink ciphertext files (best effort), then remove the fuse
    // rows and the account. Only one-way hashes were ever stored, so deleting the
    // rows is the wipe; residual bytes are useless ciphertext.
    let fuses = state
        .db
        .fuses_by_account(&account_id)
        .map_err(|err| ApiError::internal(format!("account query failed: {err}")))?;

    for fuse in &fuses {
        if let Err(err) = std::fs::remove_file(&fuse.file_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "Account delete: could not remove file for fuse {}: {err}",
                    fuse.id
                );
            }
        }
    }

    state
        .db
        .delete_fuses_by_account(&account_id)
        .map_err(|err| ApiError::internal(format!("account cleanup failed: {err}")))?;
    state
        .db
        .delete_account(&account_id)
        .map_err(|err| ApiError::internal(format!("account delete failed: {err}")))?;

    println!(
        "Account deleted: {account_id} ({} fuses removed)",
        fuses.len()
    );

    Ok(Json(
        json!({ "ok": true, "message": "Account and all fuses deleted." }),
    ))
}

//! Upload endpoints: one single-shot request, or a start / chunk* / complete
//! session. Every body is streamed to disk; nothing is buffered whole.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Multipart, State};
use axum::http::{header, HeaderMap};

use axum::Extension;
use axum::Json;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::config::ENCRYPTED_FILE_OVERHEAD_BYTES;
use crate::error::ApiError;
use crate::ip::ClientIp;
use crate::routes::{busy, format_bytes, safe_log_value, with_argon2};
use crate::security::{
    generate_claim_code, generate_owner_token, hash_owner_token, nanoid, verify_session_token,
    argon2_hash, bearer_token,
};
use crate::state::{AppState, ChunkAccept, ChunkSession};

/// Legitimate multipart metadata is a handful of short text fields. Cap fields,
/// parts and field size explicitly: otherwise a client can buffer unlimited text
/// fields in memory before the handler runs.
const MAX_FIELD_NAME_BYTES: usize = 100;
const MAX_FIELD_BYTES: usize = 8192;
const MAX_FIELDS: usize = 20;
const MAX_PARTS: usize = 25;

pub struct UploadMeta {
    pub expires_at: Option<String>,
    pub max_downloads: Option<i64>,
    pub password: Option<String>,
    pub claim_required: Option<bool>,
}

impl UploadMeta {
    fn from_fields(fields: &HashMap<String, String>) -> Self {
        Self {
            expires_at: fields
                .get("expiresAt")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            max_downloads: fields
                .get("maxDownloads")
                .and_then(|value| value.trim().parse::<i64>().ok()),
            password: fields
                .get("password")
                .filter(|value| !value.is_empty())
                .cloned(),
            claim_required: fields
                .get("claimRequired")
                .and_then(|value| crate::config::parse_bool_str(value)),
        }
    }

    fn from_json(body: &Value) -> Self {
        Self {
            expires_at: body
                .get("expiresAt")
                .and_then(Value::as_str)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            max_downloads: parse_upload_integer(body.get("maxDownloads")),
            password: body
                .get("password")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            claim_required: match body.get("claimRequired") {
                Some(Value::Bool(flag)) => Some(*flag),
                Some(Value::String(value)) => crate::config::parse_bool_str(value),
                _ => None,
            },
        }
    }
}

/// A multipart file part spooled to a temporary path. Dropping it without
/// `keep` removes the file, so every early return cleans up after itself.
struct TempUpload {
    path: PathBuf,
    file_name: Option<String>,
    size: u64,
    keep: bool,
}

impl Drop for TempUpload {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub async fn start(
    State(state): State<Arc<AppState>>,
    Extension(client): Extension<ClientIp>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    state
        .limit_upload_start
        .check(&client.anonymous)
        .map_err(|retry| {
            ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "Too many requests. Please try again later.",
            )
            .retry_after(retry)
        })?;

    let total_size = parse_upload_integer(body.get("totalSize"))
        .ok_or_else(|| ApiError::bad_request("Upload size is invalid."))?;
    validate_encrypted_upload_size(&state, total_size)?;
    // Reserve the declared total across the awaits below, so two concurrent
    // starts cannot both see the same free bytes.
    let reservation = reserve_storage_budget(&state, total_size)?;

    let upload_id = nanoid(24);
    let upload_dir = state.config.chunk_upload_dir.join(&upload_id);

    tokio::fs::create_dir_all(&upload_dir)
        .await
        .map_err(ApiError::from)?;

    let state_json = json!({
        "createdAt": crate::time::now_rfc3339_millis(),
        "totalSize": total_size,
    });

    let write_result = async {
        tokio::fs::write(upload_dir.join("state.json"), state_json.to_string())
            .await
            .map_err(ApiError::from)?;
        register_chunk_session(&state, &upload_id, total_size, &client.anonymous)
    }
    .await;

    if let Err(err) = write_result {
        let _ = std::fs::remove_dir_all(&upload_dir);
        return Err(err);
    }

    // The session now accounts the same bytes as the reservation.
    drop(reservation);

    println!(
        "Chunked upload started: {upload_id} ({})",
        format_bytes(total_size)
    );

    Ok(Json(json!({
        "uploadId": upload_id,
        "chunkSize": state.config.upload_chunk_size_bytes,
    })))
}

pub async fn chunk(
    State(state): State<Arc<AppState>>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    log_upload_start(&headers);
    let limit = state.config.chunk_parser_limit().max(1) as u64;
    let (fields, file) = receive_form(&state, multipart, limit).await?;

    let Some(file) = file else {
        return Err(ApiError::bad_request("No chunk provided."));
    };

    let upload_id = fields.get("uploadId").cloned().unwrap_or_default();
    let Some(upload_dir) = chunk_upload_dir(&state.config.chunk_upload_dir, &upload_id) else {
        return Err(ApiError::not_found("Chunked upload session not found."));
    };
    if !upload_dir.is_dir() {
        return Err(ApiError::not_found("Chunked upload session not found."));
    }

    let total_size = parse_upload_integer_str(fields.get("totalSize").map(String::as_str))
        .ok_or_else(|| ApiError::bad_request("Upload size is invalid."))?;
    validate_encrypted_upload_size(&state, total_size)?;

    let total_chunks = parse_upload_integer_str(fields.get("totalChunks").map(String::as_str))
        .ok_or_else(|| ApiError::bad_request("Total chunk count is invalid."))?;
    let chunk_index = parse_upload_integer_str(fields.get("chunkIndex").map(String::as_str))
        .ok_or_else(|| ApiError::bad_request("Chunk index is invalid."))?;

    if total_chunks < 1 {
        return Err(ApiError::bad_request("Total chunk count is invalid."));
    }
    if chunk_index < 0 || chunk_index >= total_chunks {
        return Err(ApiError::bad_request("Chunk index is invalid."));
    }

    // A chunk may not push the session past the total it declared at start:
    // that total was the one checked against the storage budget. The in-memory
    // session is rebuilt from the directory when a restart dropped it.
    if !state.storage.lock().unwrap().sessions.contains_key(&upload_id) {
        restore_chunk_session(&state, &upload_id, &upload_dir, &client.anonymous).await?;
    }

    let accepted = state
        .storage
        .lock()
        .unwrap()
        .accept_chunk(&upload_id, chunk_index, file.size as i64, total_size);

    let previous = match accepted {
        ChunkAccept::Accepted { previous } => previous,
        ChunkAccept::Missing => {
            return Err(ApiError::not_found("Chunked upload session not found."))
        }
        ChunkAccept::Mismatch => {
            return Err(ApiError::bad_request(
                "Upload size does not match the size declared at start.",
            ))
        }
        ChunkAccept::TooLarge => {
            return Err(ApiError::bad_request(
                "Chunk is larger than the remaining upload size.",
            ))
        }
    };

    let mut file = file;
    let destination = upload_dir.join(format!("{chunk_index}.part"));
    let _ = std::fs::remove_file(&destination);
    if let Err(err) = tokio::fs::rename(&file.path, &destination).await {
        // The chunk never reached the disk, so it must not count.
        state
            .storage
            .lock()
            .unwrap()
            .release_chunk(&upload_id, chunk_index, previous);
        return Err(ApiError::from(err));
    }
    file.keep = true;

    Ok(Json(json!({ "ok": true })))
}

pub async fn complete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let upload_id = body
        .get("uploadId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let Some(upload_dir) = chunk_upload_dir(&state.config.chunk_upload_dir, &upload_id) else {
        return Err(ApiError::not_found("Chunked upload session not found."));
    };
    if !upload_dir.is_dir() {
        return Err(ApiError::not_found("Chunked upload session not found."));
    }

    let total_chunks = parse_upload_integer(body.get("totalChunks"))
        .ok_or_else(|| ApiError::bad_request("Total chunk count is invalid."))?;
    let total_size = parse_upload_integer(body.get("totalSize"))
        .ok_or_else(|| ApiError::bad_request("Upload size is invalid."))?;
    validate_encrypted_upload_size(&state, total_size)?;

    // The size was declared when the session started; completion must not be able
    // to substitute a different one and mislabel the stored bytes.
    let declared_size = tokio::fs::read_to_string(upload_dir.join("state.json"))
        .await
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| parse_upload_integer(value.get("totalSize")));

    if declared_size != Some(total_size) {
        return Err(ApiError::bad_request(
            "Upload size does not match the size declared at start.",
        ));
    }

    assert_storage_budget(&state, total_size, Some(&upload_id))?;

    if total_chunks < 1 {
        return Err(ApiError::bad_request("Total chunk count is invalid."));
    }

    let mut received_size: i64 = 0;
    for index in 0..total_chunks {
        let chunk_path = upload_dir.join(format!("{index}.part"));
        match tokio::fs::metadata(&chunk_path).await {
            Ok(meta) => received_size += meta.len() as i64,
            Err(_) => {
                return Err(ApiError::bad_request(
                    "Upload is missing one or more chunks.",
                ))
            }
        }
    }

    if received_size != total_size {
        return Err(ApiError::bad_request(
            "Uploaded chunks do not match the expected size.",
        ));
    }

    let id = nanoid(16);
    let final_path = state.config.upload_dir.join(&id);
    assemble_chunks(&upload_dir, total_chunks, &final_path).await?;

    let assembled_size = match tokio::fs::metadata(&final_path).await {
        Ok(meta) => meta.len() as i64,
        Err(err) => {
            let _ = std::fs::remove_file(&final_path);
            return Err(ApiError::from(err));
        }
    };

    if assembled_size != total_size {
        let _ = std::fs::remove_file(&final_path);
        return Err(ApiError::bad_request(
            "Assembled upload does not match the expected size.",
        ));
    }

    let original_name = normalize_original_name(body.get("originalName").and_then(Value::as_str));
    let meta = UploadMeta::from_json(&body);

    let record = match create_fuse_record(
        &state,
        &id,
        &original_name,
        &final_path.to_string_lossy(),
        assembled_size,
        &meta,
    )
    .await
    {
        Ok(record) => record,
        Err(err) => {
            let _ = std::fs::remove_file(&final_path);
            return Err(err);
        }
    };

    associate_fuse_with_account(&state, &headers, &id);

    let _ = std::fs::remove_dir_all(&upload_dir);
    release_chunk_session(&state, &upload_id);

    println!("Chunked upload stored: {id} ({})", format_bytes(assembled_size));
    Ok(Json(record))
}

pub async fn single(
    State(state): State<Arc<AppState>>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    state
        .limit_upload_single
        .check(&client.anonymous)
        .map_err(|retry| {
            ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "Too many requests. Please try again later.",
            )
            .retry_after(retry)
        })?;

    // Pre-flight: refuse a body that cannot fit in the remaining budget before it
    // is written to disk. MAX_FILE_SIZE can exceed the total budget.
    if state.config.max_total_storage_bytes > 0 {
        if let Some(declared) = content_length(&headers) {
            if declared > 0
                && state.storage_usage(None) + declared > state.config.max_total_storage_bytes
            {
                return Err(ApiError::new(
                    axum::http::StatusCode::INSUFFICIENT_STORAGE,
                    "The server's storage budget is full. Please try again later.",
                ));
            }
        }
    }

    log_upload_start(&headers);
    let limit = (state.config.max_file_size + ENCRYPTED_FILE_OVERHEAD_BYTES).max(1) as u64;
    let (fields, file) = receive_form(&state, multipart, limit).await?;

    let Some(mut file) = file else {
        return Err(ApiError::bad_request("No file provided."));
    };

    let size = file.size as i64;
    let reservation = reserve_storage_budget(&state, size)?;

    let id = nanoid(16);
    let final_path = state.config.upload_dir.join(&id);

    if let Err(err) = tokio::fs::rename(&file.path, &final_path).await {
        return Err(ApiError::from(err));
    }
    file.keep = true;

    let original_name = normalize_original_name(file.file_name.as_deref());
    println!(
        "Upload received: {} ({})",
        safe_log_value(&original_name),
        format_bytes(size)
    );

    let meta = UploadMeta::from_fields(&fields);
    let result = create_fuse_record(
        &state,
        &id,
        &original_name,
        &final_path.to_string_lossy(),
        size,
        &meta,
    )
    .await;

    let record = match result {
        Ok(record) => record,
        Err(err) => {
            let _ = std::fs::remove_file(&final_path);
            drop(reservation);
            return Err(err);
        }
    };

    associate_fuse_with_account(&state, &headers, &id);
    drop(reservation);

    println!("Upload stored: {id} ({})", format_bytes(size));
    Ok(Json(record))
}

// --- Shared helpers -------------------------------------------------------

async fn create_fuse_record(
    state: &Arc<AppState>,
    id: &str,
    original_name: &str,
    final_path: &str,
    size: i64,
    meta: &UploadMeta,
) -> Result<Value, ApiError> {
    validate_encrypted_upload_size(state, size)?;

    let password_hash = match meta.password.as_deref() {
        Some(password) if !password.is_empty() => {
            let owned = password.to_string();
            let hashed = with_argon2(state, move || {
                argon2_hash(
                    &owned,
                    crate::security::PASSWORD_MEMORY_KIB,
                    crate::security::PASSWORD_TIME_COST,
                )
            })
            .await?
            .ok_or_else(busy)?;
            Some(hashed.map_err(|err| {
                eprintln!("password hashing error: {err}");
                ApiError::internal("The password could not be stored.")
            })?)
        }
        _ => None,
    };

    let expires_at = parse_expires_at(meta.expires_at.as_deref())?;
    let max_downloads = meta.max_downloads.filter(|value| *value > 0);

    let owner_token = generate_owner_token();
    let owner_token_hash = hash_owner_token(&state.config.token_pepper, &owner_token);

    let claim_required = meta
        .claim_required
        .unwrap_or(state.config.require_claim_code_default);

    let (claim_code, claim_code_hash) = if claim_required {
        let code = generate_claim_code();
        let owned = code.clone();
        let hashed = with_argon2(state, move || {
            argon2_hash(
                &owned,
                crate::security::LIGHT_MEMORY_KIB,
                crate::security::LIGHT_TIME_COST,
            )
        })
        .await?
        .ok_or_else(busy)?;
        let hashed = hashed.map_err(|err| {
            eprintln!("claim code hashing error: {err}");
            ApiError::internal("The claim code could not be stored.")
        })?;
        (Some(code), Some(hashed))
    } else {
        (None, None)
    };

    state
        .db
        .insert_fuse(&crate::db::NewFuse {
            id,
            original_name,
            file_path: final_path,
            size,
            password_hash: password_hash.as_deref(),
            max_downloads,
            expires_at: expires_at.as_deref(),
            owner_token_hash: &owner_token_hash,
            claim_code_hash: claim_code_hash.as_deref(),
            claim_required,
            claimed: !claim_required,
        })
        .map_err(ApiError::from)?;

    Ok(json!({
        "id": id,
        "url": format!("{}/d/{}", state.config.base_url, id),
        "ownerToken": owner_token,
        "claimCode": claim_code,
        "claimRequired": claim_required,
    }))
}

/// Links a freshly-stored fuse to the uploader's account when they are logged in.
/// No/invalid token, or an account deleted since the token was issued, leaves the
/// fuse anonymous — accounts are strictly optional.
fn associate_fuse_with_account(state: &AppState, headers: &HeaderMap, fuse_id: &str) {
    let Some(token) = bearer_token(headers) else {
        return;
    };
    let Some(session) = verify_session_token(&state.config.session_secret, &token) else {
        return;
    };
    if state
        .db
        .get_account_by_id(&session.account_id)
        .ok()
        .flatten()
        .is_some()
    {
        let _ = state.db.set_fuse_account(&session.account_id, fuse_id);
    }
}

async fn receive_form(
    state: &AppState,
    mut multipart: Multipart,
    max_file_bytes: u64,
) -> Result<(HashMap<String, String>, Option<TempUpload>), ApiError> {
    let mut fields = HashMap::new();
    let mut file: Option<TempUpload> = None;
    let mut parts = 0usize;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|err| ApiError::bad_request(format!("Upload could not be parsed: {err}")))?
    {
        parts += 1;
        if parts > MAX_PARTS {
            return Err(ApiError::bad_request("Upload could not be parsed."));
        }

        let name = field.name().unwrap_or("").to_string();
        if name.is_empty() || name.len() > MAX_FIELD_NAME_BYTES {
            return Err(ApiError::bad_request("Upload could not be parsed."));
        }

        let file_name = field.file_name().map(str::to_string);
        let is_file = file_name.is_some() || name == "file";

        if is_file {
            if file.is_some() {
                return Err(ApiError::bad_request("Upload could not be parsed."));
            }

            let path = temp_path(state);
            let mut output = tokio::fs::File::create(&path).await?;
            let mut size: u64 = 0;

            while let Some(chunk) = field
                .chunk()
                .await
                .map_err(|err| ApiError::bad_request(format!("Upload could not be parsed: {err}")))?
            {
                size += chunk.len() as u64;
                if size > max_file_bytes {
                    let _ = std::fs::remove_file(&path);
                    return Err(ApiError::new(
                        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                        format!(
                            "File is larger than the {} limit.",
                            format_bytes(state.config.max_file_size)
                        ),
                    ));
                }
                output.write_all(&chunk).await?;
            }
            output.flush().await?;
            drop(output);

            file = Some(TempUpload {
                path,
                file_name,
                size,
                keep: false,
            });
        } else {
            if fields.len() >= MAX_FIELDS {
                return Err(ApiError::bad_request("Upload could not be parsed."));
            }
            let bytes = field
                .bytes()
                .await
                .map_err(|err| ApiError::bad_request(format!("Upload could not be parsed: {err}")))?;
            if bytes.len() > MAX_FIELD_BYTES {
                return Err(ApiError::bad_request("Upload could not be parsed."));
            }
            fields.insert(name, String::from_utf8_lossy(&bytes).to_string());
        }
    }

    Ok((fields, file))
}

fn temp_path(state: &AppState) -> PathBuf {
    state
        .config
        .upload_dir
        .join(format!(".tmp-{}", nanoid(24)))
}

async fn assemble_chunks(
    upload_dir: &Path,
    total_chunks: i64,
    final_path: &Path,
) -> Result<(), ApiError> {
    let mut writer = match tokio::fs::File::create_new(final_path).await {
        Ok(file) => file,
        Err(err) => return Err(ApiError::from(err)),
    };

    for index in 0..total_chunks {
        let chunk_path = upload_dir.join(format!("{index}.part"));
        let mut reader = match tokio::fs::File::open(&chunk_path).await {
            Ok(file) => file,
            Err(err) => {
                let _ = tokio::fs::remove_file(final_path).await;
                return Err(ApiError::from(err));
            }
        };
        if let Err(err) = tokio::io::copy(&mut reader, &mut writer).await {
            let _ = tokio::fs::remove_file(final_path).await;
            return Err(ApiError::from(err));
        }
    }

    if let Err(err) = writer.flush().await {
        let _ = tokio::fs::remove_file(final_path).await;
        return Err(ApiError::from(err));
    }
    Ok(())
}

fn validate_encrypted_upload_size(state: &AppState, size: i64) -> Result<(), ApiError> {
    if size <= 0 {
        return Err(ApiError::bad_request("Upload size is invalid."));
    }
    if size > state.config.max_file_size + ENCRYPTED_FILE_OVERHEAD_BYTES {
        return Err(ApiError::new(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "File is larger than the {} limit.",
                format_bytes(state.config.max_file_size)
            ),
        ));
    }
    Ok(())
}

fn assert_storage_budget(
    state: &AppState,
    incoming_bytes: i64,
    exclude_upload_id: Option<&str>,
) -> Result<(), ApiError> {
    if state.config.max_total_storage_bytes <= 0 {
        return Ok(());
    }
    if state.storage_usage(exclude_upload_id) + incoming_bytes
        > state.config.max_total_storage_bytes
    {
        return Err(ApiError::new(
            axum::http::StatusCode::INSUFFICIENT_STORAGE,
            "The server's storage budget is full. Please try again later.",
        ));
    }
    Ok(())
}

/// Check and reserve in one synchronous section, so two concurrent uploads cannot
/// both see the same free bytes. Released on drop.
fn reserve_storage_budget(
    state: &Arc<AppState>,
    incoming_bytes: i64,
) -> Result<StorageReservation, ApiError> {
    assert_storage_budget(state, incoming_bytes, None)?;
    state.storage.lock().unwrap().reserved += incoming_bytes;
    Ok(StorageReservation {
        state: Arc::clone(state),
        bytes: incoming_bytes,
        released: false,
    })
}

struct StorageReservation {
    state: Arc<AppState>,
    bytes: i64,
    released: bool,
}

impl Drop for StorageReservation {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.state.storage.lock().unwrap().reserved -= self.bytes;
    }
}

/// Restores a session that outlived a restart, from the directory the server
/// wrote at start. Without it the next chunk would have no total to be bounded
/// by, so an upload could outlive the budget accounting.
async fn restore_chunk_session(
    state: &Arc<AppState>,
    upload_id: &str,
    upload_dir: &Path,
    ip: &str,
) -> Result<(), ApiError> {
    let dir = upload_dir.to_path_buf();
    let restored = tokio::task::spawn_blocking(move || read_chunk_session_dir(&dir))
        .await
        .ok()
        .flatten()
        .ok_or_else(|| ApiError::not_found("Chunked upload session not found."))?;

    register_chunk_session(state, upload_id, restored.0, ip)?;
    if let Some(session) = state.storage.lock().unwrap().sessions.get_mut(upload_id) {
        session.chunks = restored.1;
    }
    Ok(())
}

/// Reads a session directory the server wrote at start: the total declared then
/// and the chunks already on disk. `None` means the directory is not a session.
fn read_chunk_session_dir(upload_dir: &Path) -> Option<(i64, HashMap<i64, i64>)> {
    let declared = std::fs::read_to_string(upload_dir.join("state.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| parse_upload_integer(value.get("totalSize")))?;

    let mut chunks = HashMap::new();
    for entry in std::fs::read_dir(upload_dir).ok()?.flatten() {
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".part"))
            .and_then(|index| index.parse::<i64>().ok())
        else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        chunks.insert(index, meta.len() as i64);
    }

    Some((declared, chunks))
}

/// Accounts the chunked uploads already on disk at startup, so their bytes
/// count against the storage budget before any of them receives another chunk.
pub fn seed_chunk_sessions(state: &AppState) {
    let Ok(entries) = std::fs::read_dir(&state.config.chunk_upload_dir) else {
        return;
    };

    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        let Some(upload_id) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some((bytes, chunks)) = read_chunk_session_dir(&entry.path()) else {
            continue;
        };
        // The client that started it is unknown after a restart; the address
        // only feeds the per-address session cap for new sessions.
        state.storage.lock().unwrap().sessions.insert(
            upload_id,
            ChunkSession {
                ip: "unknown".to_string(),
                bytes,
                chunks,
            },
        );
    }
}

fn register_chunk_session(
    state: &AppState,
    upload_id: &str,
    bytes: i64,
    ip: &str,
) -> Result<(), ApiError> {
    let mut storage = state.storage.lock().unwrap();

    if storage.sessions.len() >= state.config.max_active_chunk_sessions {
        return Err(ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "Too many uploads are in progress. Please try again later.",
        ));
    }

    let for_ip = storage
        .sessions
        .values()
        .filter(|session| session.ip == ip)
        .count();
    if for_ip >= state.config.max_chunk_sessions_per_ip {
        return Err(ApiError::new(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "Too many uploads are in progress from this address.",
        ));
    }

    storage.sessions.insert(
        upload_id.to_string(),
        ChunkSession {
            ip: ip.to_string(),
            bytes,
            chunks: HashMap::new(),
        },
    );
    Ok(())
}

fn release_chunk_session(state: &AppState, upload_id: &str) {
    state.storage.lock().unwrap().sessions.remove(upload_id);
}

/// Removes chunked-upload directories older than `FUSE_CHUNK_UPLOAD_TTL_HOURS`,
/// plus temp files a request abandoned mid-stream (they have no other owner).
pub fn cleanup_expired_chunk_uploads(state: &AppState) {
    remove_expired_temp_uploads(state);

    let Ok(entries) = std::fs::read_dir(&state.config.chunk_upload_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        let Ok(age) = modified.elapsed() else {
            continue;
        };
        if age > state.config.chunk_upload_ttl {
            println!(
                "Removing incomplete chunked upload: {}",
                entry.file_name().to_string_lossy()
            );
            let _ = std::fs::remove_dir_all(&path);
            if let Some(name) = entry.file_name().to_str() {
                release_chunk_session(state, name);
            }
        }
    }
}

/// Sweeps `.tmp-*` spool files left by an aborted request. `TempUpload`
/// removes its own file, so only a crash or a dropped connection leaves one.
fn remove_expired_temp_uploads(state: &AppState) {
    let Ok(entries) = std::fs::read_dir(&state.config.upload_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(".tmp-") {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        let Ok(age) = modified.elapsed() else {
            continue;
        };
        if age > state.config.chunk_upload_ttl {
            println!("Removing abandoned upload: {name}");
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn chunk_upload_dir(base: &Path, upload_id: &str) -> Option<PathBuf> {
    let valid = (16..=64).contains(&upload_id.len())
        && upload_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    valid.then(|| base.join(upload_id))
}

fn content_length(headers: &HeaderMap) -> Option<i64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
}

fn log_upload_start(headers: &HeaderMap) {
    let label = content_length(headers)
        .map(format_bytes)
        .unwrap_or_else(|| "unknown size".to_string());
    println!("Upload request started: {label}");
}

fn parse_upload_integer(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::String(text)) => parse_upload_integer_str(Some(text)),
        Some(Value::Number(number)) => number.as_i64(),
        _ => None,
    }
}

fn parse_upload_integer_str(value: Option<&str>) -> Option<i64> {
    let trimmed = value?.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

/// Expiries are stored as SQLite datetime strings ("YYYY-MM-DD HH:MM:SS", UTC).
/// Reject anything else so a typo cannot create a share link that never expires.
pub fn parse_expires_at(value: Option<&str>) -> Result<Option<String>, ApiError> {
    /// Ten years, matching the Node server's cap.
    const MAX_EXPIRY_DAYS: i64 = 3650;

    let Some(raw) = value else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }

    let parsed = crate::time::parse_sqlite_datetime(raw)
        .ok_or_else(|| ApiError::bad_request("Expiry date is invalid."))?;
    let now = crate::time::now_unix();

    if parsed <= now {
        return Err(ApiError::bad_request("Expiry date must be in the future."));
    }
    if parsed > now + MAX_EXPIRY_DAYS * 86_400 {
        return Err(ApiError::bad_request(
            "Expiry date is too far in the future.",
        ));
    }

    Ok(Some(raw.to_string()))
}

fn normalize_original_name(value: Option<&str>) -> String {
    let raw = value.unwrap_or("file");
    let name = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let name = if name.is_empty() {
        "file".to_string()
    } else {
        name
    };
    name.chars().take(255).collect()
}

/// `encodeURIComponent`, matching how the Node server builds the download header.
pub fn encode_uri_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let ch = *byte as char;
        let unreserved = ch.is_ascii_alphanumeric()
            || matches!(ch, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')');
        if unreserved {
            encoded.push(ch);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_component_encoding() {
        assert_eq!(encode_uri_component("a b.txt"), "a%20b.txt");
        assert_eq!(encode_uri_component("héllo"), "h%C3%A9llo");
        assert_eq!(encode_uri_component("a_b-c.d!e~f*g'h(i)"), "a_b-c.d!e~f*g'h(i)");
    }

    #[test]
    fn original_names_lose_paths() {
        assert_eq!(normalize_original_name(Some("../../etc/passwd")), "passwd");
        assert_eq!(normalize_original_name(Some("C:\\temp\\a.txt")), "a.txt");
        assert_eq!(normalize_original_name(Some("   ")), "file");
        assert_eq!(normalize_original_name(None), "file");
    }

    #[test]
    fn expiry_validation() {
        assert!(parse_expires_at(None).unwrap().is_none());
        assert!(parse_expires_at(Some("2020-01-01 00:00:00")).is_err());
        assert!(parse_expires_at(Some("nonsense")).is_err());
        assert!(parse_expires_at(Some("2100-13-01 00:00:00")).is_err());
        // A well-formed but impossible future date must not roll into March.
        assert!(parse_expires_at(Some("2027-02-29 00:00:00")).is_err());
        // The ISO form SQLite itself parses but the validator does not would
        // reopen the "never expires" hole, so it stays rejected.
        assert!(parse_expires_at(Some("2030-01-01T00:00:00Z")).is_err());
    }

    #[test]
    fn reads_a_session_directory() {
        let dir = std::env::temp_dir().join(format!("fuse-session-{}", crate::security::nanoid(12)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            r#"{"createdAt":"2026-01-01","totalSize":2000}"#,
        )
        .unwrap();
        std::fs::write(dir.join("0.part"), vec![0u8; 1000]).unwrap();
        std::fs::write(dir.join("1.part"), vec![0u8; 1000]).unwrap();
        std::fs::write(dir.join("state.json.keep"), b"not a chunk").unwrap();

        let (declared, chunks) = read_chunk_session_dir(&dir).unwrap();
        assert_eq!(declared, 2000);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks.values().sum::<i64>(), 2000);
        assert!(read_chunk_session_dir(&dir.join("missing")).is_none());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upload_integer_accepts_strings_and_numbers() {
        assert_eq!(parse_upload_integer(Some(&json!("42"))), Some(42));
        assert_eq!(parse_upload_integer(Some(&json!(42))), Some(42));
        assert_eq!(parse_upload_integer(Some(&json!("4x"))), None);
        assert_eq!(parse_upload_integer(Some(&json!(-1))), Some(-1));
    }
}

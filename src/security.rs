//! Hashing and token helpers.
//!
//! These mirror the Node implementation exactly (same algorithms, same encodings,
//! same pepper domains), so owner tokens, account rows and session tokens created
//! by either implementation keep working against the other.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, SaltString};
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Argon2id cost used for short-lived claim codes and account authenticators.
pub const LIGHT_MEMORY_KIB: u32 = 19_456;
pub const LIGHT_TIME_COST: u32 = 2;

/// Argon2id cost used for share passwords (64 MiB, three passes).
pub const PASSWORD_MEMORY_KIB: u32 = 65_536;
pub const PASSWORD_TIME_COST: u32 = 3;

/// nanoid's alphabet: 64 URL-safe characters, so `byte & 63` is unbiased.
const NANOID_ALPHABET: &[u8] =
    b"_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

fn fill_random(buffer: &mut [u8]) {
    let mut rng = OsRng;
    rng.fill_bytes(buffer);
}

pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    fill_random(&mut buffer);
    hex::encode(buffer)
}

/// Short public identifier (16 chars for fuses and accounts, 24 for upload ids).
pub fn nanoid(length: usize) -> String {
    let mut buffer = vec![0u8; length];
    fill_random(&mut buffer);
    buffer
        .iter()
        .map(|byte| NANOID_ALPHABET[(byte & 63) as usize] as char)
        .collect()
}

/// A 48-character owner revoke token (24 random bytes, hex).
pub fn generate_owner_token() -> String {
    random_hex(24)
}

/// A 16-character uppercase claim code (8 random bytes, hex).
pub fn generate_claim_code() -> String {
    random_hex(8).to_ascii_uppercase()
}

pub fn sha256_hex(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn hmac_sha256_hex(key: &[u8], message: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time comparison for hex digests of equal length.
pub fn safe_hash_equals(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() || left.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Hash an owner token with the server pepper.
pub fn hash_owner_token(pepper: &str, token: &str) -> String {
    hmac_sha256_hex(pepper.as_bytes(), token)
}

/// Peppered, domain-separated lookup key for O(1) account login. An argon2 hash
/// cannot be looked up (random salt), so this indexes the row instead.
pub fn hash_account_lookup(pepper: &str, authenticator: &str) -> String {
    hmac_sha256_hex(pepper.as_bytes(), &format!("account:{authenticator}"))
}

/// The authenticator is a 256-bit value, base64url-encoded to 43 characters.
pub fn normalize_authenticator(input: &str) -> Option<String> {
    let value = input.trim();
    let valid = value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    valid.then(|| value.to_string())
}

pub fn argon2_hash(secret: &str, memory_kib: u32, time_cost: u32) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(memory_kib, time_cost, 1, Some(32)).map_err(|err| err.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon
        .hash_password(secret.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| err.to_string())
}

pub fn argon2_verify(stored_hash: &str, secret: &str) -> bool {
    match PasswordHash::new(stored_hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(secret.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Claim codes may still be stored as bare SHA-256 rows from before the Argon2
/// migration; both forms are accepted.
pub fn verify_claim_code(claim_code: &str, stored_hash: &str) -> bool {
    if stored_hash.starts_with("$argon2") {
        argon2_verify(stored_hash, claim_code)
    } else {
        safe_hash_equals(&sha256_hex(claim_code), stored_hash)
    }
}

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn base64url_decode(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.as_bytes()).ok()
}

fn sign_session_payload(secret: &[u8], payload_b64: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(payload_b64.as_bytes());
    base64url_encode(&mac.finalize().into_bytes())
}

/// Stateless, HMAC-signed session carried in the Authorization header.
pub fn issue_session_token(secret: &[u8], account_id: &str, ttl: Duration) -> Value {
    let expires_at = now_millis() + ttl.as_millis() as i64;
    let payload = base64url_encode(format!("{account_id}.{expires_at}").as_bytes());
    let signature = sign_session_payload(secret, &payload);
    json!({ "sessionToken": format!("{payload}.{signature}"), "expiresAt": expires_at })
}

pub struct Session {
    pub account_id: String,
}

pub fn verify_session_token(secret: &[u8], token: &str) -> Option<Session> {
    let (payload_b64, signature) = token.split_once('.')?;
    if signature.contains('.') {
        return None;
    }

    let expected = sign_session_payload(secret, payload_b64);
    if !safe_hash_equals(&expected, signature) {
        return None;
    }

    let payload = String::from_utf8(base64url_decode(payload_b64)?).ok()?;
    let separator = payload.rfind('.')?;
    let account_id = &payload[..separator];
    let expires_at: i64 = payload[separator + 1..].parse().ok()?;
    if account_id.is_empty() || now_millis() > expires_at {
        return None;
    }

    Some(Session {
        account_id: account_id.to_string(),
    })
}

/// Extracts `Bearer <token>` from an Authorization header.
pub fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    let rest = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    let token = rest.trim();
    (!token.is_empty()).then(|| token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_round_trip_and_tamper_resistance() {
        let secret = b"correct horse battery staple";
        let issued = issue_session_token(secret, "abc123", Duration::from_secs(60));
        let token = issued["sessionToken"].as_str().unwrap();

        let session = verify_session_token(secret, token).expect("valid token");
        assert_eq!(session.account_id, "abc123");
        assert!(verify_session_token(secret, &format!("{}x", token)).is_none());

        // An already-past expiry must be rejected (parity: Node uses `>`).
        let past = now_millis() - 1_000;
        let payload = base64url_encode(format!("abc123.{past}").as_bytes());
        let signature = sign_session_payload(secret, &payload);
        assert!(verify_session_token(secret, &format!("{payload}.{signature}")).is_none());
    }

    #[test]
    fn authenticator_shape() {
        let value = "A".repeat(43);
        assert!(normalize_authenticator(&value).is_some());
        assert!(normalize_authenticator(&"A".repeat(42)).is_none());
        assert!(normalize_authenticator(&("A".repeat(42) + "!")).is_none());
    }

    #[test]
    fn id_lengths_match_nanoid_usage() {
        assert_eq!(nanoid(16).len(), 16);
        assert_eq!(nanoid(24).len(), 24);
        assert!(nanoid(64).bytes().all(|b| NANOID_ALPHABET.contains(&b)));
    }
}

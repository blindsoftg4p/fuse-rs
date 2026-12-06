//! Environment-driven configuration.
//!
//! Every `FUSE_*` variable documented in the README is parsed here once at
//! startup, so the rest of the program never touches `std::env`.

use std::env;
use std::path::PathBuf;
use std::time::Duration;

/// The v2 chunked format adds a 17-byte header plus a 16-byte GCM tag per chunk.
/// A generous fixed overhead keeps multi-chunk uploads from being rejected for
/// their framing bytes alone.
pub const ENCRYPTED_FILE_OVERHEAD_BYTES: i64 = 1024 * 1024;

/// Maximum number of tracked limiter keys. A spoofed `X-Forwarded-For` can mint a
/// new key per request; without a ceiling these maps grow until OOM.
pub const MAX_TRACKED_KEYS: usize = 10_000;

/// Express-style `trust proxy` setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustProxy {
    /// Trust only the direct socket (default).
    None,
    /// Trust `X-Forwarded-For` from any peer. Credential keys honour it; the
    /// anonymous abuse limiters deliberately do not, because the header is
    /// spoofable when the app is directly reachable.
    Any,
    /// Trust `X-Forwarded-For` when the direct peer is within this many hops.
    Hop(u32),
    /// Trust `X-Forwarded-For` only when the direct peer matches one of these
    /// names, addresses or CIDR ranges.
    Named(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub port: u16,
    pub instance_name: String,
    pub base_url: String,
    pub base_path: String,
    pub public_dir: PathBuf,
    pub upload_dir: PathBuf,
    pub chunk_upload_dir: PathBuf,
    pub db_path: PathBuf,

    pub max_file_size: i64,
    pub upload_chunk_size_bytes: i64,
    pub chunk_upload_ttl: Duration,
    pub upload_timeout: Option<Duration>,
    pub cleanup_interval: Duration,

    pub token_pepper: String,
    pub account_pepper: String,
    pub session_secret: Vec<u8>,
    pub session_secret_from_env: bool,
    pub allow_insecure_defaults: bool,

    pub require_claim_code_default: bool,
    pub claim_max_attempts: u32,
    pub claim_window: Duration,
    pub claim_block: Duration,
    pub password_max_attempts: u32,

    pub max_total_storage_bytes: i64,
    pub max_active_chunk_sessions: usize,
    pub max_chunk_sessions_per_ip: usize,
    pub upload_max_requests: u32,
    pub upload_window: Duration,
    pub account_create_max_attempts: u32,
    pub account_create_window: Duration,

    pub account_number_digits: u32,
    pub account_session_ttl: Duration,
    pub account_remember_days: i64,
    pub account_login_max_attempts: u32,
    pub account_login_window: Duration,
    pub account_login_block: Duration,
    pub account_login_max_concurrent: usize,
    pub account_login_max_queue: usize,

    pub ssl_cert: Option<PathBuf>,
    pub ssl_key: Option<PathBuf>,
    pub hsts_enabled: bool,
    pub trust_proxy: TrustProxy,
}

impl Config {
    pub fn from_env() -> Self {
        let port = parse_int(env_str("FUSE_PORT").as_deref(), 3000).clamp(0, u16::MAX as i64) as u16;

        let base_url = normalize_base_url(
            &env_str("FUSE_BASE_URL").unwrap_or_else(|| format!("http://localhost:{port}")),
        );

        let upload_dir = PathBuf::from(env_str("FUSE_UPLOAD_DIR").unwrap_or_else(|| "./uploads".into()));
        let chunk_upload_dir = upload_dir.join(".chunks");

        let ssl_cert = env_str("FUSE_SSL_CERT").map(PathBuf::from);
        let ssl_key = env_str("FUSE_SSL_KEY").map(PathBuf::from);
        let tls_configured = ssl_cert.is_some() && ssl_key.is_some();

        let session_secret_from_env = env_str("FUSE_SESSION_SECRET").is_some();
        let session_secret = env_str("FUSE_SESSION_SECRET")
            .map(|s| s.into_bytes())
            .unwrap_or_else(|| crate::security::random_hex(32).into_bytes());

        let upload_timeout_minutes = parse_int(env_str("FUSE_UPLOAD_TIMEOUT_MINUTES").as_deref(), 60);

        Self {
            port,
            instance_name: env_str("FUSE_INSTANCE_NAME").unwrap_or_else(|| "Fuse".into()),
            base_url,
            base_path: normalize_base_path(env_str("FUSE_BASE_PATH").as_deref()),
            public_dir: PathBuf::from("public"),
            upload_dir,
            chunk_upload_dir,
            db_path: PathBuf::from("fuse.db"),

            max_file_size: parse_int(env_str("FUSE_MAX_FILE_SIZE").as_deref(), 524_288_000),
            upload_chunk_size_bytes: parse_int(
                env_str("FUSE_UPLOAD_CHUNK_SIZE_BYTES").as_deref(),
                33_554_432,
            )
            .max(1),
            chunk_upload_ttl: Duration::from_secs(
                60 * 60 * parse_int(env_str("FUSE_CHUNK_UPLOAD_TTL_HOURS").as_deref(), 24).max(0) as u64,
            ),
            upload_timeout: if upload_timeout_minutes <= 0 {
                None
            } else {
                Some(Duration::from_secs(60 * upload_timeout_minutes as u64))
            },
            cleanup_interval: Duration::from_secs(
                60 * parse_int(env_str("FUSE_CLEANUP_INTERVAL").as_deref(), 10).max(1) as u64,
            ),

            token_pepper: env_str("FUSE_TOKEN_PEPPER").unwrap_or_default(),
            account_pepper: env_str("FUSE_ACCOUNT_PEPPER").unwrap_or_default(),
            session_secret,
            session_secret_from_env,
            allow_insecure_defaults: env_bool("FUSE_ALLOW_INSECURE_DEFAULTS").unwrap_or(false),

            require_claim_code_default: !matches!(
                env_str("FUSE_REQUIRE_CLAIM_CODE").as_deref(),
                Some(v) if v.eq_ignore_ascii_case("false")
            ),
            claim_max_attempts: parse_int(env_str("FUSE_CLAIM_MAX_ATTEMPTS").as_deref(), 5).max(1) as u32,
            claim_window: Duration::from_secs(
                60 * parse_int(env_str("FUSE_CLAIM_WINDOW_MINUTES").as_deref(), 15).max(1) as u64,
            ),
            claim_block: Duration::from_secs(
                60 * parse_int(env_str("FUSE_CLAIM_BLOCK_MINUTES").as_deref(), 30).max(1) as u64,
            ),
            password_max_attempts: parse_int(env_str("FUSE_PASSWORD_MAX_ATTEMPTS").as_deref(), 5)
                .max(1) as u32,

            max_total_storage_bytes: parse_int(
                env_str("FUSE_MAX_TOTAL_STORAGE_BYTES").as_deref(),
                10 * 1024 * 1024 * 1024,
            ),
            max_active_chunk_sessions: parse_int(
                env_str("FUSE_MAX_ACTIVE_CHUNK_SESSIONS").as_deref(),
                128,
            )
            .max(1) as usize,
            max_chunk_sessions_per_ip: parse_int(
                env_str("FUSE_MAX_CHUNK_SESSIONS_PER_IP").as_deref(),
                8,
            )
            .max(1) as usize,
            upload_max_requests: parse_int(env_str("FUSE_UPLOAD_MAX_REQUESTS").as_deref(), 30).max(1)
                as u32,
            upload_window: Duration::from_secs(
                60 * parse_int(env_str("FUSE_UPLOAD_WINDOW_MINUTES").as_deref(), 15).max(1) as u64,
            ),
            account_create_max_attempts: parse_int(
                env_str("FUSE_ACCOUNT_CREATE_MAX_ATTEMPTS").as_deref(),
                5,
            )
            .max(1) as u32,
            account_create_window: Duration::from_secs(
                60 * parse_int(env_str("FUSE_ACCOUNT_CREATE_WINDOW_MINUTES").as_deref(), 60).max(1)
                    as u64,
            ),

            // Account numbers are saved, not memorized, so there is no reason to
            // stay at 16 digits. Floor at 16 to keep the keyspace large.
            account_number_digits: parse_int(env_str("FUSE_ACCOUNT_NUMBER_DIGITS").as_deref(), 20)
                .max(16) as u32,
            account_session_ttl: Duration::from_secs(
                60 * parse_int(env_str("FUSE_ACCOUNT_SESSION_TTL_MINUTES").as_deref(), 30).max(1)
                    as u64,
            ),
            account_remember_days: parse_int(env_str("FUSE_ACCOUNT_REMEMBER_DAYS").as_deref(), 30)
                .max(0),
            account_login_max_attempts: parse_int(
                env_str("FUSE_ACCOUNT_LOGIN_MAX_ATTEMPTS").as_deref(),
                10,
            )
            .max(1) as u32,
            account_login_window: Duration::from_secs(
                60 * parse_int(env_str("FUSE_ACCOUNT_LOGIN_WINDOW_MINUTES").as_deref(), 15).max(1)
                    as u64,
            ),
            account_login_block: Duration::from_secs(
                60 * parse_int(env_str("FUSE_ACCOUNT_LOGIN_BLOCK_MINUTES").as_deref(), 30).max(1)
                    as u64,
            ),
            account_login_max_concurrent: parse_int(
                env_str("FUSE_ACCOUNT_LOGIN_MAX_CONCURRENT").as_deref(),
                4,
            )
            .max(1) as usize,
            account_login_max_queue: parse_int(
                env_str("FUSE_ACCOUNT_LOGIN_MAX_QUEUE").as_deref(),
                20,
            )
            .max(0) as usize,

            ssl_cert: ssl_cert.clone(),
            ssl_key: ssl_key.clone(),
            hsts_enabled: env_bool("FUSE_HSTS").unwrap_or(tls_configured),
            trust_proxy: parse_trust_proxy(env_str("FUSE_TRUST_PROXY").as_deref()),
        }
    }

    pub fn remember_enabled(&self) -> bool {
        self.account_remember_days > 0
    }

    pub fn remember_duration(&self) -> Duration {
        Duration::from_secs(86_400 * self.account_remember_days as u64)
    }

    /// Requests within a chunked upload body may carry one encrypted record plus
    /// a little multipart framing.
    pub fn chunk_parser_limit(&self) -> i64 {
        self.upload_chunk_size_bytes + 1024 * 1024
    }

    /// Refuses to start with empty or placeholder peppers: they key every stored
    /// HMAC, and unlike the session secret there is no safe random fallback
    /// (existing hashes would stop matching on restart).
    pub fn validate(&self) -> Result<(), Vec<String>> {
        if self.allow_insecure_defaults {
            eprintln!(
                "FUSE_ALLOW_INSECURE_DEFAULTS is enabled: empty or placeholder peppers are accepted. Do not use this in production."
            );
            return Ok(());
        }

        const PLACEHOLDERS: [&str; 2] = ["change-me-to-a-long-random-secret", "changeme"];
        let mut problems = Vec::new();

        for (name, value) in [
            ("FUSE_TOKEN_PEPPER", &self.token_pepper),
            ("FUSE_ACCOUNT_PEPPER", &self.account_pepper),
        ] {
            let trimmed = value.trim();
            if trimmed.chars().count() < 16
                || PLACEHOLDERS.contains(&trimmed.to_ascii_lowercase().as_str())
            {
                problems.push(format!("{name} must be a random value of at least 16 characters"));
            }
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }
}

fn env_str(name: &str) -> Option<String> {
    match env::var(name) {
        Ok(value) => {
            let trimmed = value.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Err(_) => None,
    }
}

fn env_bool(name: &str) -> Option<bool> {
    env_str(name).and_then(|value| parse_bool_str(&value))
}

fn parse_int(raw: Option<&str>, fallback: i64) -> i64 {
    match raw {
        None => fallback,
        Some(value) => match value.trim().parse::<i64>() {
            Ok(parsed) if parsed >= 0 => parsed,
            _ => fallback,
        },
    }
}

pub fn parse_bool_str(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Express `trust proxy`. Accepts a hop count, true/false, or an IP/subnet/list.
fn parse_trust_proxy(raw: Option<&str>) -> TrustProxy {
    let Some(value) = raw else {
        return TrustProxy::None;
    };
    let normalized = value.trim();
    if normalized.is_empty() {
        return TrustProxy::None;
    }
    match normalized.to_ascii_lowercase().as_str() {
        "true" => return TrustProxy::Any,
        "false" => return TrustProxy::None,
        _ => {}
    }
    if let Ok(hops) = normalized.parse::<u32>() {
        return TrustProxy::Hop(hops);
    }
    TrustProxy::Named(
        normalized
            .split(',')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
    )
}

/// Removes backslash-before-slash artifacts and trailing slashes.
fn normalize_base_url(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '\\' && chars.get(index + 1) == Some(&'/') {
            index += 1;
            continue;
        }
        cleaned.push(chars[index]);
        index += 1;
    }
    cleaned.trim_end_matches('/').to_string()
}

/// `""` or `"/"` -> `""`; `"fuse"` or `"/fuse/"` -> `"/fuse"`.
fn normalize_base_path(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_path_normalization() {
        assert_eq!(normalize_base_path(None), "");
        assert_eq!(normalize_base_path(Some("/")), "");
        assert_eq!(normalize_base_path(Some("fuse")), "/fuse");
        assert_eq!(normalize_base_path(Some("/fuse/")), "/fuse");
    }

    #[test]
    fn base_url_cleaning() {
        assert_eq!(
            normalize_base_url("https://example.com/fuse/"),
            "https://example.com/fuse"
        );
        assert_eq!(
            normalize_base_url("https:\\/\\/example.com"),
            "https://example.com"
        );
    }

    #[test]
    fn monkey_patch_bool() {
        assert_eq!(parse_bool_str("YES"), Some(true));
        assert_eq!(parse_bool_str(" off "), Some(false));
        assert_eq!(parse_bool_str("maybe"), None);
    }
}

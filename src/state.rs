//! Shared application state.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::config::Config;
use crate::db::Db;
use crate::limits::{AttemptTracker, ConcurrencyGate, RateLimiter};

#[derive(Clone, Debug)]
pub struct ChunkSession {
    pub ip: String,
    /// The total declared at start. The budget counts it in full, so accounted
    /// bytes never fall short of what is actually on disk.
    pub bytes: i64,
    /// Chunk index -> accepted size. A re-sent chunk replaces its old size
    /// instead of counting twice, and the session can never exceed `bytes`.
    pub chunks: HashMap<i64, i64>,
}

impl ChunkSession {
    pub fn received(&self) -> i64 {
        self.chunks.values().sum()
    }
}

/// Result of accounting one chunk against its session.
#[derive(Debug, PartialEq, Eq)]
pub enum ChunkAccept {
    /// The in-memory session is gone; the caller rebuilds it from the directory.
    Missing,
    /// The request declared a different total than the session started with.
    Mismatch,
    /// The chunk would push the session past the total it declared at start.
    TooLarge,
    /// Accepted; `previous` is the size this index already held, if any.
    Accepted { previous: Option<i64> },
}

#[derive(Default)]
pub struct StorageState {
    /// Bytes reserved by uploads that are on disk but not yet inserted.
    pub reserved: i64,
    /// In-flight chunked uploads, so the budget also covers bytes that are on
    /// disk but not yet in the database.
    pub sessions: HashMap<String, ChunkSession>,
}

impl StorageState {
    /// Accounts a chunk before it is written, so two concurrent chunks of one
    /// session cannot both pass the size check and overshoot together.
    pub fn accept_chunk(&mut self, upload_id: &str, index: i64, size: i64, declared: i64) -> ChunkAccept {
        let Some(session) = self.sessions.get_mut(upload_id) else {
            return ChunkAccept::Missing;
        };
        if declared != session.bytes {
            return ChunkAccept::Mismatch;
        }

        let previous = session.chunks.insert(index, size);
        if session.received() > session.bytes {
            match previous {
                Some(size) => {
                    session.chunks.insert(index, size);
                }
                None => {
                    session.chunks.remove(&index);
                }
            }
            return ChunkAccept::TooLarge;
        }

        ChunkAccept::Accepted { previous }
    }

    /// Undoes `accept_chunk` when the chunk never reached the disk.
    pub fn release_chunk(&mut self, upload_id: &str, index: i64, previous: Option<i64>) {
        if let Some(session) = self.sessions.get_mut(upload_id) {
            match previous {
                Some(size) => {
                    session.chunks.insert(index, size);
                }
                None => {
                    session.chunks.remove(&index);
                }
            }
        }
    }
}

pub struct AppState {
    pub config: Config,
    pub db: Db,

    pub claim_attempts: AttemptTracker,
    pub password_attempts: AttemptTracker,
    pub login_attempts: AttemptTracker,

    pub limit_upload_start: RateLimiter,
    pub limit_upload_single: RateLimiter,
    pub limit_account_create: RateLimiter,

    pub storage: Mutex<StorageState>,
    /// Number of responses currently streaming a fuse's file.
    pub active_downloads: Mutex<HashMap<String, u32>>,

    pub argon2_gate: ConcurrencyGate,
    pub decoy_verify_hash: String,
}

impl AppState {
    pub fn new(config: Config, db: Db, decoy_verify_hash: String) -> Self {
        let claim_max = config.claim_max_attempts;
        let claim_window = config.claim_window;
        let claim_block = config.claim_block;
        let login_max = config.account_login_max_attempts;
        let login_window = config.account_login_window;
        let login_block = config.account_login_block;

        Self {
            claim_attempts: AttemptTracker::new(claim_max, claim_window, claim_block),
            password_attempts: AttemptTracker::new(
                config.password_max_attempts,
                claim_window,
                claim_block,
            ),
            login_attempts: AttemptTracker::new(login_max, login_window, login_block),

            limit_upload_start: RateLimiter::new(config.upload_max_requests, config.upload_window),
            limit_upload_single: RateLimiter::new(config.upload_max_requests, config.upload_window),
            limit_account_create: RateLimiter::new(
                config.account_create_max_attempts,
                config.account_create_window,
            ),

            storage: Mutex::new(StorageState::default()),
            active_downloads: Mutex::new(HashMap::new()),

            argon2_gate: ConcurrencyGate::new(
                config.account_login_max_concurrent,
                config.account_login_max_queue,
            ),

            db,
            config,
            decoy_verify_hash,
        }
    }

    /// Bytes in use: live fuse rows plus in-progress chunked uploads plus
    /// reservations. Lock order is always storage -> db.
    pub fn storage_usage(&self, exclude_upload_id: Option<&str>) -> i64 {
        let reserved = {
            let storage = self.storage.lock().unwrap();
            let mut total = storage.reserved;
            for (upload_id, session) in &storage.sessions {
                if Some(upload_id.as_str()) != exclude_upload_id {
                    total += session.bytes;
                }
            }
            total
        };
        self.db.live_size().unwrap_or(0) + reserved
    }

    pub fn prune_limiters(&self) {
        self.claim_attempts.prune();
        self.password_attempts.prune();
        self.login_attempts.prune();
        self.limit_upload_start.prune();
        self.limit_upload_single.prune();
        self.limit_account_create.prune();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(declared: i64) -> ChunkSession {
        ChunkSession {
            ip: "127.0.0.1".to_string(),
            bytes: declared,
            chunks: HashMap::new(),
        }
    }

    #[test]
    fn chunks_cannot_exceed_the_declared_total() {
        let mut storage = StorageState::default();
        storage.sessions.insert("id".to_string(), session(10));

        assert_eq!(
            storage.accept_chunk("id", 0, 4, 10),
            ChunkAccept::Accepted { previous: None }
        );
        assert_eq!(
            storage.accept_chunk("id", 1, 4, 10),
            ChunkAccept::Accepted { previous: None }
        );
        // Two more chunks would move 12 bytes against a 10-byte total.
        assert_eq!(storage.accept_chunk("id", 2, 4, 10), ChunkAccept::TooLarge);
        assert_eq!(storage.sessions["id"].received(), 8);
    }

    #[test]
    fn resending_a_chunk_does_not_double_count() {
        let mut storage = StorageState::default();
        storage.sessions.insert("id".to_string(), session(10));
        storage.accept_chunk("id", 0, 6, 10);

        assert_eq!(
            storage.accept_chunk("id", 0, 6, 10),
            ChunkAccept::Accepted { previous: Some(6) }
        );
        assert_eq!(storage.sessions["id"].received(), 6);
    }

    #[test]
    fn a_failed_write_stops_counting() {
        let mut storage = StorageState::default();
        storage.sessions.insert("id".to_string(), session(10));
        storage.accept_chunk("id", 0, 6, 10);

        storage.release_chunk("id", 0, None);
        assert_eq!(storage.sessions["id"].received(), 0);
        assert_eq!(
            storage.accept_chunk("id", 0, 10, 10),
            ChunkAccept::Accepted { previous: None }
        );
    }

    #[test]
    fn missing_and_mismatched_sessions_are_refused() {
        let mut storage = StorageState::default();
        assert_eq!(storage.accept_chunk("id", 0, 1, 10), ChunkAccept::Missing);

        storage.sessions.insert("id".to_string(), session(10));
        assert_eq!(storage.accept_chunk("id", 0, 1, 11), ChunkAccept::Mismatch);
    }
}

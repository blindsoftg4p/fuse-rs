//! In-memory abuse controls: sliding-window failure trackers, a request limiter
//! and the server-wide Argon2 concurrency gate.
//!
//! All maps are bounded; a spoofed proxy header can create a new key per request,
//! so the oldest entry is evicted once `MAX_TRACKED_KEYS` is reached and expired
//! entries are swept by the cleanup task.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::MAX_TRACKED_KEYS;

fn evict_oldest_if_full<K: Eq + std::hash::Hash + Clone>(map: &mut HashMap<K, impl Sized>, key: &K) {
    if map.contains_key(key) || map.len() < MAX_TRACKED_KEYS {
        return;
    }
    if let Some(oldest) = map.keys().next().cloned() {
        map.remove(&oldest);
    }
}

#[derive(Clone, Copy)]
struct AttemptEntry {
    count: u32,
    window_ends_at: Instant,
    blocked_until: Option<Instant>,
}

impl AttemptEntry {
    fn expired(&self, now: Instant) -> bool {
        match self.blocked_until {
            Some(until) => now >= until,
            None => now > self.window_ends_at,
        }
    }
}

pub struct AttemptTracker {
    state: Mutex<HashMap<String, AttemptEntry>>,
    max_attempts: u32,
    window: Duration,
    block: Duration,
}

impl AttemptTracker {
    pub fn new(max_attempts: u32, window: Duration, block: Duration) -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
            max_attempts,
            window,
            block,
        }
    }

    fn read(state: &mut HashMap<String, AttemptEntry>, key: &str, now: Instant) -> Option<AttemptEntry> {
        let entry = *state.get(key)?;
        if entry.expired(now) {
            state.remove(key);
            return None;
        }
        Some(entry)
    }

    pub fn is_blocked(&self, key: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        Self::read(&mut state, key, Instant::now())
            .map(|entry| entry.blocked_until.is_some())
            .unwrap_or(false)
    }

    pub fn register_failure(&self, key: &str) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let mut entry = Self::read(&mut state, key, now).unwrap_or(AttemptEntry {
            count: 0,
            window_ends_at: now + self.window,
            blocked_until: None,
        });
        entry.count += 1;
        if entry.count >= self.max_attempts {
            entry.blocked_until = Some(now + self.block);
        }
        evict_oldest_if_full(&mut state, &key.to_string());
        state.insert(key.to_string(), entry);
    }

    pub fn reset(&self, key: &str) {
        self.state.lock().unwrap().remove(key);
    }

    pub fn prune(&self) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        state.retain(|_, entry| !entry.expired(now));
    }
}

pub struct RateLimiter {
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    max_requests: u32,
    window: Duration,
}

impl RateLimiter {
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            hits: Mutex::new(HashMap::new()),
            max_requests,
            window,
        }
    }

    /// Registers a hit, or returns the number of seconds to wait before retrying.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();

        // Evict before taking the entry, so the map is not borrowed twice.
        if !hits.contains_key(key) && hits.len() >= MAX_TRACKED_KEYS {
            if let Some(oldest) = hits.keys().next().cloned() {
                hits.remove(&oldest);
            }
        }

        let entries = hits.entry(key.to_string()).or_default();

        while let Some(front) = entries.front() {
            if now.duration_since(*front) >= self.window {
                entries.pop_front();
            } else {
                break;
            }
        }

        if entries.len() >= self.max_requests as usize {
            let oldest = *entries.front().unwrap();
            let remaining = self.window.saturating_sub(now.duration_since(oldest));
            return Err(remaining.as_secs().max(1));
        }

        entries.push_back(now);
        Ok(())
    }

    pub fn prune(&self) {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();
        hits.retain(|_, entries| {
            while let Some(front) = entries.front() {
                if now.duration_since(*front) >= self.window {
                    entries.pop_front();
                } else {
                    break;
                }
            }
            !entries.is_empty()
        });
    }
}

/// Caps concurrent account-number Argon2 work server-wide. Being independent of
/// source IP, this is the real brute-force ceiling: rotating VPNs cannot raise
/// the total guess rate past what one server can hash.
pub struct ConcurrencyGate {
    permits: std::sync::Arc<Semaphore>,
    max_queue: usize,
    waiting: Mutex<usize>,
}

impl ConcurrencyGate {
    pub fn new(max_active: usize, max_queue: usize) -> Self {
        Self {
            permits: std::sync::Arc::new(Semaphore::new(max_active)),
            max_queue,
            waiting: Mutex::new(0),
        }
    }

    fn semaphore(&self) -> std::sync::Arc<Semaphore> {
        std::sync::Arc::clone(&self.permits)
    }

    /// Returns `None` when the pool and its queue are both full (caller answers 503).
    pub async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        let semaphore = self.semaphore();
        if let Ok(permit) = semaphore.clone().try_acquire_owned() {
            return Some(permit);
        }

        {
            let mut waiting = self.waiting.lock().unwrap();
            if *waiting >= self.max_queue {
                return None;
            }
            *waiting += 1;
        }

        // Decrement the waiter count even if this future is dropped while queued.
        struct WaitingGuard<'a>(&'a Mutex<usize>);
        impl Drop for WaitingGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut waiting) = self.0.lock() {
                    *waiting = waiting.saturating_sub(1);
                }
            }
        }
        let _guard = WaitingGuard(&self.waiting);

        semaphore.acquire_owned().await.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_blocks_after_threshold() {
        let tracker = AttemptTracker::new(
            2,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        assert!(!tracker.is_blocked("k"));
        tracker.register_failure("k");
        assert!(!tracker.is_blocked("k"));
        tracker.register_failure("k");
        assert!(tracker.is_blocked("k"));
        tracker.reset("k");
        assert!(!tracker.is_blocked("k"));
    }

    #[test]
    fn rate_limiter_counts_within_window() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check("ip").is_ok());
        assert!(limiter.check("ip").is_ok());
        let retry = limiter.check("ip").unwrap_err();
        assert!(retry >= 1);
        assert!(limiter.check("other").is_ok());
    }

    #[tokio::test]
    async fn gate_sheds_when_queue_full() {
        let gate = ConcurrencyGate::new(1, 0);
        let permit = gate.acquire().await.expect("first permit");
        assert!(gate.acquire().await.is_none());
        drop(permit);
        assert!(gate.acquire().await.is_some());
    }
}

//! SQLite access.
//!
//! The schema is byte-for-byte the one `db.js` creates, including the incremental
//! `ALTER TABLE` migrations, so the Rust binary can open an existing `fuse.db`
//! and both implementations can run against the same file.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{params, Connection, OptionalExtension, Row};

/// Mirrors the `fuses` table. A few columns are carried for schema fidelity even
/// where the Rust routes do not consume them yet.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct FuseRow {
    pub id: String,
    pub original_name: String,
    pub file_path: String,
    pub size: i64,
    pub password_hash: Option<String>,
    pub max_downloads: Option<i64>,
    pub download_count: i64,
    pub expires_at: Option<String>,
    /// Whether `expires_at` is past or cannot be parsed at all. SQLite computes
    /// it in `FUSE_COLUMNS`; it is not a stored column.
    pub expired: i64,
    pub created_at: String,
    pub blown: i64,
    pub owner_token_hash: Option<String>,
    pub claim_code_hash: Option<String>,
    pub claim_required: i64,
    pub claimed: i64,
    pub claimed_at: Option<String>,
    pub account_id: Option<String>,
    pub vault_blob: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct AccountRow {
    pub id: String,
    pub lookup_hash: String,
    pub verify_hash: String,
    pub created_at: String,
}

pub struct NewFuse<'a> {
    pub id: &'a str,
    pub original_name: &'a str,
    pub file_path: &'a str,
    pub size: i64,
    pub password_hash: Option<&'a str>,
    pub max_downloads: Option<i64>,
    pub expires_at: Option<&'a str>,
    pub owner_token_hash: &'a str,
    pub claim_code_hash: Option<&'a str>,
    pub claim_required: bool,
    pub claimed: bool,
}

pub enum InsertAccount {
    Created,
    Duplicate,
}

fn map_fuse(row: &Row<'_>) -> rusqlite::Result<FuseRow> {
    Ok(FuseRow {
        id: row.get("id")?,
        original_name: row.get("original_name")?,
        file_path: row.get("file_path")?,
        size: row.get("size")?,
        password_hash: row.get("password_hash")?,
        max_downloads: row.get("max_downloads")?,
        download_count: row.get("download_count")?,
        expires_at: row.get("expires_at")?,
        expired: row.get("expired")?,
        created_at: row.get("created_at")?,
        blown: row.get("blown")?,
        owner_token_hash: row.get("owner_token_hash")?,
        claim_code_hash: row.get("claim_code_hash")?,
        claim_required: row.get("claim_required")?,
        claimed: row.get("claimed")?,
        claimed_at: row.get("claimed_at")?,
        account_id: row.get("account_id")?,
        vault_blob: row.get("vault_blob")?,
    })
}

fn map_account(row: &Row<'_>) -> rusqlite::Result<AccountRow> {
    Ok(AccountRow {
        id: row.get("id")?,
        lookup_hash: row.get("lookup_hash")?,
        verify_hash: row.get("verify_hash")?,
        created_at: row.get("created_at")?,
    })
}

/// `expired` is computed in SQL, not parsed in Rust: SQLite accepts every
/// datetime format the Node server may have written, and a value it cannot parse
/// counts as expired. Treating an unreadable value as "no expiry" would turn a
/// damaged or tampered row into a link that never dies.
const FUSE_COLUMNS: &str = "\
    id, original_name, file_path, size, password_hash, max_downloads, download_count,
    expires_at, created_at, blown, owner_token_hash, claim_code_hash, claim_required,
    claimed, claimed_at, account_id, vault_blob,
    (CASE
        WHEN expires_at IS NULL THEN 0
        WHEN datetime(expires_at) IS NULL THEN 1
        WHEN datetime(expires_at) <= datetime('now') THEN 1
        ELSE 0
     END) AS expired";

pub struct Db {
    connection: Mutex<Connection>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;

        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS fuses (
                id            TEXT PRIMARY KEY,
                original_name TEXT NOT NULL,
                file_path     TEXT NOT NULL,
                size          INTEGER NOT NULL,
                password_hash TEXT,
                max_downloads INTEGER,
                download_count INTEGER NOT NULL DEFAULT 0,
                expires_at    TEXT,
                created_at    TEXT NOT NULL DEFAULT (datetime('now')),
                blown         INTEGER NOT NULL DEFAULT 0,
                owner_token_hash TEXT,
                claim_code_hash TEXT,
                claim_required INTEGER NOT NULL DEFAULT 1,
                claimed       INTEGER NOT NULL DEFAULT 0,
                claimed_at    TEXT
            );",
        )?;

        for (column, definition) in [
            ("owner_token_hash", "owner_token_hash TEXT"),
            ("claim_code_hash", "claim_code_hash TEXT"),
            ("claim_required", "claim_required INTEGER NOT NULL DEFAULT 1"),
            ("claimed", "claimed INTEGER NOT NULL DEFAULT 0"),
            ("claimed_at", "claimed_at TEXT"),
            ("account_id", "account_id TEXT"),
            ("vault_blob", "vault_blob TEXT"),
        ] {
            Self::ensure_column(&connection, column, definition)?;
        }

        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS accounts (
                id          TEXT PRIMARY KEY,
                lookup_hash TEXT NOT NULL UNIQUE,
                verify_hash TEXT NOT NULL,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE INDEX IF NOT EXISTS idx_fuses_account ON fuses(account_id);",
        )?;

        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn ensure_column(
        connection: &Connection,
        column: &str,
        definition: &str,
    ) -> Result<(), rusqlite::Error> {
        let mut statement = connection.prepare("PRAGMA table_info(fuses)")?;
        let names: Vec<String> = statement
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<_, _>>()?;
        if !names.iter().any(|name| name == column) {
            connection.execute_batch(&format!("ALTER TABLE fuses ADD COLUMN {definition}"))?;
        }
        Ok(())
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn insert_fuse(&self, fuse: &NewFuse<'_>) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "INSERT INTO fuses (
                id, original_name, file_path, size, password_hash, max_downloads,
                expires_at, owner_token_hash, claim_code_hash, claim_required, claimed
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                fuse.id,
                fuse.original_name,
                fuse.file_path,
                fuse.size,
                fuse.password_hash,
                fuse.max_downloads,
                fuse.expires_at,
                fuse.owner_token_hash,
                fuse.claim_code_hash,
                fuse.claim_required as i64,
                fuse.claimed as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<FuseRow>, rusqlite::Error> {
        self.lock()
            .query_row(
                &format!("SELECT {FUSE_COLUMNS} FROM fuses WHERE id = ?1"),
                params![id],
                map_fuse,
            )
            .optional()
    }

    /// Atomically claims a download slot. Returns `true` only when the fuse is
    /// live, unexpired and below its limit, so concurrent downloads cannot
    /// overshoot `max_downloads`.
    pub fn reserve_download_slot(&self, id: &str) -> Result<bool, rusqlite::Error> {
        let changed = self.lock().execute(
            "UPDATE fuses
             SET download_count = download_count + 1
             WHERE id = ?1
               AND blown = 0
               AND (
                 expires_at IS NULL
                 OR (
                   datetime(expires_at) IS NOT NULL
                   AND datetime(expires_at) > datetime('now')
                 )
               )
               AND (max_downloads IS NULL OR download_count < max_downloads)",
            params![id],
        )?;
        Ok(changed == 1)
    }

    /// Bytes currently retained for live fuses.
    pub fn live_size(&self) -> Result<i64, rusqlite::Error> {
        self.lock().query_row(
            "SELECT COALESCE(SUM(size), 0) AS total FROM fuses WHERE blown = 0",
            [],
            |row| row.get(0),
        )
    }

    pub fn blow_fuse(&self, id: &str) -> Result<(), rusqlite::Error> {
        self.lock()
            .execute("UPDATE fuses SET blown = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn mark_claimed(&self, id: &str) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "UPDATE fuses
             SET claimed = 1, claimed_at = datetime('now'), claim_code_hash = NULL
             WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn get_expired(&self) -> Result<Vec<FuseRow>, rusqlite::Error> {
        let connection = self.lock();
        let mut statement = connection.prepare(&format!(
            "SELECT {FUSE_COLUMNS} FROM fuses
             WHERE blown = 0
               AND (
                 (
                   expires_at IS NOT NULL
                   AND (
                     datetime(expires_at) IS NULL
                     OR datetime(expires_at) <= datetime('now')
                   )
                 )
                 OR (max_downloads IS NOT NULL AND download_count >= max_downloads)
               )"
        ))?;
        let rows = statement.query_map([], map_fuse)?;
        rows.collect()
    }

    pub fn insert_account(
        &self,
        id: &str,
        lookup_hash: &str,
        verify_hash: &str,
    ) -> Result<InsertAccount, rusqlite::Error> {
        match self.lock().execute(
            "INSERT INTO accounts (id, lookup_hash, verify_hash) VALUES (?1, ?2, ?3)",
            params![id, lookup_hash, verify_hash],
        ) {
            Ok(_) => Ok(InsertAccount::Created),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Ok(InsertAccount::Duplicate)
            }
            Err(err) => Err(err),
        }
    }

    pub fn get_account_by_lookup(&self, lookup_hash: &str) -> Result<Option<AccountRow>, rusqlite::Error> {
        self.lock()
            .query_row(
                "SELECT id, lookup_hash, verify_hash, created_at FROM accounts WHERE lookup_hash = ?1",
                params![lookup_hash],
                map_account,
            )
            .optional()
    }

    pub fn get_account_by_id(&self, id: &str) -> Result<Option<AccountRow>, rusqlite::Error> {
        self.lock()
            .query_row(
                "SELECT id, lookup_hash, verify_hash, created_at FROM accounts WHERE id = ?1",
                params![id],
                map_account,
            )
            .optional()
    }

    pub fn delete_account(&self, id: &str) -> Result<(), rusqlite::Error> {
        self.lock()
            .execute("DELETE FROM accounts WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn set_fuse_account(&self, account_id: &str, fuse_id: &str) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "UPDATE fuses SET account_id = ?1 WHERE id = ?2",
            params![account_id, fuse_id],
        )?;
        Ok(())
    }

    pub fn set_fuse_vault(
        &self,
        blob: &str,
        fuse_id: &str,
        account_id: &str,
    ) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "UPDATE fuses SET vault_blob = ?1 WHERE id = ?2 AND account_id = ?3",
            params![blob, fuse_id, account_id],
        )?;
        Ok(())
    }

    pub fn active_fuses_by_account(&self, account_id: &str) -> Result<Vec<FuseRow>, rusqlite::Error> {
        let connection = self.lock();
        let mut statement = connection.prepare(&format!(
            "SELECT {FUSE_COLUMNS} FROM fuses
             WHERE account_id = ?1 AND blown = 0
             ORDER BY created_at DESC"
        ))?;
        let rows = statement.query_map(params![account_id], map_fuse)?;
        rows.collect()
    }

    pub fn fuses_by_account(&self, account_id: &str) -> Result<Vec<FuseRow>, rusqlite::Error> {
        let connection = self.lock();
        let mut statement =
            connection.prepare(&format!("SELECT {FUSE_COLUMNS} FROM fuses WHERE account_id = ?1"))?;
        let rows = statement.query_map(params![account_id], map_fuse)?;
        rows.collect()
    }

    pub fn fuse_by_id_and_account(
        &self,
        id: &str,
        account_id: &str,
    ) -> Result<Option<FuseRow>, rusqlite::Error> {
        self.lock()
            .query_row(
                &format!("SELECT {FUSE_COLUMNS} FROM fuses WHERE id = ?1 AND account_id = ?2"),
                params![id, account_id],
                map_fuse,
            )
            .optional()
    }

    pub fn delete_fuses_by_account(&self, account_id: &str) -> Result<usize, rusqlite::Error> {
        self.lock()
            .execute("DELETE FROM fuses WHERE account_id = ?1", params![account_id])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_temp_db() -> (Db, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "fuse-test-{}.db",
            crate::security::nanoid(12)
        ));
        (Db::open(&path).unwrap(), path)
    }

    fn insert(db: &Db, id: &str, expires_at: Option<&str>) {
        db.insert_fuse(&NewFuse {
            id,
            original_name: "file.bin",
            file_path: "",
            size: 1,
            password_hash: None,
            max_downloads: None,
            expires_at,
            owner_token_hash: "owner-hash",
            claim_code_hash: None,
            claim_required: false,
            claimed: true,
        })
        .unwrap();
    }

    #[test]
    fn an_unreadable_expiry_counts_as_expired() {
        let (db, path) = open_temp_db();

        insert(&db, "future", Some("2999-01-01 00:00:00"));
        insert(&db, "past", Some("2000-01-01 00:00:00"));
        insert(&db, "garbage", Some("not a date"));
        insert(&db, "missing", None);

        assert_eq!(db.get_by_id("future").unwrap().unwrap().expired, 0);
        assert_eq!(db.get_by_id("past").unwrap().unwrap().expired, 1);
        assert_eq!(db.get_by_id("garbage").unwrap().unwrap().expired, 1);
        assert_eq!(db.get_by_id("missing").unwrap().unwrap().expired, 0);

        assert!(db.reserve_download_slot("future").unwrap());
        assert!(!db.reserve_download_slot("past").unwrap());
        assert!(!db.reserve_download_slot("garbage").unwrap());
        assert!(db.reserve_download_slot("missing").unwrap());

        let mut expired: Vec<String> = db
            .get_expired()
            .unwrap()
            .into_iter()
            .map(|fuse| fuse.id)
            .collect();
        expired.sort();
        assert_eq!(expired, vec!["garbage".to_string(), "past".to_string()]);

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}


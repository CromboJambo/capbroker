//! Pre-grant + cycle store (D9): capbroker-owned authorization state for the
//! approval-resolution flow.
//!
//! ## Why a separate store from guard.db
//!
//! Detection ≠ authorization, taken literally: mirror-guard's guard.db holds
//! the detection/review record (`action_requests`, `pending_queue`); this
//! store holds capbroker's authorization decisions (pre-grants) and the
//! recursion bookkeeping (cycle counts). D1 rule 2 forbids extending the
//! canonical guard with capbroker-required features without provenance — a
//! separate file keeps the boundary structural instead of contractual.
//!
//! ## The re-declare model (D9)
//!
//! 1. A review-tier declare pends in the canonical concierge queue.
//! 2. An operator resolves it (`capbroker-resolve`): the anchor row
//!    transitions to `trust-approved`, a pre-grant is written here, the queue
//!    entry is removed (queue management — the durable record is
//!    `action_requests` + capbroker's ledger).
//! 3. The agent re-declares; the declare path consults [`GrantStore::active_grant`]
//!    and runs the canonical gate at the annealed layer with the grant
//!    reference in the provenance payload — auto-proceeding within
//!    [`GRANT_WINDOW_SECS`].
//!
//! ## Recursion marking, not effort reproduction (D9)
//!
//! Repeated declares of an op+scope without a grant increment
//! [`op_cycles`](#cycle-counting) instead of creating duplicate review work:
//! the dedup check in `gate.rs` references the live queue entry, and expired
//! entries (> [`PENDING_TTL_SECS`]) are superseded on re-declare. The cycle
//! count is an auditable pattern signal — an op that cycles repeatedly without
//! resolution is either a stuck agent or a persistent need; reviewers see the
//! count, not N copies of the same request.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{params, Connection};
use uuid::Uuid;

use crate::error::CapbrokerError;

/// Pending-queue review horizon (D9): entries older than this are expired —
/// dedup ignores them, `capbroker-resolve` refuses them, and a re-declare
/// supersedes (removes) them. Lazy check at declare/resolve time; no cron.
///
/// Provenance: set_at 2026-12-30, reason "user decision: pending expire after
/// 28 days; mark recursion and count cycles rather than reproduce effort",
/// source "capbroker D9 (specs/CAPBROKER_SPEC.md §3)".
pub const PENDING_TTL_SECS: i64 = 28 * 24 * 3600;

/// Pre-grant validity window, measured from grant time (D9). Same horizon as
/// the review queue today; a separate constant so the two can diverge later
/// with their own provenance entries (AGENTS.md adjustable-baselines rule).
///
/// Provenance: as [`PENDING_TTL_SECS`].
pub const GRANT_WINDOW_SECS: i64 = 28 * 24 * 3600;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS pre_grants (
    id TEXT PRIMARY KEY,
    op_name TEXT NOT NULL,
    scope_binding TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    resolved_queue_id TEXT,
    resolved_action_id TEXT,
    cycles_at_grant INTEGER NOT NULL DEFAULT 0,
    note TEXT
);
CREATE INDEX IF NOT EXISTS idx_grants_lookup
    ON pre_grants(op_name, scope_binding, expires_at);

CREATE TABLE IF NOT EXISTS op_cycles (
    op_name TEXT NOT NULL,
    scope_binding TEXT NOT NULL,
    cycle_count INTEGER NOT NULL DEFAULT 0,
    first_declared_at INTEGER NOT NULL,
    last_declared_at INTEGER NOT NULL,
    PRIMARY KEY (op_name, scope_binding)
);
"#;

/// An active pre-grant: human review approved this exact op+scope until
/// `expires_at`. Grants are reusable within the window (that is the point of
/// pre-authorization); capabilities issued from them remain one-shot per D-rule 5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantInfo {
    pub id: String,
    pub granted_at: i64,
    pub expires_at: i64,
    /// How many declare cycles preceded the grant — pattern signal for review.
    pub cycles_at_grant: u32,
}

/// Capbroker-owned SQLite store for pre-grants + cycle counts. One connection
/// behind a mutex (declare volume is human-review scale); `busy_timeout` keeps
/// concurrent operators/daemons queueing briefly instead of failing on locks.
pub struct GrantStore {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl GrantStore {
    /// Open (creating if absent) the grant store at `path`. Fail-closed at
    /// startup like the guard db (§5.3 discipline): a broker that cannot reach
    /// its authorization state refuses to start rather than serving
    /// fail-closed-by-accident.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CapbrokerError> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open(&path)
            .map_err(|e| CapbrokerError::Internal(format!("grants db open failed: {e}")))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| CapbrokerError::Internal(format!("grants db busy_timeout: {e}")))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| CapbrokerError::Internal(format!("grants db schema: {e}")))?;
        // Owner-only hygiene: grants reveal which op+scopes a human approved.
        // Best-effort — the default state dir is 0700.
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(error = %e, "could not tighten grants.db permissions");
        }
        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CapbrokerError> {
        self.conn.lock().map_err(|_| {
            CapbrokerError::Internal(
                "grants db mutex poisoned — broker in inconsistent state, restart required".into(),
            )
        })
    }

    /// The newest active (unexpired) grant for this exact op+scope, if any.
    /// Expired rows remain as history; the lookup simply stops matching them.
    pub fn active_grant(
        &self,
        op_name: &str,
        scope_binding: &str,
        now: i64,
    ) -> Result<Option<GrantInfo>, CapbrokerError> {
        let conn = self.lock()?;
        match conn.query_row(
            "SELECT id, granted_at, expires_at, cycles_at_grant FROM pre_grants
             WHERE op_name = ?1 AND scope_binding = ?2 AND expires_at > ?3
             ORDER BY granted_at DESC LIMIT 1",
            params![op_name, scope_binding, now],
            |row| {
                Ok(GrantInfo {
                    id: row.get(0)?,
                    granted_at: row.get(1)?,
                    expires_at: row.get(2)?,
                    cycles_at_grant: row.get(3)?,
                })
            },
        ) {
            Ok(g) => Ok(Some(g)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(CapbrokerError::Internal(format!(
                "grant lookup failed: {e}"
            ))),
        }
    }

    /// Record one declare cycle for this op+scope (D9 recursion marking).
    /// Returns the new total — the wire-facing "cycle N" signal. Called only
    /// for declares that did NOT hit a grant; granted declares proceed and
    /// are not cycles.
    pub fn record_cycle(
        &self,
        op_name: &str,
        scope_binding: &str,
        now: i64,
    ) -> Result<u32, CapbrokerError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO op_cycles (op_name, scope_binding, cycle_count, first_declared_at, last_declared_at)
             VALUES (?1, ?2, 1, ?3, ?3)
             ON CONFLICT(op_name, scope_binding) DO UPDATE SET
               cycle_count = cycle_count + 1,
               last_declared_at = excluded.last_declared_at",
            params![op_name, scope_binding, now],
        )
        .map_err(|e| CapbrokerError::Internal(format!("cycle record failed: {e}")))?;
        conn.query_row(
            "SELECT cycle_count FROM op_cycles WHERE op_name = ?1 AND scope_binding = ?2",
            params![op_name, scope_binding],
            |row| row.get::<_, i64>(0),
        )
        .map(|c| c as u32)
        .map_err(|e| CapbrokerError::Internal(format!("cycle read failed: {e}")))
    }

    /// Total cycles recorded for this op+scope (0 if never declared).
    pub fn cycles(&self, op_name: &str, scope_binding: &str) -> Result<u32, CapbrokerError> {
        let conn = self.lock()?;
        match conn.query_row(
            "SELECT cycle_count FROM op_cycles WHERE op_name = ?1 AND scope_binding = ?2",
            params![op_name, scope_binding],
            |row| row.get::<_, i64>(0),
        ) {
            Ok(c) => Ok(c as u32),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(0),
            Err(e) => Err(CapbrokerError::Internal(format!("cycle read failed: {e}"))),
        }
    }

    /// Write a pre-grant produced by operator resolution (D9). `queue_id` /
    /// `action_id` are provenance references — which canonical records this
    /// grant resolves. Returns the stored grant (with cycles_at_grant read at
    /// grant time, for the review signal).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_grant(
        &self,
        op_name: &str,
        scope_binding: &str,
        now: i64,
        queue_id: Option<&str>,
        action_id: Option<&str>,
        note: Option<&str>,
    ) -> Result<GrantInfo, CapbrokerError> {
        let conn = self.lock()?;
        let cycles: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(cycle_count), 0) FROM op_cycles
                 WHERE op_name = ?1 AND scope_binding = ?2",
                params![op_name, scope_binding],
                |row| row.get(0),
            )
            .unwrap_or(0);
        let id = Uuid::new_v4().to_string();
        let expires_at = now + GRANT_WINDOW_SECS;
        conn.execute(
            "INSERT INTO pre_grants
                (id, op_name, scope_binding, granted_at, expires_at,
                 resolved_queue_id, resolved_action_id, cycles_at_grant, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                op_name,
                scope_binding,
                now,
                expires_at,
                queue_id,
                action_id,
                cycles,
                note,
            ],
        )
        .map_err(|e| CapbrokerError::Internal(format!("grant insert failed: {e}")))?;
        Ok(GrantInfo {
            id,
            granted_at: now,
            expires_at,
            cycles_at_grant: cycles as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir) -> GrantStore {
        GrantStore::open(dir.path().join("grants.db")).unwrap()
    }

    #[test]
    fn test_open_creates_tables_and_tightens_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.db");
        let gs = GrantStore::open(&path).unwrap();
        assert!(path.exists());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o600, 0o600, "grants.db must be owner-only");
        // Idempotent open (restart path).
        drop(gs);
        assert!(GrantStore::open(&path).is_ok());
    }

    #[test]
    fn test_active_grant_hit_miss_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let gs = store(&dir);
        let now = 1_000_000;

        assert!(gs
            .active_grant("db_query", "g:t:10", now)
            .unwrap()
            .is_none());

        gs.insert_grant("db_query", "g:t:10", now, Some("q-1"), Some("a-1"), None)
            .unwrap();

        // Within window → hit.
        let g = gs
            .active_grant("db_query", "g:t:10", now + 1)
            .unwrap()
            .unwrap();
        assert_eq!(g.granted_at, now);
        assert_eq!(g.expires_at, now + GRANT_WINDOW_SECS);

        // Exact expiry instant → miss (expires_at > now is strict).
        assert!(gs
            .active_grant("db_query", "g:t:10", now + GRANT_WINDOW_SECS)
            .unwrap()
            .is_none());

        // Different scope or op → miss (grants bind the narrowest scope).
        assert!(gs
            .active_grant("db_query", "g:t:11", now)
            .unwrap()
            .is_none());
        assert!(gs
            .active_grant("vault_prove", "g:t:10", now)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_record_cycle_increments_per_op_scope() {
        let dir = tempfile::tempdir().unwrap();
        let gs = store(&dir);
        assert_eq!(gs.cycles("db_query", "g:t:10").unwrap(), 0);
        assert_eq!(gs.record_cycle("db_query", "g:t:10", 100).unwrap(), 1);
        assert_eq!(gs.record_cycle("db_query", "g:t:10", 200).unwrap(), 2);
        assert_eq!(gs.record_cycle("db_query", "g:t:10", 300).unwrap(), 3);
        // Independent op+scope keys.
        assert_eq!(gs.record_cycle("db_query", "g:t:11", 300).unwrap(), 1);
        assert_eq!(gs.record_cycle("vault_prove", "secret", 300).unwrap(), 1);
    }

    #[test]
    fn test_insert_grant_records_cycles_at_grant_and_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let gs = store(&dir);
        gs.record_cycle("db_query", "g:t:10", 100).unwrap();
        gs.record_cycle("db_query", "g:t:10", 200).unwrap();

        let g = gs
            .insert_grant(
                "db_query",
                "g:t:10",
                300,
                Some("q-42"),
                Some("a-99"),
                Some("operator note"),
            )
            .unwrap();
        assert_eq!(g.cycles_at_grant, 2, "grant carries the review signal");

        // Provenance refs are queryable (audit: which records did this resolve?).
        let conn = gs.lock().unwrap();
        let (qid, aid, note): (String, String, String) = conn
            .query_row(
                "SELECT resolved_queue_id, resolved_action_id, note FROM pre_grants WHERE id = ?1",
                params![g.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(qid, "q-42");
        assert_eq!(aid, "a-99");
        assert_eq!(note, "operator note");
    }

    #[test]
    fn test_newest_grant_wins() {
        let dir = tempfile::tempdir().unwrap();
        let gs = store(&dir);
        gs.insert_grant("db_query", "g:t:10", 100, None, None, Some("first"))
            .unwrap();
        let second = gs
            .insert_grant("db_query", "g:t:10", 200, None, None, Some("second"))
            .unwrap();
        let active = gs.active_grant("db_query", "g:t:10", 250).unwrap().unwrap();
        assert_eq!(active.id, second.id);
    }
}

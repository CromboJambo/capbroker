//! P3 preference projection (D11): read mirror-guard's action history for an
//! op+scope and surface it as **assumptions-with-doubt** — provenance-anchored
//! entries with explicit staleness and limits, never verdict modulation.
//!
//! Boundary (D11): the projection rides the declare's provenance payload and
//! the reviewer-facing wire reason. It does NOT touch trust_layer or
//! confidence — detection ≠ authorization: machine-observed *** is
//! detection, and the D9 human re-declare remains the only elevation path for
//! review-tier ops. Mirror-guard stays canonical (D1): this module reads its
//! tables read-only; the gate verdict still comes from `ExecutionGate`.

use serde_json::{json, Value};

/// Outcome history for one `(op_name, scope_binding)` pair, projected
/// read-only from guard.db (`action_requests ⋈ action_outcomes`, keyed by
/// the payload capbroker writes at anchor time).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutcomeHistory {
    pub successes: u32,
    pub failures: u32,
    /// unixepoch of the most recent outcome; `None` when no outcomes exist.
    pub last_outcome_at: Option<i64>,
    /// Whether the most recent outcome was a success (meaningless when
    /// `last_outcome_at` is None).
    pub last_success: bool,
}

impl OutcomeHistory {
    pub fn is_empty(&self) -> bool {
        self.successes == 0 && self.failures == 0
    }

    /// Doubt-laden summary for reviewers and the provenance payload. States
    /// what the projection might miss and how stale it can be (AGENTS.md:
    /// every abstraction carries its own doubt) — not just the counts.
    pub fn doubt_note(&self, now: i64) -> String {
        if self.is_empty() {
            return String::new();
        }
        let age = self
            .last_outcome_at
            .map(|t| format_age(now.saturating_sub(t)))
            .unwrap_or_else(|| "unknown".into());
        format!(
            "projected history for this op+scope: {} outcome(s) recorded \
             ({} succeeded, {} failed), most recent {age} ago — assumption with \
             doubt, not authorization: reflects first outcome per declare only \
             (retries surface as cycles), decays without reinforcement, and may \
             be stale if conditions changed (D11)",
            self.successes + self.failures,
            self.successes,
            self.failures,
        )
    }

    /// Payload block embedded in the provenance anchor when history exists.
    /// The note carries the D11 boundary into the durable record itself: a
    /// future reader of guard.db sees that this block informed review and
    /// never decided it.
    pub fn payload_block(&self) -> Value {
        json!({
            "successes": self.successes,
            "failures": self.failures,
            "last_outcome_at": self.last_outcome_at,
            "last_success": self.last_success,
            "note": "projected assumption with doubt (D11); informational only — \
                     never modulates the verdict",
        })
    }
}

/// Human-readable age for the doubt note: coarse by design — reviewers need
/// staleness direction, not precision.
fn format_age(secs: i64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Read-only projection query against guard.db. `json_extract` reads the
/// payload capbroker writes at anchor time (`{"op": ..., "scope": ...}`);
/// ordering by `(created_at DESC, rowid DESC)` makes ties deterministic
/// (rowid = insertion order). No verdict authority — mirror-guard remains
/// canonical (D1); this reads detection history, nothing more.
pub fn project(
    conn: &rusqlite::Connection,
    op_name: &str,
    scope: &str,
) -> Result<OutcomeHistory, crate::error::CapbrokerError> {
    let mut stmt = conn
        .prepare(
            "SELECT o.success, o.created_at
             FROM action_requests r
             JOIN action_outcomes o ON o.action_id = r.id
             WHERE json_extract(r.payload, '$.op') = ?1
               AND json_extract(r.payload, '$.scope') = ?2
             ORDER BY o.created_at DESC, o.rowid DESC",
        )
        .map_err(|e| {
            crate::error::CapbrokerError::Internal(format!("projection query failed: {e}"))
        })?;
    let rows = stmt
        .query_map(rusqlite::params![op_name, scope], |row| {
            // SQLite stores BOOLEAN as INTEGER 0/1; read it as such.
            Ok((row.get::<_, i64>(0)? != 0, row.get::<_, i64>(1)?))
        })
        .map_err(|e| {
            crate::error::CapbrokerError::Internal(format!("projection query failed: {e}"))
        })?;

    let mut history = OutcomeHistory::default();
    for (i, row) in rows.enumerate() {
        let (success, created_at) = row.map_err(|e| {
            crate::error::CapbrokerError::Internal(format!("projection row failed: {e}"))
        })?;
        if success {
            history.successes += 1;
        } else {
            history.failures += 1;
        }
        // Rows arrive newest-first; the first row is the most recent outcome.
        if i == 0 {
            history.last_outcome_at = Some(created_at);
            history.last_success = success;
        }
    }
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_history_has_no_note_or_block_meaning() {
        let h = OutcomeHistory::default();
        assert!(h.is_empty());
        assert_eq!(h.doubt_note(1000), "");
        // The payload block still serializes (callers gate on is_empty).
        assert!(h.payload_block().is_object());
    }

    #[test]
    fn test_doubt_note_carries_counts_age_and_limits() {
        let h = OutcomeHistory {
            successes: 3,
            failures: 1,
            last_outcome_at: Some(1000),
            last_success: true,
        };
        let note = h.doubt_note(1000 + 7200); // 2h later
        assert!(note.contains("4 outcome(s)"), "{note}");
        assert!(note.contains("3 succeeded, 1 failed"), "{note}");
        assert!(note.contains("most recent 2h ago"), "{note}");
        // The doubt dimensions: limits + staleness + authorization boundary.
        assert!(
            note.contains("assumption with doubt, not authorization"),
            "{note}"
        );
        assert!(note.contains("decays without reinforcement"), "{note}");
        assert!(note.contains("may be stale"), "{note}");
    }

    #[test]
    fn test_format_age_boundaries() {
        assert_eq!(format_age(59), "59s");
        assert_eq!(format_age(60), "1m");
        assert_eq!(format_age(3599), "59m");
        assert_eq!(format_age(3600), "1h");
        assert_eq!(format_age(86_399), "23h");
        assert_eq!(format_age(86_400), "1d");
        assert_eq!(format_age(172_800), "2d");
    }

    #[test]
    fn test_project_reads_outcomes_via_payload_json() {
        // Seed a guard.db-shaped database: anchors carry the payload capbroker
        // writes at declare time; outcomes attach by action_id (UNIQUE).
        let dir = tempfile::tempdir().unwrap();
        let db = mirror_guard::GuardDb::open(dir.path().join("guard.db")).unwrap();
        {
            let conn = db.conn();
            for (id, op, scope, success) in [
                ("a1", "db_query", "groceries:items:10", 1),
                ("a2", "db_query", "groceries:items:10", 1),
                ("a3", "db_query", "groceries:items:10", 0),
                ("a4", "db_query", "groceries:items:20", 1), // different scope
                ("a5", "app_fill", "github:password:x", 1),  // different op
            ] {
                conn.execute(
                    "INSERT INTO action_requests (id, source_event_id, action_type, payload, \
                     trust_layer, confidence, status, requested_at)
                     VALUES (?1, ?2, ?3, ?4, 2, 0.65, 'executed', unixepoch())",
                    rusqlite::params![
                        id,
                        format!("src-{id}"),
                        op,
                        json!({"op": op, "scope": scope}).to_string()
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO action_outcomes (id, action_id, success, confidence_delta)
                     VALUES (?1, ?2, ?3, 0.0)",
                    rusqlite::params![format!("o-{id}"), id, success],
                )
                .unwrap();
            }
        }

        let conn = db.conn();
        let h = project(&conn, "db_query", "groceries:items:10").unwrap();
        assert_eq!(h.successes, 2);
        assert_eq!(h.failures, 1);
        assert!(!h.is_empty());

        // Scope-exact: the different-limit scope is independent.
        let h2 = project(&conn, "db_query", "groceries:items:20").unwrap();
        assert_eq!((h2.successes, h2.failures), (1, 0));

        // Op-exact: a different op's history does not bleed in.
        let h3 = project(&conn, "app_fill", "github:password:x").unwrap();
        assert_eq!((h3.successes, h3.failures), (1, 0));

        // Unknown scope → empty history (no note, no block gating issue).
        let h4 = project(&conn, "db_query", "nowhere:nothing:1").unwrap();
        assert!(h4.is_empty());
    }
}

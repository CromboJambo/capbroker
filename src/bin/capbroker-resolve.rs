//! capbroker-resolve — operator resolution tool for review-tier declares (D9).
//!
//! The re-declare model's human half: an operator resolves a pending queue
//! entry, and the agent re-declares to proceed.
//!
//! What resolution does (three writes, each in its proper home):
//!
//! 1. **guard.db** — transitions the canonical `action_requests` anchor to
//!    `trust-approved` with `resolved_at` (mirror-guard's state machine), and
//!    removes the `pending_queue` entry (queue management — the durable record
//!    is the anchor row + capbroker's ledger).
//! 2. **grants.db** — writes the pre-grant: op name + scope binding, valid
//!    for [`GRANT_WINDOW_SECS`], with provenance references to the records it
//!    resolves and the cycle count at grant time (the review signal).
//! 3. **capbroker's ledger** — NOT written here, deliberately: the hash chain
//!    is owned by the daemon process; a second writer would stale its chain
//!    state. The resolution's audit trail is guard.db + grants.db; the daemon
//!    ledgered the grant's effect when the agent re-declares.
//!
//! Refusals (fail closed):
//! - Unknown queue id → error.
//! - Entry older than [`PENDING_TTL_SECS`] (28 days) → refused: the review
//!   horizon passed; the agent must re-declare to start a fresh cycle.
//! - Entry without a provenance anchor (`source_event_id` NULL) → refused:
//!   authorization without a detection record violates the four-facts
//!   discipline. (capbroker's flow always sets it.)
//!
//! Usage:
//! ```sh
//! capbroker-resolve --guard-db <path> --grants-db <path> <queue-id> [--note TEXT]
//! capbroker-resolve --guard-db <path> --grants-db <path> --list   # triage view
//! ```

use std::path::{Path, PathBuf};

use clap::Parser;
use mirror_guard::GuardDb;

use capbroker::error::CapbrokerError;
use capbroker::grants::{GrantStore, PENDING_TTL_SECS};

#[derive(Parser)]
#[command(about = "Resolve a pending review-tier declare (D9 re-declare model)")]
struct Args {
    /// mirror-guard database holding the pending queue.
    #[arg(long)]
    guard_db: PathBuf,

    /// capbroker grant store (created if absent).
    #[arg(long)]
    grants_db: PathBuf,

    /// pending_queue entry id to resolve — from the agent's `pending_approval`
    /// reason ("... [cycle N; guard.db pending_queue entry <id>]").
    queue_id: Option<String>,

    /// List live pending entries (with cycle counts, age, and expiry) instead
    /// of resolving. The operator triage view: what is waiting, how many
    /// times it has cycled, and how long until the 28-day horizon kills it.
    #[arg(long, conflicts_with = "queue_id")]
    list: bool,

    /// Optional operator note recorded with the grant (provenance).
    #[arg(long)]
    note: Option<String>,
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("capbroker-resolve: {e}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<(), CapbrokerError> {
    let args = Args::parse();
    let now = chrono::Utc::now().timestamp();

    let guard = GuardDb::open(&args.guard_db)
        .map_err(|e| CapbrokerError::Internal(format!("guard db open failed: {e}")))?;

    if args.list {
        return list_pending(&guard, &args.grants_db, now);
    }
    let queue_id = args.queue_id.as_deref().ok_or_else(|| {
        CapbrokerError::InvalidParams(
            "provide a queue entry id to resolve, or --list to inspect the queue".into(),
        )
    })?;

    // 1. Find the queue entry.
    let entries = guard
        .read_pending_queue()
        .map_err(|e| CapbrokerError::Internal(format!("pending queue read failed: {e}")))?;
    let entry = entries
        .iter()
        .find(|e| e.id == queue_id)
        .ok_or_else(|| CapbrokerError::NotFound(format!("no pending_queue entry {queue_id}")))?;

    // 2. D9 expiry: the review horizon is 28 days, lazily enforced. An expired
    //    entry is dead — granting it would resurrect stale review state. The
    //    agent re-declares to start a fresh cycle (cycle history is preserved).
    let age = now - entry.queued_at;
    if age > PENDING_TTL_SECS {
        return Err(CapbrokerError::Denied(format!(
            "entry {} expired (age {}d > {}d review horizon) — \
             re-declare to start a fresh cycle (D9)",
            entry.id,
            age / 86400,
            PENDING_TTL_SECS / 86400
        )));
    }

    // 3. The canonical anchor must exist: authorization without a detection
    //    record violates the four-facts discipline. capbroker's declare flow
    //    always sets source_event_id; NULL means this entry did not come from
    //    a capbroker declare — refuse rather than guess.
    let action_id = entry.source_event_id.as_deref().ok_or_else(|| {
        CapbrokerError::Denied(format!(
            "entry {} has no provenance anchor — not resolvable (D9 requires the canonical record)",
            entry.id
        ))
    })?;

    // 4. Transition the canonical record (mirror-guard's state machine). The
    //    join key is source_event_id, NOT id: request_action generates its own
    //    row id and stores the provenance UUID in source_event_id — the same
    //    value the concierge queued (and the gate's verify_provenance checks).
    //    Fetching the row first makes a missing anchor an explicit refusal
    //    instead of a silent 0-row match, and gives us the real row id for
    //    the grant's provenance reference.
    let anchor_row_id: String = guard
        .conn()
        .query_row(
            "SELECT id FROM action_requests WHERE source_event_id = ?1",
            [action_id],
            |r| r.get(0),
        )
        .map_err(|_| {
            CapbrokerError::NotFound(format!(
                "no action_requests anchor for source_event_id {action_id} — \
                 not resolvable (D9 requires the canonical record)"
            ))
        })?;
    guard
        .conn()
        .execute(
            "UPDATE action_requests SET status = 'trust-approved', resolved_at = unixepoch() WHERE id = ?1",
            [&anchor_row_id],
        )
        .map_err(|e| CapbrokerError::Internal(format!("anchor transition failed: {e}")))?;

    // 5. Write the pre-grant. capbroker queues args = [scope_binding], so the
    //    grant binds the narrowest scope exactly as the declare path looks it up.
    let scope = entry.args.first().ok_or_else(|| {
        CapbrokerError::Internal(format!("queue entry {} has no scope binding", entry.id))
    })?;
    let grants = GrantStore::open(&args.grants_db)?;
    let grant = grants.insert_grant(
        &entry.action_type,
        scope,
        now,
        Some(&entry.id),
        Some(&anchor_row_id),
        args.note.as_deref(),
    )?;

    // 6. Remove the queue entry (queue management; anchor row + grant are the
    //    durable record).
    guard
        .conn()
        .execute("DELETE FROM pending_queue WHERE id = ?1", [queue_id])
        .map_err(|e| CapbrokerError::Internal(format!("queue removal failed: {e}")))?;

    let expires = chrono::DateTime::from_timestamp(grant.expires_at, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| grant.expires_at.to_string());
    println!("granted: {}", grant.id);
    println!("  op:    {}", entry.action_type);
    println!("  scope: {scope}");
    println!("  expires: {expires}");
    println!(
        "  cycles at grant: {} (review signal — repeated cycles without resolution)",
        grant.cycles_at_grant
    );
    println!("agent may now re-declare; the declare path auto-proceeds within the window (D9).");
    Ok(())
}

/// Operator triage view: live pending entries with the D9 recursion signal
/// (cycle count from grants.db), age, and expiry horizon. Read-only — nothing
/// here transitions state; resolution stays an explicit, id-targeted act.
fn list_pending(guard: &GuardDb, grants_db: &Path, now: i64) -> Result<(), CapbrokerError> {
    let entries = guard
        .read_pending_queue()
        .map_err(|e| CapbrokerError::Internal(format!("pending queue read failed: {e}")))?;
    if entries.is_empty() {
        println!("no pending entries");
        return Ok(());
    }
    let grants = GrantStore::open(grants_db)?;
    println!("pending entries ({}):", entries.len());
    for e in &entries {
        // capbroker queues args = [scope_binding]; "-" if absent (foreign entry).
        let scope = e.args.first().map(String::as_str).unwrap_or("-");
        let age = now - e.queued_at;
        let cycles = grants.cycles(&e.action_type, scope)?;
        let expiry = if age > PENDING_TTL_SECS {
            "EXPIRED (re-declare supersedes)".to_string()
        } else {
            format!("expires in {}d", (PENDING_TTL_SECS - age) / 86400)
        };
        println!(
            "  {} op={} scope={} cycles={} age={}d {}",
            e.id,
            e.action_type,
            scope,
            cycles,
            age / 86400,
            expiry
        );
    }
    Ok(())
}

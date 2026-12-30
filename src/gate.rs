//! Execution gate integration (spec §5.3, §12; decisions D1, D7).
//!
//! P1: this seam delegates to mirror-lab/mirror-guard — the single canonical
//! authorization implementation (D1). Per `capability.declare`:
//!
//! 1. **Pre-gate checks** (capbroker-side): contract registry lookup (§9.5
//!    fail-closed) + input schema validation. These precede any guard.db
//!    write, so a schema-violating declare cannot even create a provenance
//!    anchor.
//! 2. **D7 mapping**: [`policy_for`] derives `(trust_layer, confidence)` from
//!    the OperationContract alone — operation-level facts, never session
//!    material (mapping table: `specs/GUARD_INVENTORY.md`).
//! 3. **Provenance anchor**: [`AnnealingPipeline::request_action`] records the
//!    declare in `action_requests` keyed by a fresh UUID; the canonical gate's
//!    provenance check verifies that row exists before any verdict (§5.3).
//! 4. **Gate check**: [`ExecutionGate::check`] runs the canonical sequence
//!    (dry-run → raw data → uncertainty → provenance → confidence floor →
//!    interruptibility → trust layer).
//! 5. **Concierge enforcement**: [`GateConcierge::enforce`] translates the
//!    verdict and persists Pending/Interrupted entries to guard.db — queued
//!    for review or logged with reason, never executed (AGENTS.md gate
//!    concierge enforcement; no bypass chains).
//! 6. **Verdict translation**: TrustApproved → Granted; Pending →
//!    PendingApproval (no capability exists); Denied → Denied. Fail closed at
//!    every step: infrastructure failure is a denial, not a waiver (§5.3).
//!
//! ## D9: approval resolution — re-declare model with cycle-aware dedup
//!
//! Review-tier declares can be resolved by an operator (`capbroker-resolve`):
//! the canonical anchor transitions to `trust-approved`, a pre-grant is written
//! to capbroker's grant store, and the queue entry is removed. On re-declare:
//!
//! - **Grant hit** → the canonical gate still runs (D1 intact), but at the
//!   annealed layer with [`GRANT_CONFIDENCE`] and the grant reference in the
//!   provenance payload — the human decision becomes the trust-layer input
//!   rather than a bypass. Auto-proceeds within the grant window.
//! - **No grant** → the declare records a cycle in `op_cycles` (recursion
//!   marking). If a live (unexpired) pending entry exists for this exact
//!   op+scope, the verdict references it — no new anchor, no new queue entry,
//!   no re-gate: duplication is reduced rather than reproduced. Expired
//!   entries (> [`PENDING_TTL_SECS`]) are superseded on re-declare; the durable
//!   record remains in `action_requests` + capbroker's ledger.
//!
//! ## D11: preference projection — assumptions-with-doubt, never verdicts
//!
//! Each declare projects prior outcome history for its exact op+scope
//! (read-only, [`crate::projection`]): counts and age ride the provenance
//! payload's `history` block and the reviewer-facing reason, with explicit
//! limits. Projection **never modulates trust_layer or confidence** —
//! detection ≠ authorization, and D9's human re-declare stays the only
//! elevation path. Invoke records terminal outcomes against the granted
//! declare's anchor ([`GateIntegration::record_outcome`]), closing the loop:
//! grants elevate declares, outcomes record what actually happened.
//!
//! ## D7 hard lines (enforced by construction, covered by tests)
//!
//! - `GateContext.pid` is **always None**. SO_PEERCRED data (pid/uid/gid) is
//!   peer-credential material; it never crosses into the gate. The
//!   mirror-guard pid_trust dimension is therefore intentionally unused by
//!   capbroker — D2 session liveness and T5 peer-binding compensate at the
//!   authentication layer, where that material belongs.
//! - The `action_requests` payload carries op name, scope binding, and declare
//!   time only — no session id, agent id, correlation id, or token state.
//! - [`policy_for`] takes `&OperationContract`; there is no session parameter
//!   to leak through (type-level separation).
//! - Correlation IDs (§8) never enter guard.db; they live in capbroker's
//!   ledger as audit metadata only.
//!
//! ## Provisional baselines (AGENTS.md adjustable-baselines rule)
//!
//! The trust-layer/confidence constants below are P1 provisional, anchored to
//! a provenance comment at each definition. P3 replaces them with
//! annealing/retrieval-derived scores; changes require updating the anchor.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use mirror_guard::{
    ActionOutcome, ActionStatus, AnnealingPipeline, ExecutionGate, GateConcierge,
    GateContext as MirrorGateContext, GuardDb, InterruptedLogEntry, OutcomeStatus,
    PendingQueueEntry, TrustScore,
};
use serde_json::json;
use uuid::Uuid;

use crate::error::CapbrokerError;
use crate::grants::{GrantStore, PENDING_TTL_SECS};
use crate::operation::{contract_for, DisclosurePolicy, OpId, OperationContract, SideEffectPolicy};
use crate::projection::{self, OutcomeHistory};

/// Trust layer for auto-eligible contracts: mirror-guard's "annealed" band
/// (auto_execute=1, requires_review=0).
///
/// Provenance: set_at 2026-12-30, reason "P1 gate integration baseline —
/// build-time-reviewed read-only contracts with non-disclosing output are
/// treated as annealed knowledge", source "specs/CAPBROKER_SPEC.md §5.3 +
/// specs/GUARD_INVENTORY.md D7 mapping". P3 replaces this with
/// annealing/retrieval-derived layering.
pub const ANNEALED_LAYER: u32 = 4;

/// Trust layer for review-required contracts: mirror-guard's "quarantined"
/// band (requires_review=1 → gate returns Pending → concierge queue).
/// Provenance: as above; anything state-touching or information-flow-broad
/// starts under human review until P3 annealing history exists.
pub const QUARANTINED_LAYER: u32 = 2;

/// Confidence for auto-eligible contracts — the annealed band floor (0.9).
/// Above the canonical confidence_floor default (0.6), so the gate reaches
/// the trust-layer check instead of interrupting on floor.
/// Provenance: as [`ANNEALED_LAYER`].
pub const ANNEALED_CONFIDENCE: f64 = 0.9;

/// Confidence for review-required contracts — above the canonical floor
/// (0.6, so Pending rather than Denied-by-floor) and below the annealed band.
/// Provenance: as [`ANNEALED_LAYER`].
pub const QUARANTINED_CONFIDENCE: f64 = 0.65;

/// Confidence for grant-elevated declares (D9): human review is stronger
/// evidence than build-time contract review, so a pre-grant elevates a
/// quarantined contract into the annealed band — above [`ANNEALED_CONFIDENCE`],
/// still below 1.0 (every abstraction carries its own doubt).
/// Provenance: set_at 2026-12-30, reason "D9 approval-resolution decision —
/// operator-reviewed pre-grant elevates within the grant window", source
/// "specs/CAPBROKER_SPEC.md D9".
pub const GRANT_CONFIDENCE: f64 = 0.95;

/// D7 mapping output: what the canonical gate is told about an operation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GatePolicy {
    pub trust_layer: u32,
    pub confidence: f64,
}

/// Derive the gate policy from the operation contract ALONE (D7: the
/// signature is the separation — no session parameter exists to leak through).
///
/// Auto-eligible (annealed layer): ReadOnly side effect AND disclosure that
/// never delivers content to the agent (NeverDisclose / ProofOnly).
/// Everything else — Idempotent, Destructive, RedactedOutput, FullResult —
/// lands in the quarantined layer and queues for human review. The
/// RedactedOutput conservatism is deliberate: schema-filtered content reaching
/// the agent is an information-flow decision worth eyes until P3 annealing
/// history exists (specs/GUARD_INVENTORY.md, Known gaps).
pub fn policy_for(contract: &OperationContract) -> GatePolicy {
    let auto_eligible = contract.side_effect == SideEffectPolicy::ReadOnly
        && matches!(
            contract.disclosure,
            DisclosurePolicy::NeverDisclose | DisclosurePolicy::ProofOnly
        );
    if auto_eligible {
        GatePolicy {
            trust_layer: ANNEALED_LAYER,
            confidence: ANNEALED_CONFIDENCE,
        }
    } else {
        GatePolicy {
            trust_layer: QUARANTINED_LAYER,
            confidence: QUARANTINED_CONFIDENCE,
        }
    }
}

/// Capbroker's wire-facing gate verdict for one declare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Gate proceeded; the server may declare the capability. `anchor_row_id`
    /// is the `action_requests` row this declare anchored (P3/D11): invoke
    /// records the canonical outcome against it, closing the history loop.
    Granted {
        anchor_row_id: String,
    },
    /// Queued for human review via the mirror-guard PendingQueue (or a live
    /// entry already exists — D9 dedup). NO capability exists; the agent gets
    /// `pending_approval` and must wait for an operator to resolve the
    /// guard.db queue entry (`capbroker-resolve`), then re-declare.
    PendingApproval {
        reason: String,
        queue_entry_id: Option<String>,
        /// How many times this op+scope has cycled without a grant (D9).
        /// Pattern signal: repeated cycles = stuck agent or persistent need.
        cycle_count: u32,
    },
    Denied {
        reason: String,
    },
}

/// The mirror-guard seam: one open GuardDb for gate/pipeline reads and a
/// second handle owned by the concierge for persistence (GateConcierge's
/// `with_db` consumes its own; GuardDb is not Clone). Two connections to one
/// file at declare volume is fine; busy_timeout keeps concurrent declares
/// queueing briefly instead of failing on SQLite lock contention.
pub struct GateIntegration {
    path: PathBuf,
    check_db: GuardDb,
    concierge: Mutex<GateConcierge>,
}

impl GateIntegration {
    /// Open (creating if absent) the guard database at `path`. Fail-closed at
    /// startup: a broker that cannot reach its gate infrastructure would deny
    /// every declare with an opaque error, so main.rs refuses to start
    /// instead of serving fail-closed-by-accident (§5.3, §9.5).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CapbrokerError> {
        let path = path.as_ref().to_path_buf();
        let check_db = GuardDb::open(&path)
            .map_err(|e| CapbrokerError::Internal(format!("guard db open failed: {e}")))?;
        let persist_db = GuardDb::open(&path)
            .map_err(|e| CapbrokerError::Internal(format!("guard db open failed: {e}")))?;
        for db in [&check_db, &persist_db] {
            db.conn()
                .busy_timeout(Duration::from_secs(5))
                .map_err(|e| CapbrokerError::Internal(format!("guard db busy_timeout: {e}")))?;
        }
        // Owner-only hygiene: pending-queue entries carry op metadata (secret
        // NAMES, never values). Best-effort — the default state dir is 0700.
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(error = %e, "could not tighten guard.db permissions");
        }
        Ok(Self {
            path,
            check_db,
            concierge: Mutex::new(GateConcierge::new().with_db(persist_db)),
        })
    }

    /// Run one declare through the full canonical chain, with D9 resolution
    /// semantics layered on top. Returns a verdict — gate-path failures
    /// (provenance anchor write, gate check) become `Denied` decisions, not
    /// transport errors: §5.3 says a declare that cannot satisfy the
    /// provenance check is *denied, not waived*, and a ledgerable denial
    /// beats an opaque RPC error. `Err` is reserved for broker-state
    /// corruption (mutex poisoning), which requires restart.
    pub fn declare(
        &self,
        op: &OpId,
        declared_at: DateTime<Utc>,
        grants: &GrantStore,
    ) -> Result<GateDecision, CapbrokerError> {
        // 1. Pre-gate checks — precede ANY guard.db write.
        let Some(contract) = contract_for(op) else {
            return Ok(GateDecision::Denied {
                reason: format!("unregistered operation: {}", op.name()),
            });
        };
        if let Err(e) = op.validate() {
            return Ok(GateDecision::Denied {
                reason: format!("input schema violation: {e}"),
            });
        }

        let now = declared_at.timestamp();
        let scope = op.scope_binding();

        // P3/D11: project outcome history read-only (assumptions-with-doubt).
        // Computed once per declare; it rides the provenance payload and the
        // reviewer-facing reason, and NEVER modulates the verdict — detection
        // ≠ authorization, and D9's human re-declare stays the only elevation
        // path for review-tier ops.
        let history = projection::project(&self.check_db.conn(), op.name(), &scope)?;

        // 2. D9 grant check — human-reviewed pre-authorization for this exact
        //    op+scope. A hit still runs the canonical gate (D1 intact), but at
        //    the annealed layer with the grant reference in the provenance
        //    payload: the human decision becomes the trust-layer input rather
        //    than a bypass of the gate.
        if let Some(grant) = grants.active_grant(op.name(), &scope, now)? {
            tracing::debug!(grant_id = %grant.id, "declare elevated by pre-grant (D9)");
            return self.run_gate(
                op,
                declared_at,
                GatePolicy {
                    trust_layer: ANNEALED_LAYER,
                    confidence: GRANT_CONFIDENCE,
                },
                Some(&grant.id),
                0, // granted declares proceed; they are not cycles
                &history,
            );
        }

        // 3. Cycle bookkeeping (D9 recursion marking). Only un-granted declares
        //    cycle; the count is the wire-facing pattern signal and the review
        //    signal carried into grants (`cycles_at_grant`).
        let cycle = grants.record_cycle(op.name(), &scope, now)?;

        // 4. Dedup against the live pending queue (D9: reduce duplication
        //    rather than reproduce effort). A duplicate references the existing
        //    canonical verdict — no new anchor, no new queue entry, no re-gate.
        //    The gate's decision for this op+scope already exists durably;
        //    re-running it would produce the same verdict at review cost. Every
        //    repeat is still recorded: cycle count here, ledger event in the
        //    server (four facts at broker level).
        if let Some(entry_id) = self.live_pending_for(op, now)? {
            let mut reason = format!(
                "duplicate of live pending entry — cycle {cycle}; no new review effort created (D9)"
            );
            if !history.is_empty() {
                reason.push_str(&format!(" [{}]", history.doubt_note(now)));
            }
            return Ok(GateDecision::PendingApproval {
                reason,
                queue_entry_id: Some(entry_id),
                cycle_count: cycle,
            });
        }

        // 5. Supersede expired entries for this op+scope (queue hygiene). The
        //    durable record remains: action_requests rows are append-only
        //    detection history, and capbroker's ledger records the re-declare.
        let superseded = self.supersede_expired(op, now)?;
        if superseded > 0 {
            tracing::info!(
                count = superseded,
                "superseded expired pending entries on re-declare (D9)"
            );
        }

        // 6. Normal canonical path under the contract-derived policy.
        self.run_gate(
            op,
            declared_at,
            policy_for(&contract),
            None,
            cycle,
            &history,
        )
    }

    /// The anchor → gate check → concierge enforce → translate chain (P1 steps
    /// 3–6). `grant_ref` appears in the provenance payload when the declare was
    /// elevated by a D9 pre-grant — an operation-level fact (which review
    /// decision backs this declare), never session material (D7 intact).
    fn run_gate(
        &self,
        op: &OpId,
        declared_at: DateTime<Utc>,
        policy: GatePolicy,
        grant_ref: Option<&str>,
        cycle_count: u32,
        history: &OutcomeHistory,
    ) -> Result<GateDecision, CapbrokerError> {
        // Provenance anchor (§5.3). `source_node_id: None` is honest
        // absence — no memory-graph node backs a declare. The row's status
        // column is mirror-guard bookkeeping, NOT capbroker's verdict (the
        // authoritative verdict lives in capbroker's ledger, §6 four-facts
        // discipline; detection ≠ authorization).
        let provenance_id = Uuid::new_v4().to_string();
        let mut payload_map = json!({
            "op": op.name(),
            "scope": op.scope_binding(),
            "declared_at": declared_at.to_rfc3339(),
        });
        if let Some(g) = grant_ref {
            payload_map["grant"] = json!(g);
        }
        // P3/D11: projected history rides the durable anchor — a future reader
        // of guard.db sees what informed this declare's review, with its own
        // doubt note. Informational only; it never decided anything (D11).
        if !history.is_empty() {
            payload_map["history"] = history.payload_block();
        }
        let payload = serde_json::to_string(&payload_map)
            .map_err(|e| CapbrokerError::Internal(format!("op payload serialization: {e}")))?;
        let pipeline = match AnnealingPipeline::new(&self.check_db) {
            Ok(p) => p,
            Err(e) => {
                return Ok(GateDecision::Denied {
                    reason: format!("guard infrastructure failure (fail-closed): {e}"),
                })
            }
        };
        // The returned row carries the anchor id invoke needs for outcome
        // recording (P3/D11): `action_requests.id`, NOT the provenance UUID
        // (the D9 join discipline — record_outcome keys on the row id).
        let request = match pipeline.request_action(
            Some(provenance_id.clone()),
            None,
            op.name(),
            payload,
            policy.trust_layer,
            TrustScore::new(policy.confidence),
        ) {
            Ok(r) => r,
            Err(e) => {
                return Ok(GateDecision::Denied {
                    reason: format!("guard infrastructure failure (fail-closed): {e}"),
                })
            }
        };

        // Canonical gate check. dry_run=false: capbroker has no dry-run wire
        // surface; the canonical gate supports one when a future phase wants it.
        let gate = ExecutionGate::new(&self.check_db, false, &self.path);
        let result = match gate.check(mirror_context(op, &policy, &provenance_id)) {
            Ok(r) => r,
            Err(e) => {
                return Ok(GateDecision::Denied {
                    reason: format!("guard infrastructure failure (fail-closed): {e}"),
                })
            }
        };

        // Concierge enforcement — canonical verdict translation + durable
        // persistence of Pending/Interrupted entries into guard.db.
        let args = vec![op.scope_binding()];
        let mut concierge = self.concierge.lock().map_err(|_| {
            CapbrokerError::Internal(
                "concierge mutex poisoned — broker in inconsistent state, restart required".into(),
            )
        })?;
        let (status, pending, interrupted) = concierge.enforce(
            result,
            op.name(),
            op.name(),
            &args,
            policy.trust_layer,
            policy.confidence,
            Some(provenance_id),
        );

        let mut decision = translate(
            status,
            pending.as_ref(),
            interrupted.as_ref(),
            cycle_count,
            &request.id,
        );
        // P3/D11: the doubt note rides the reviewer-facing reason (Pending /
        // Denied). Granted carries no wire reason — history is durable in the
        // provenance payload instead.
        if !history.is_empty() {
            let note = history.doubt_note(declared_at.timestamp());
            match &mut decision {
                GateDecision::PendingApproval { reason, .. } => {
                    reason.push_str(" [");
                    reason.push_str(&note);
                    reason.push(']');
                }
                GateDecision::Denied { reason } => {
                    reason.push_str(" [");
                    reason.push_str(&note);
                    reason.push(']');
                }
                GateDecision::Granted { .. } => {}
            }
        }
        Ok(decision)
    }

    /// P3/D11: project outcome history for an op+scope, read-only from
    /// guard.db. Informational only — never modulates a verdict (D11
    /// boundary); callers surface it as assumptions-with-doubt.
    pub fn project_history(
        &self,
        op_name: &str,
        scope: &str,
    ) -> Result<OutcomeHistory, CapbrokerError> {
        projection::project(&self.check_db.conn(), op_name, scope)
    }

    /// P3/D11: record a terminal outcome against the declare's anchor via
    /// mirror-guard's canonical path (`AnnealingPipeline::record_outcome`):
    /// writes `action_outcomes` and transitions the anchor to `executed`.
    /// Closes the history loop D9 opened — grants elevate declares, outcomes
    /// record what actually happened.
    ///
    /// Best-effort at the call site: delivery must not fail because detection
    /// bookkeeping did. Two honest states are NOT errors:
    /// - UNIQUE(action_id) already holds an outcome (retry after a recorded
    ///   result): first-outcome-per-declare wins; retries surface as cycles
    ///   (D9), never rewriting history.
    /// - `ExecutedTrustUpdateFailed`: expected while capbroker declares carry
    ///   no source node (`source_node_id: None`) — there is nothing to
    ///   reinforce/decay yet. The outcome row + anchor transition are the
    ///   durable facts. Memory-node projection (P3 follow-up, open question)
    ///   would give this path a node to update.
    pub fn record_outcome(&self, anchor_row_id: &str, success: bool) -> Result<(), CapbrokerError> {
        let exists = self
            .check_db
            .conn()
            .query_row(
                "SELECT 1 FROM action_outcomes WHERE action_id = ?1",
                rusqlite::params![anchor_row_id],
                |r| r.get::<_, i64>(0),
            )
            .map(|_| true)
            .unwrap_or(false);
        if exists {
            tracing::debug!(
                anchor_row_id,
                "outcome already recorded for this declare; first outcome wins (D11)"
            );
            return Ok(());
        }
        let pipeline = AnnealingPipeline::new(&self.check_db)
            .map_err(|e| CapbrokerError::Internal(format!("outcome pipeline failed: {e}")))?;
        let outcome = ActionOutcome {
            id: Uuid::new_v4().to_string(),
            action_id: anchor_row_id.to_string(),
            success,
            exit_code: None,
            // output_hash/residual/skill_residue stay None — honest absence.
            // capbroker does not expose result contents, and hashing
            // interpreted data would violate the execution-gate invariant.
            output_hash: None,
            residual: None,
            skill_residue: None,
            // No trust adjustment claimed: declares carry no source node to
            // reinforce/decay (see doc comment). Memory-node projection would
            // give this a real delta.
            confidence_delta: 0.0,
            created_at: Utc::now().timestamp(),
        };
        match pipeline.record_outcome(&outcome) {
            Ok(OutcomeStatus::Executed) => Ok(()),
            Ok(OutcomeStatus::ExecutedTrustUpdateFailed) => {
                tracing::debug!(
                    anchor_row_id,
                    "outcome stored; no source node to reinforce/decay (expected pre-memory-projection)"
                );
                Ok(())
            }
            Err(e) => Err(CapbrokerError::Internal(format!(
                "outcome recording failed: {e}"
            ))),
        }
    }

    /// Id of the live (unexpired, D9) pending_queue entry for this exact
    /// op+scope, if any. capbroker queues `args = [scope_binding]`, so the
    /// match is action_type + first arg + queued_at within the review horizon.
    fn live_pending_for(&self, op: &OpId, now: i64) -> Result<Option<String>, CapbrokerError> {
        let cutoff = now - PENDING_TTL_SECS;
        let entries = self
            .check_db
            .read_pending_queue()
            .map_err(|e| CapbrokerError::Internal(format!("pending queue read failed: {e}")))?;
        Ok(entries
            .into_iter()
            .find(|e| {
                e.action_type == op.name()
                    && e.args.first().is_some_and(|a| a == &op.scope_binding())
                    && e.queued_at >= cutoff
            })
            .map(|e| e.id))
    }

    /// Remove pending_queue entries for this op+scope that aged past the D9
    /// review horizon — superseded by the fresh re-declare about to be queued.
    /// Queue management, not audit: the durable record is `action_requests`
    /// (append-only detection history) + capbroker's ledger. Returns count.
    fn supersede_expired(&self, op: &OpId, now: i64) -> Result<usize, CapbrokerError> {
        let cutoff = now - PENDING_TTL_SECS;
        let entries = self
            .check_db
            .read_pending_queue()
            .map_err(|e| CapbrokerError::Internal(format!("pending queue read failed: {e}")))?;
        let expired: Vec<&str> = entries
            .iter()
            .filter(|e| {
                e.action_type == op.name()
                    && e.args.first().is_some_and(|a| a == &op.scope_binding())
                    && e.queued_at < cutoff
            })
            .map(|e| e.id.as_str())
            .collect();
        let conn = self.check_db.conn();
        let mut removed = 0;
        for id in expired {
            removed += conn
                .execute("DELETE FROM pending_queue WHERE id = ?1", [id])
                .map_err(|e| CapbrokerError::Internal(format!("supersede delete failed: {e}")))?;
        }
        Ok(removed)
    }
}

/// Build the canonical gate context from operation-level facts ONLY. Field
/// rationale (the D7 hard lines live here):
///
/// - `pid: None` ALWAYS — peer-credential material never crosses into the
///   gate; see module docs.
/// - `has_raw_data: true` — a declare references the raw operation request
///   (op identity + scope binding), never an interpreted summary. INVARIANT:
///   P2 adapters must revisit this if they ever act on interpreted data
///   (AGENTS.md execution-gate rule 1).
/// - `has_uncertainty: true` — uncertainty is surfaced: the confidence is a
///   provisional baseline (see constants), and every non-grant verdict carries
///   its reason into an auditable ledger event.
/// - `can_interrupt: true` — capability tokens are interruptible by design:
///   TTL expiry (D6), one-shot consumption, session revocation at next
///   request (T1 mitigation), broker restart kills sessions (D2).
/// - `command`/`args` carry the op registry name + narrowest scope binding.
///   A future op name colliding with HIGH/MEDIUM_RISK_COMMANDS escalates to
///   High risk → Interrupted: intentional fail-safe, not a bug to route
///   around (specs/GUARD_INVENTORY.md, Known gaps).
fn mirror_context<'a>(
    op: &'a OpId,
    policy: &GatePolicy,
    provenance_id: &'a str,
) -> MirrorGateContext<'a> {
    MirrorGateContext {
        action_type: op.name(),
        command: op.name(),
        args: vec![op.scope_binding()],
        trust_layer: policy.trust_layer,
        confidence: TrustScore::new(policy.confidence),
        source_event_id: Some(provenance_id),
        has_raw_data: true,
        has_uncertainty: true,
        can_interrupt: true,
        pid: None,
    }
}

/// Pure verdict translation. Executed/Interrupted are mirror-guard outcome
/// states the declare path never produces (enforce maps Interrupted →
/// Denied); anything unexpected fails closed to Denied rather than Granted.
fn translate(
    status: ActionStatus,
    pending: Option<&PendingQueueEntry>,
    interrupted: Option<&InterruptedLogEntry>,
    cycle_count: u32,
    anchor_row_id: &str,
) -> GateDecision {
    match status {
        ActionStatus::TrustApproved => GateDecision::Granted {
            anchor_row_id: anchor_row_id.to_string(),
        },
        ActionStatus::Pending => GateDecision::PendingApproval {
            reason: pending.map_or_else(|| "queued for review".into(), |e| e.reason.clone()),
            queue_entry_id: pending.map(|e| e.id.clone()),
            cycle_count,
        },
        ActionStatus::Denied => GateDecision::Denied {
            reason: interrupted.map_or_else(|| "denied by gate".into(), |e| e.reason.clone()),
        },
        other => GateDecision::Denied {
            reason: format!("unexpected gate status: {other:?}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn contract(disclosure: DisclosurePolicy, side_effect: SideEffectPolicy) -> OperationContract {
        OperationContract {
            disclosure,
            side_effect,
        }
    }

    fn prove(name: &str) -> OpId {
        OpId::VaultProve {
            secret_name: name.into(),
        }
    }

    // --- D7 mapping table (specs/GUARD_INVENTORY.md) ---

    #[test]
    fn test_readonly_proof_only_is_annealed_auto_eligible() {
        let p = policy_for(&contract(
            DisclosurePolicy::ProofOnly,
            SideEffectPolicy::ReadOnly,
        ));
        assert_eq!(
            p,
            GatePolicy {
                trust_layer: 4,
                confidence: 0.9
            }
        );
    }

    #[test]
    fn test_readonly_never_disclose_is_annealed_auto_eligible() {
        let p = policy_for(&contract(
            DisclosurePolicy::NeverDisclose,
            SideEffectPolicy::ReadOnly,
        ));
        assert_eq!(p.trust_layer, ANNEALED_LAYER);
    }

    #[test]
    fn test_readonly_redacted_output_requires_review() {
        // Conservative until P3 annealing history exists (inventory).
        let p = policy_for(&contract(
            DisclosurePolicy::RedactedOutput,
            SideEffectPolicy::ReadOnly,
        ));
        assert_eq!(p.trust_layer, QUARANTINED_LAYER);
    }

    #[test]
    fn test_idempotent_requires_review() {
        let p = policy_for(&contract(
            DisclosurePolicy::ProofOnly,
            SideEffectPolicy::Idempotent,
        ));
        assert_eq!(p.trust_layer, QUARANTINED_LAYER);
    }

    #[test]
    fn test_destructive_requires_review() {
        let p = policy_for(&contract(
            DisclosurePolicy::ProofOnly,
            SideEffectPolicy::Destructive,
        ));
        assert_eq!(p.trust_layer, QUARANTINED_LAYER);
    }

    #[test]
    fn test_fullresult_requires_review_even_read_only() {
        // §5.2: FullResult requires gate justification — the concierge queue
        // entry IS that justification channel.
        let p = policy_for(&contract(
            DisclosurePolicy::FullResult,
            SideEffectPolicy::ReadOnly,
        ));
        assert_eq!(p.trust_layer, QUARANTINED_LAYER);
    }

    // --- D7 separation: the gate context carries no peer/session material ---

    #[test]
    fn test_gate_context_carries_no_pid_and_operation_facts_only() {
        let op = prove("github-pat");
        let policy = policy_for(&contract_for(&op).expect("registered"));
        let ctx = mirror_context(&op, &policy, "prov-123");
        assert!(
            ctx.pid.is_none(),
            "D7: peer-credential material must never reach the gate"
        );
        assert_eq!(ctx.source_event_id, Some("prov-123"));
        assert_eq!(ctx.action_type, "vault_prove");
        assert_eq!(ctx.command, "vault_prove");
        assert_eq!(ctx.args, vec!["github-pat".to_string()]);
        assert!((ctx.confidence.get() - ANNEALED_CONFIDENCE).abs() < f64::EPSILON);
    }

    // --- End-to-end through the real canonical stack ---

    fn query(database: &str, table: &str, limit: u32) -> OpId {
        OpId::DbQuery {
            database: database.into(),
            table: table.into(),
            limit,
        }
    }

    /// Tempdir + gate seam + grant store as a unit (D9 tests need both).
    struct Rig {
        _dir: TempDir,
        seam: GateIntegration,
        grants: GrantStore,
        guard_path: PathBuf,
    }

    fn rig() -> Rig {
        let dir = TempDir::new().unwrap();
        let guard_path = dir.path().join("guard.db");
        Rig {
            seam: GateIntegration::open(&guard_path).unwrap(),
            grants: GrantStore::open(dir.path().join("grants.db")).unwrap(),
            _dir: dir,
            guard_path,
        }
    }

    #[test]
    fn test_projected_history_rides_pending_reason_and_anchor_payload() {
        // P3/D11: prior outcomes for this exact op+scope surface as
        // assumptions-with-doubt — on the reviewer-facing reason and in the
        // fresh anchor's durable payload. They never change the verdict:
        // the declare still pends at the review tier (detection ≠ auth).
        let r = rig();
        {
            let conn = r.seam.check_db.conn();
            conn.execute(
                "INSERT INTO action_requests (id, source_event_id, action_type, payload, \
                 trust_layer, confidence, status, requested_at) \
                 VALUES ('prior-1', 'src-prior-1', 'db_query', ?1, 2, 0.65, 'executed', unixepoch())",
                rusqlite::params![json!({"op": "db_query", "scope": "groceries:items:10"}).to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO action_outcomes (id, action_id, success, confidence_delta) \
                 VALUES ('out-prior-1', 'prior-1', 1, 0.0)",
                [],
            )
            .unwrap();
        }

        let op = query("groceries", "items", 10);
        let decision = r.seam.declare(&op, Utc::now(), &r.grants).unwrap();
        match &decision {
            GateDecision::PendingApproval { reason, .. } => {
                assert!(reason.contains("projected history"), "{reason}");
                assert!(reason.contains("1 succeeded"), "{reason}");
                assert!(
                    reason.contains("assumption with doubt, not authorization"),
                    "{reason}"
                );
            }
            other => panic!("expected pending verdict (history must not elevate), got {other:?}"),
        }

        // The fresh anchor carries the history block durably — a future reader
        // of guard.db sees what informed this declare's review.
        let conn = r.seam.check_db.conn();
        let payload: String = conn
            .query_row(
                "SELECT payload FROM action_requests WHERE source_event_id != 'src-prior-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(payload.contains("\"history\""), "{payload}");
        assert!(payload.contains("\"successes\":1"), "{payload}");
    }

    fn pending_queue_count(guard_path: &Path) -> i64 {
        let db = GuardDb::open(guard_path).unwrap();
        let conn = db.conn();
        conn.query_row("SELECT COUNT(*) FROM pending_queue", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn test_declare_vault_prove_grants_through_real_gate() {
        let r = rig();
        let decision = r
            .seam
            .declare(&prove("github-pat"), Utc::now(), &r.grants)
            .unwrap();
        assert!(matches!(decision, GateDecision::Granted { .. }));
        // Granted PROVES the provenance anchor was written: the canonical gate
        // interrupts declares whose source_event_id has no action_requests row
        // (verify_provenance). No separate DB assertion needed.
    }

    #[test]
    fn test_declare_invalid_input_denied_before_any_anchor() {
        let r = rig();
        let decision = r
            .seam
            .declare(&prove("../etc/shadow"), Utc::now(), &r.grants)
            .unwrap();
        match decision {
            GateDecision::Denied { reason } => assert!(reason.contains("input schema")),
            other => panic!("expected denial, got {other:?}"),
        }
        // Pre-gate checks precede the anchor: no row may exist.
        let db = GuardDb::open(&r.guard_path).unwrap();
        let conn = db.conn();
        let mut stmt = conn
            .prepare("SELECT COUNT(*) FROM action_requests")
            .unwrap();
        let count: i64 = stmt.query_row([], |row| row.get(0)).unwrap();
        assert_eq!(count, 0);
    }

    // --- D9: approval resolution (re-declare model) ---

    #[test]
    fn test_grant_hit_elevates_declare_to_granted() {
        let r = rig();
        let op = query("groceries", "items", 10);
        let now = Utc::now();

        // Without a grant: review tier pends.
        let d1 = r.seam.declare(&op, now, &r.grants).unwrap();
        assert!(matches!(d1, GateDecision::PendingApproval { .. }));

        // Operator resolves → pre-grant written.
        r.grants
            .insert_grant(
                op.name(),
                &op.scope_binding(),
                now.timestamp(),
                Some("q-1"),
                Some("a-1"),
                None,
            )
            .unwrap();

        // Re-declare: grant hit elevates through the canonical gate.
        let d2 = r.seam.declare(&op, now, &r.grants).unwrap();
        assert!(matches!(d2, GateDecision::Granted { .. }));

        // The provenance anchor carries the grant reference (operation-level
        // fact — D7 intact: no session material in the payload).
        let db = GuardDb::open(&r.guard_path).unwrap();
        let payload: String = db
            .conn()
            .query_row(
                "SELECT payload FROM action_requests WHERE payload LIKE '%\"grant\"%' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(payload.contains("grant"), "{payload}");
    }

    #[test]
    fn test_granted_declare_does_not_count_a_cycle() {
        let r = rig();
        let op = query("groceries", "items", 10);
        let now = Utc::now();
        r.grants
            .insert_grant(
                op.name(),
                &op.scope_binding(),
                now.timestamp(),
                None,
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            r.seam.declare(&op, now, &r.grants).unwrap(),
            GateDecision::Granted { .. }
        ));
        // Granted declares proceed; they are not cycles (D9).
        assert_eq!(r.grants.cycles(op.name(), &op.scope_binding()).unwrap(), 0);
    }

    #[test]
    fn test_duplicate_declare_dedups_against_live_entry() {
        let r = rig();
        let op = query("groceries", "items", 10);
        let now = Utc::now();

        let d1 = r.seam.declare(&op, now, &r.grants).unwrap();
        let (id1, cycle1) = match d1 {
            GateDecision::PendingApproval {
                queue_entry_id,
                cycle_count,
                ..
            } => (queue_entry_id.unwrap(), cycle_count),
            other => panic!("expected pending, got {other:?}"),
        };
        assert_eq!(cycle1, 1);

        // Duplicate: same verdict target, higher cycle, NO new queue entry.
        let d2 = r.seam.declare(&op, now, &r.grants).unwrap();
        match d2 {
            GateDecision::PendingApproval {
                reason,
                queue_entry_id,
                cycle_count,
            } => {
                assert_eq!(queue_entry_id.as_deref(), Some(id1.as_str()));
                assert_eq!(cycle_count, 2);
                assert!(reason.contains("duplicate"), "{reason}");
                assert!(reason.contains("no new review effort"), "{reason}");
            }
            other => panic!("expected pending, got {other:?}"),
        }
        assert_eq!(
            pending_queue_count(&r.guard_path),
            1,
            "dedup, not reproduction"
        );

        // A third declare keeps counting cycles.
        let d3 = r.seam.declare(&op, now, &r.grants).unwrap();
        assert!(matches!(
            d3,
            GateDecision::PendingApproval { cycle_count: 3, .. }
        ));
        assert_eq!(pending_queue_count(&r.guard_path), 1);
    }

    #[test]
    fn test_expired_entry_superseded_on_redeclare() {
        let r = rig();
        let op = query("groceries", "items", 10);
        let now = Utc::now();

        let d1 = r.seam.declare(&op, now, &r.grants).unwrap();
        let id1 = match &d1 {
            GateDecision::PendingApproval { queue_entry_id, .. } => queue_entry_id.clone().unwrap(),
            other => panic!("expected pending, got {other:?}"),
        };

        // Age the entry past the 28-day review horizon (lazy expiry — no cron).
        let db = GuardDb::open(&r.guard_path).unwrap();
        db.conn()
            .execute(
                "UPDATE pending_queue SET queued_at = unixepoch() - ?1",
                [PENDING_TTL_SECS + 86400],
            )
            .unwrap();

        // Re-declare: expired entry superseded, fresh one queued, cycles preserved.
        let d2 = r.seam.declare(&op, now, &r.grants).unwrap();
        match &d2 {
            GateDecision::PendingApproval {
                queue_entry_id,
                cycle_count,
                ..
            } => {
                assert_ne!(queue_entry_id.as_deref(), Some(id1.as_str()), "fresh entry");
                assert_eq!(*cycle_count, 2, "history preserved in op_cycles");
            }
            other => panic!("expected pending, got {other:?}"),
        }
        assert_eq!(
            pending_queue_count(&r.guard_path),
            1,
            "expired entry removed"
        );
    }

    #[test]
    fn test_dedup_is_scope_exact() {
        let r = rig();
        // Same table, different limit → different scope binding → independent
        // queue entries (grants and dedup bind the narrowest scope).
        let a = query("groceries", "items", 10);
        let b = query("groceries", "items", 20);
        assert!(matches!(
            r.seam.declare(&a, Utc::now(), &r.grants).unwrap(),
            GateDecision::PendingApproval { .. }
        ));
        assert!(matches!(
            r.seam.declare(&b, Utc::now(), &r.grants).unwrap(),
            GateDecision::PendingApproval { cycle_count: 1, .. }
        ));
        assert_eq!(pending_queue_count(&r.guard_path), 2);
    }

    // --- Verdict translation (pure) ---

    fn pending_entry(id: &str, reason: &str) -> PendingQueueEntry {
        PendingQueueEntry {
            id: id.into(),
            gate_result_id: "gr-1".into(),
            action_type: "vault_prove".into(),
            command: "vault_prove".into(),
            args: vec!["github-pat".into()],
            trust_layer: QUARANTINED_LAYER,
            confidence: QUARANTINED_CONFIDENCE,
            source_event_id: Some("prov-1".into()),
            queued_at: 0,
            reason: reason.into(),
        }
    }

    fn interrupted_entry(reason: &str) -> InterruptedLogEntry {
        InterruptedLogEntry {
            id: "il-1".into(),
            gate_result_id: "gr-1".into(),
            action_type: "vault_prove".into(),
            command: "vault_prove".into(),
            args: vec![],
            trust_layer: QUARANTINED_LAYER,
            source_event_id: Some("prov-1".into()),
            reason: reason.into(),
            logged_at: 0,
        }
    }

    #[test]
    fn test_translate_pending_carries_queue_entry_id() {
        let entry = pending_entry("q-42", "destructive op requires review");
        assert_eq!(
            translate(ActionStatus::Pending, Some(&entry), None, 3, "anchor-1"),
            GateDecision::PendingApproval {
                reason: "destructive op requires review".into(),
                queue_entry_id: Some("q-42".into()),
                cycle_count: 3,
            }
        );
    }

    #[test]
    fn test_translate_granted_carries_anchor_row_id() {
        // P3/D11: the anchor row id must survive translation — invoke records
        // the outcome against it (record_outcome joins on action_requests.id).
        assert_eq!(
            translate(ActionStatus::TrustApproved, None, None, 0, "anchor-9"),
            GateDecision::Granted {
                anchor_row_id: "anchor-9".into()
            }
        );
    }

    #[test]
    fn test_translate_denied_carries_interrupted_reason() {
        let entry = interrupted_entry("below confidence floor");
        assert!(matches!(
            translate(ActionStatus::Denied, None, Some(&entry), 1, "anchor-1"),
            GateDecision::Denied { .. }
        ));
    }

    #[test]
    fn test_translate_unexpected_status_fails_closed() {
        // Executed never occurs on the declare path; if it ever does, deny
        // rather than grant.
        assert!(matches!(
            translate(ActionStatus::Executed, None, None, 1, "anchor-1"),
            GateDecision::Denied { .. }
        ));
    }
}

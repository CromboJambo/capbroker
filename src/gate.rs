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
    ActionStatus, AnnealingPipeline, ExecutionGate, GateConcierge,
    GateContext as MirrorGateContext, GuardDb, InterruptedLogEntry, PendingQueueEntry, TrustScore,
};
use serde_json::json;
use uuid::Uuid;

use crate::error::CapbrokerError;
use crate::operation::{contract_for, DisclosurePolicy, OpId, OperationContract, SideEffectPolicy};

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
    /// Gate proceeded; the server may declare the capability.
    Granted,
    /// Queued for human review via the mirror-guard PendingQueue. NO
    /// capability exists — the agent gets `pending_approval` and must wait
    /// for an operator to resolve the guard.db queue entry (resolution flow
    /// is future work; P1 delivers queued-for-review semantics only).
    PendingApproval {
        reason: String,
        queue_entry_id: Option<String>,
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

    /// Run one declare through the full canonical chain. Returns a verdict —
    /// gate-path failures (provenance anchor write, gate check) become
    /// `Denied` decisions, not transport errors: §5.3 says a declare that
    /// cannot satisfy the provenance check is *denied, not waived*, and a
    /// ledgerable denial beats an opaque RPC error. `Err` is reserved for
    /// broker-state corruption (mutex poisoning), which requires restart.
    pub fn declare(
        &self,
        op: &OpId,
        declared_at: DateTime<Utc>,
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

        // 2. D7 mapping — operation-level facts only.
        let policy = policy_for(&contract);

        // 3. Provenance anchor (§5.3). `source_node_id: None` is honest
        //    absence — no memory-graph node backs a declare. The row's status
        //    column is mirror-guard bookkeeping, NOT capbroker's verdict (the
        //    authoritative verdict lives in capbroker's ledger, §6 four-facts
        //    discipline; detection ≠ authorization).
        let provenance_id = Uuid::new_v4().to_string();
        let payload = serde_json::to_string(&json!({
            "op": op.name(),
            "scope": op.scope_binding(),
            "declared_at": declared_at.to_rfc3339(),
        }))
        .map_err(|e| CapbrokerError::Internal(format!("op payload serialization: {e}")))?;
        let pipeline = match AnnealingPipeline::new(&self.check_db) {
            Ok(p) => p,
            Err(e) => {
                return Ok(GateDecision::Denied {
                    reason: format!("guard infrastructure failure (fail-closed): {e}"),
                })
            }
        };
        if let Err(e) = pipeline.request_action(
            Some(provenance_id.clone()),
            None,
            op.name(),
            payload,
            policy.trust_layer,
            TrustScore::new(policy.confidence),
        ) {
            return Ok(GateDecision::Denied {
                reason: format!("guard infrastructure failure (fail-closed): {e}"),
            });
        }

        // 4. Canonical gate check under the D7 mapping. dry_run=false: P1 has
        //    no dry-run wire surface; the canonical gate supports one when a
        //    future phase wants it.
        let gate = ExecutionGate::new(&self.check_db, false, &self.path);
        let result = match gate.check(mirror_context(op, &policy, &provenance_id)) {
            Ok(r) => r,
            Err(e) => {
                return Ok(GateDecision::Denied {
                    reason: format!("guard infrastructure failure (fail-closed): {e}"),
                })
            }
        };

        // 5. Concierge enforcement — canonical verdict translation + durable
        //    persistence of Pending/Interrupted entries into guard.db.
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

        // 6. Verdict translation.
        Ok(translate(status, pending.as_ref(), interrupted.as_ref()))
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
) -> GateDecision {
    match status {
        ActionStatus::TrustApproved => GateDecision::Granted,
        ActionStatus::Pending => GateDecision::PendingApproval {
            reason: pending.map_or_else(|| "queued for review".into(), |e| e.reason.clone()),
            queue_entry_id: pending.map(|e| e.id.clone()),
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

    #[test]
    fn test_declare_vault_prove_grants_through_real_gate() {
        let dir = TempDir::new().unwrap();
        let seam = GateIntegration::open(dir.path().join("guard.db")).unwrap();
        let decision = seam.declare(&prove("github-pat"), Utc::now()).unwrap();
        assert_eq!(decision, GateDecision::Granted);
        // Granted PROVES the provenance anchor was written: the canonical gate
        // interrupts declares whose source_event_id has no action_requests row
        // (verify_provenance). No separate DB assertion needed.
    }

    #[test]
    fn test_declare_invalid_input_denied_before_any_anchor() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("guard.db");
        let seam = GateIntegration::open(&db_path).unwrap();
        let decision = seam.declare(&prove("../etc/shadow"), Utc::now()).unwrap();
        match decision {
            GateDecision::Denied { reason } => assert!(reason.contains("input schema")),
            other => panic!("expected denial, got {other:?}"),
        }
        // Pre-gate checks precede the anchor: no row may exist.
        let db = GuardDb::open(&db_path).unwrap();
        let conn = db.conn();
        let mut stmt = conn
            .prepare("SELECT COUNT(*) FROM action_requests")
            .unwrap();
        let count: i64 = stmt.query_row([], |row| row.get(0)).unwrap();
        assert_eq!(count, 0);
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
            translate(ActionStatus::Pending, Some(&entry), None),
            GateDecision::PendingApproval {
                reason: "destructive op requires review".into(),
                queue_entry_id: Some("q-42".into()),
            }
        );
    }

    #[test]
    fn test_translate_denied_carries_interrupted_reason() {
        let entry = interrupted_entry("below confidence floor");
        assert_eq!(
            translate(ActionStatus::Denied, None, Some(&entry)),
            GateDecision::Denied {
                reason: "below confidence floor".into()
            }
        );
    }

    #[test]
    fn test_translate_unexpected_status_fails_closed() {
        // Executed never occurs on the declare path; if it ever does, deny
        // rather than grant.
        assert!(matches!(
            translate(ActionStatus::Executed, None, None),
            GateDecision::Denied { .. }
        ));
    }
}

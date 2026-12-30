//! Execution gate seam (spec §5.3, §12).
//!
//! P0: internal policy check at this seam — registered contract + valid input
//! schema + non-destructive side effect → Granted. P1 swaps the body for
//! mirror-guard `ExecutionGate::check` under the D7 field mapping; call sites
//! and the `GateContext` shape do not change.
//!
//! **D7 separation (non-negotiable, spec §5.3):** `GateContext` carries
//! operation-level policy facts ONLY. No session identity material — no keys,
//! fingerprints, peer-credential data, or token state — crosses into the
//! gate, and a gate verdict is never treated as proof of caller
//! authentication. Authentication answers "who is calling"; the gate answers
//! "may this operation proceed"; the two share no fields, no mapping table,
//! and no trust derivation.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::operation::{contract_for, OpId, SideEffectPolicy};

/// Operation-level facts for a gate check. Deliberately contains nothing but
/// the operation itself, its declaration time, and audit metadata (D7).
#[derive(Debug)]
pub struct GateContext<'a> {
    /// The declared operation (what is being asked for).
    pub op: &'a OpId,
    /// When the capability was declared — provenance anchor for P1 annealing.
    pub declared_at: DateTime<Utc>,
    /// Cross-system audit metadata (spec §8). Logged, never an authorization
    /// input.
    #[allow(dead_code)]
    pub correlation_id: Option<Uuid>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GateDecision {
    Granted,
    Denied { reason: String },
    // PendingApproval is reserved for P1 (mirror-guard concierge); P0 never
    // returns it — destructive ops fail closed instead.
}

/// P0 gate policy at the mirror-guard seam:
/// registered contract + valid input schema + non-destructive side effect.
pub fn check(ctx: &GateContext) -> GateDecision {
    let Some(contract) = contract_for(ctx.op) else {
        return GateDecision::Denied {
            reason: format!("unregistered operation: {}", ctx.op.name()),
        };
    };
    if contract.side_effect == SideEffectPolicy::Destructive {
        // P0 has no concierge/PendingQueue; destructive ops fail closed.
        return GateDecision::Denied {
            reason: "destructive operations require PendingApproval (P1)".into(),
        };
    }
    if let Err(e) = ctx.op.validate() {
        return GateDecision::Denied {
            reason: format!("input schema violation: {e}"),
        };
    }
    GateDecision::Granted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_for(op: &OpId) -> GateContext<'_> {
        GateContext {
            op,
            declared_at: Utc::now(),
            correlation_id: None,
        }
    }

    #[test]
    fn test_valid_op_is_granted() {
        let op = OpId::VaultProve {
            secret_name: "github-pat".into(),
        };
        assert_eq!(check(&ctx_for(&op)), GateDecision::Granted);
    }

    #[test]
    fn test_invalid_input_is_denied_not_waived() {
        let op = OpId::VaultProve {
            secret_name: "../etc/shadow".into(),
        };
        match check(&ctx_for(&op)) {
            GateDecision::Denied { reason } => assert!(reason.contains("input schema")),
            other => panic!("expected denial, got {other:?}"),
        }
    }
}

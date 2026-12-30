//! Typed operations (spec §5): closed `OpId` enum + per-op OperationContract.
//!
//! The broker exposes **operations**, never a generic string interface or
//! oracle. Unknown or unregistered ops are denied, never guessed (§9.5).

use serde::{Deserialize, Serialize};

/// Closed enum of typed operations registered at build time (spec §5.1).
///
/// Each variant carries its own narrowest binding — for P0 the scope IS the
/// op payload (`VaultProve` binds one secret name); multi-field scopes arrive
/// with P2 adapters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OpId {
    /// Proof-of-access to a vault secret; the value never leaves the broker.
    VaultProve { secret_name: String },
}

impl OpId {
    /// Stable registry name (ledger + gate diagnostics).
    pub fn name(&self) -> &'static str {
        match self {
            OpId::VaultProve { .. } => "vault_prove",
        }
    }

    /// The narrowest binding this op carries — audit field and proof-receipt
    /// component (spec §7).
    pub fn scope_binding(&self) -> String {
        match self {
            OpId::VaultProve { secret_name } => secret_name.clone(),
        }
    }

    /// Input schema validation, run before the gate and before execution.
    ///
    /// VaultProve names map to filesystem paths, so the charset is deliberately
    /// narrow: path-traversal defense in depth (the adapter re-checks
    /// containment via canonicalization regardless).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            OpId::VaultProve { secret_name } => {
                if secret_name.is_empty() || secret_name.len() > 128 {
                    return Err("secret_name must be 1..=128 chars".into());
                }
                // Bare dot components can never be valid secret names; the
                // charset below already excludes '/', but reject explicitly.
                if secret_name == "." || secret_name == ".." {
                    return Err("secret_name may not be a bare dot component".into());
                }
                if !secret_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    return Err("secret_name may contain only [A-Za-z0-9._-]".into());
                }
                Ok(())
            }
        }
    }
}

/// What the agent is allowed to receive back (spec §5.2). The agent never
/// automatically receives the raw result of an operation — that is the
/// baseline guarantee, not an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosurePolicy {
    /// e.g. AppFill: credential goes to the app field, never to the agent.
    NeverDisclose,
    /// e.g. VaultProve: keyed digest + metadata only.
    ProofOnly,
    /// Schema-filtered fields only.
    RedactedOutput,
    /// Explicit per-op opt-in; requires gate justification (P1+).
    FullResult,
}

/// What the operation does to the world (spec §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectPolicy {
    ReadOnly,
    Idempotent,
    /// Requires PendingApproval via mirror-guard concierge (P1).
    Destructive,
}

/// Full contract per OpId (spec §5.2): typed ops prevent arbitrary command
/// execution but do NOT by themselves prevent information extraction through
/// legitimate operations — hence the contract layer.
#[derive(Debug, Clone, Copy)]
pub struct OperationContract {
    pub disclosure: DisclosurePolicy,
    pub side_effect: SideEffectPolicy,
}

/// Closed contract registry. Unknown op → `None` → deny (§9.5 fail-closed).
pub fn contract_for(op: &OpId) -> Option<OperationContract> {
    match op {
        OpId::VaultProve { .. } => Some(OperationContract {
            disclosure: DisclosurePolicy::ProofOnly,
            side_effect: SideEffectPolicy::ReadOnly,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prove(name: &str) -> OpId {
        OpId::VaultProve {
            secret_name: name.into(),
        }
    }

    #[test]
    fn test_validate_accepts_plain_names() {
        assert!(prove("github-pat").validate().is_ok());
        assert!(prove("db_url.1").validate().is_ok());
        assert!(prove("a_b-c9").validate().is_ok());
    }

    #[test]
    fn test_validate_rejects_path_traversal() {
        assert!(prove("../etc/passwd").validate().is_err());
        assert!(prove("a/b").validate().is_err());
        assert!(prove("..").validate().is_err());
        assert!(prove("").validate().is_err());
    }

    #[test]
    fn test_validate_rejects_overlong_names() {
        let long = "x".repeat(129);
        assert!(prove(&long).validate().is_err());
        let ok = "x".repeat(128);
        assert!(prove(&ok).validate().is_ok());
    }

    #[test]
    fn test_contract_registry_covers_all_variants() {
        // Every OpId variant must have a registered contract (fail-closed:
        // an unregistered op is denied, but that should be a build-time bug,
        // not a runtime surprise).
        let all = vec![prove("fixture")];
        for op in &all {
            assert!(
                contract_for(op).is_some(),
                "missing contract for {}",
                op.name()
            );
        }
    }

    #[test]
    fn test_vault_prove_contract_is_proof_only_read_only() {
        let contract = contract_for(&prove("fixture")).expect("registered");
        assert_eq!(contract.disclosure, DisclosurePolicy::ProofOnly);
        assert_eq!(contract.side_effect, SideEffectPolicy::ReadOnly);
    }

    #[test]
    fn test_opid_serde_round_trip_is_tagged() {
        let op = prove("github-pat");
        let json = serde_json::to_value(&op).unwrap();
        assert_eq!(json["op"], "vault_prove");
        assert_eq!(json["secret_name"], "github-pat");
        let back: OpId = serde_json::from_value(json).unwrap();
        assert_eq!(back, op);
    }
}

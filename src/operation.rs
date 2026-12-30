//! Typed operations (spec §5): closed `OpId` enum + per-op OperationContract.
//!
//! The broker exposes **operations**, never a generic string interface or
//! oracle. Unknown or unregistered ops are denied, never guessed (§9.5).

use serde::{Deserialize, Serialize};

/// Maximum rows a single `DbQuery` may return. The adapter re-checks this
/// regardless of what the op payload claims (defense in depth).
pub const MAX_DB_QUERY_LIMIT: u32 = 100;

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
    /// Bounded read against an operator-allowlisted user database (P2, spec
    /// §11). `database` is a KEY into the allowlist config — never a path.
    /// The adapter opens read-only, selects only allowlisted columns, and
    /// binds the limit as a SQL parameter. Delivery is schema-filtered
    /// (`RedactedOutput`); results reach the agent only through the
    /// approval-resolution flow (future work — declares pend at the gate).
    DbQuery {
        database: String,
        table: String,
        limit: u32,
    },
    /// Hand a vault secret to the user's clipboard for pasting into an app
    /// (P2, D10). The value never returns to the agent (`NeverDisclose`);
    /// the broker copies it, schedules a bounded auto-clear, and returns only
    /// the proof receipt. `app`/`field` are audit labels (identifier charset)
    /// naming the intended destination — under clipboard handoff they bind
    /// the D9 grant scope, they do not address a field mechanically.
    AppFill {
        app: String,
        field: String,
        secret_name: String,
    },
}

impl OpId {
    /// Stable registry name (ledger + gate diagnostics).
    pub fn name(&self) -> &'static str {
        match self {
            OpId::VaultProve { .. } => "vault_prove",
            OpId::DbQuery { .. } => "db_query",
            OpId::AppFill { .. } => "app_fill",
        }
    }

    /// The narrowest binding this op carries — audit field and proof-receipt
    /// component (spec §7). Multi-field bindings serialize canonically; the
    /// `:` separator is excluded from identifier charsets, so the encoding
    /// is injective (no two distinct ops share a scope string).
    pub fn scope_binding(&self) -> String {
        match self {
            OpId::VaultProve { secret_name } => secret_name.clone(),
            OpId::DbQuery {
                database,
                table,
                limit,
            } => format!("{database}:{table}:{limit}"),
            // The exact triple binds the D9 grant: a grant for (github,
            // password, x) does not elevate a fill of (gmail, totp, y).
            OpId::AppFill {
                app,
                field,
                secret_name,
            } => format!("{app}:{field}:{secret_name}"),
        }
    }

    /// Input schema validation, run before the gate and before execution.
    ///
    /// VaultProve names map to filesystem paths, so the charset is deliberately
    /// narrow: path-traversal defense in depth (the adapter re-checks
    /// containment via canonicalization regardless). DbQuery identifiers are
    /// matched by exact equality against the operator allowlist — the charset
    /// check keeps SQL quoting unambiguous as a second layer.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            OpId::VaultProve { secret_name } => check_identifier(secret_name, "secret_name"),
            OpId::DbQuery {
                database,
                table,
                limit,
            } => {
                check_identifier(database, "database")?;
                check_identifier(table, "table")?;
                if *limit < 1 || *limit > MAX_DB_QUERY_LIMIT {
                    return Err(format!(
                        "limit must be 1..={MAX_DB_QUERY_LIMIT}, got {limit}"
                    ));
                }
                Ok(())
            }
            // App/field are labels, not addresses — but they ride the scope
            // binding, the ledger, and the gate payload, so they carry the
            // same identifier discipline (injective scope, safe display).
            OpId::AppFill {
                app,
                field,
                secret_name,
            } => {
                check_identifier(app, "app")?;
                check_identifier(field, "field")?;
                check_identifier(secret_name, "secret_name")
            }
        }
    }
}

/// Shared identifier charset: ASCII alphanumerics plus `._-`, bounded length,
/// bare dot components rejected (path-traversal defense). Public because the
/// DB allowlist validator applies the same discipline to operator-supplied
/// keys/columns (they are quoted into SQL — the charset keeps quoting
/// unambiguous).
pub fn check_identifier(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("{field} must be 1..=128 chars"));
    }
    if value == "." || value == ".." {
        return Err(format!("{field} may not be a bare dot component"));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("{field} may contain only [A-Za-z0-9._-]"));
    }
    Ok(())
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
        OpId::DbQuery { .. } => Some(OperationContract {
            // Schema-filtered delivery (spec §5.2): the allowlisted column
            // subset IS the filter; anything else is withheld. Read-only —
            // the adapter opens the database with SQLITE_OPEN_READ_ONLY.
            disclosure: DisclosurePolicy::RedactedOutput,
            side_effect: SideEffectPolicy::ReadOnly,
        }),
        OpId::AppFill { .. } => Some(OperationContract {
            // The credential goes to the clipboard for the human to paste;
            // nothing about its value returns to the agent (D10). Not
            // read-only — the handoff writes the session clipboard — so the
            // D7 mapping tiers it to review: every fill grant is a human
            // decision with a bounded window.
            disclosure: DisclosurePolicy::NeverDisclose,
            side_effect: SideEffectPolicy::Idempotent,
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

    fn query(database: &str, table: &str, limit: u32) -> OpId {
        OpId::DbQuery {
            database: database.into(),
            table: table.into(),
            limit,
        }
    }

    fn fill(app: &str, field: &str, secret: &str) -> OpId {
        OpId::AppFill {
            app: app.into(),
            field: field.into(),
            secret_name: secret.into(),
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
        let all = vec![
            prove("fixture"),
            query("groceries", "items", 10),
            fill("github", "password", "gh-pat"),
        ];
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
    fn test_db_query_contract_is_redacted_output_read_only() {
        let contract = contract_for(&query("groceries", "items", 10)).expect("registered");
        assert_eq!(contract.disclosure, DisclosurePolicy::RedactedOutput);
        assert_eq!(contract.side_effect, SideEffectPolicy::ReadOnly);
    }

    #[test]
    fn test_db_query_validate_accepts_plain_identifiers() {
        assert!(query("groceries", "items", 10).validate().is_ok());
        assert!(query("db_1", "tbl-2.x", MAX_DB_QUERY_LIMIT)
            .validate()
            .is_ok());
        assert!(query("g", "t", 1).validate().is_ok());
    }

    #[test]
    fn test_db_query_validate_rejects_bad_input() {
        assert!(query("../etc", "items", 10).validate().is_err());
        assert!(query("groceries", "a/b", 10).validate().is_err());
        assert!(query("groceries", "..", 10).validate().is_err());
        assert!(query("", "items", 10).validate().is_err());
        // Limit bounds: zero and over-max are schema violations even though
        // the struct would hold them (the adapter re-checks regardless).
        assert!(query("groceries", "items", 0).validate().is_err());
        assert!(query("groceries", "items", MAX_DB_QUERY_LIMIT + 1)
            .validate()
            .is_err());
    }

    #[test]
    fn test_db_query_scope_binding_is_injective() {
        // ':' is excluded from identifier charsets, so distinct ops never
        // share a scope string (proof receipts bind to it — spec §7).
        let a = query("groceries", "items", 10);
        let b = query("groceries", "items:10", 1); // ':' in table → invalid op, but scope differs anyway
        assert_ne!(a.scope_binding(), b.scope_binding());
        assert_eq!(a.scope_binding(), "groceries:items:10");
        assert_ne!(
            query("g", "t", 1).scope_binding(),
            query("g", "t", 2).scope_binding()
        );
    }

    #[test]
    fn test_db_query_serde_round_trip_is_tagged() {
        let op = query("groceries", "items", 10);
        let json = serde_json::to_value(&op).unwrap();
        assert_eq!(json["op"], "db_query");
        assert_eq!(json["database"], "groceries");
        assert_eq!(json["table"], "items");
        assert_eq!(json["limit"], 10);
        let back: OpId = serde_json::from_value(json).unwrap();
        assert_eq!(back, op);
    }

    #[test]
    fn test_app_fill_contract_is_never_disclose_idempotent() {
        let contract = contract_for(&fill("github", "password", "gh-pat")).expect("registered");
        assert_eq!(contract.disclosure, DisclosurePolicy::NeverDisclose);
        assert_eq!(contract.side_effect, SideEffectPolicy::Idempotent);
    }

    #[test]
    fn test_app_fill_scope_binds_exact_triple() {
        // D9 grants bind (op, scope): any of the three fields differing must
        // produce a different scope string. ':' is excluded from the
        // identifier charset, so the encoding is injective.
        let base = fill("github", "password", "gh-pat");
        assert_eq!(base.scope_binding(), "github:password:gh-pat");
        assert_ne!(
            base.scope_binding(),
            fill("gmail", "password", "gh-pat").scope_binding()
        );
        assert_ne!(
            base.scope_binding(),
            fill("github", "totp", "gh-pat").scope_binding()
        );
        assert_ne!(
            base.scope_binding(),
            fill("github", "password", "other").scope_binding()
        );
    }

    #[test]
    fn test_app_fill_validate_rejects_bad_labels() {
        // Labels ride the scope binding and ledger display: identifier
        // discipline applies (no spaces, no control chars, bounded length).
        assert!(fill("github", "password", "gh-pat").validate().is_ok());
        assert!(fill("Google Chrome", "password", "x").validate().is_err());
        assert!(fill("github", "pass word", "x").validate().is_err());
        assert!(fill("github", "password", "../escape").validate().is_err());
        assert!(fill("", "password", "x").validate().is_err());
    }

    #[test]
    fn test_app_fill_serde_round_trip_is_tagged() {
        let op = fill("github", "password", "gh-pat");
        let json = serde_json::to_value(&op).unwrap();
        assert_eq!(json["op"], "app_fill");
        assert_eq!(json["app"], "github");
        assert_eq!(json["field"], "password");
        assert_eq!(json["secret_name"], "gh-pat");
        let back: OpId = serde_json::from_value(json).unwrap();
        assert_eq!(back, op);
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

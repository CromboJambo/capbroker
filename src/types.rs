//! Wire types: JSON-RPC envelopes and per-method params/results.
//!
//! Shapes are mirrored exactly in `capbroker-client` (D8: wire types match
//! daemon envelopes exactly). Newline-framed JSON-RPC 2.0 over the Unix
//! socket; one request line in, one response line out.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ledger::LedgerEvent;
use crate::operation::OpId;

// ---- envelopes ----

#[derive(Debug, Deserialize)]
pub struct RpcRequest {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct RpcResponse {
    pub jsonrpc: &'static str,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorBody>,
}

#[derive(Debug, Serialize)]
pub struct RpcErrorBody {
    pub code: i32,
    pub message: String,
}

impl RpcResponse {
    pub fn ok(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: serde_json::Value, code: i32, message: String) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(RpcErrorBody { code, message }),
        }
    }
}

// ---- system.status ----

#[derive(Debug, Serialize)]
pub struct StatusResult {
    pub version: String,
    pub uptime_secs: u64,
    pub sessions_active: usize,
    pub ledger_seq: u64,
}

// ---- session.challenge / session.open / session.revoke ----

#[derive(Debug, Deserialize)]
pub struct ChallengeParams {
    pub agent_id: String,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResult {
    pub challenge_hex: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
pub struct OpenSessionParams {
    pub agent_id: String,
    pub signature_hex: String,
    /// Optional requested TTL; bounded to [900, 86400] seconds (D6).
    /// Omitted → daemon default.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct OpenSessionResult {
    pub session_token: String,
    pub session_id: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeParams {
    pub session_token: String,
}

#[derive(Debug, Serialize)]
pub struct RevokeResult {
    pub revoked: bool,
}

// ---- capability.declare / capability.invoke ----

#[derive(Debug, Deserialize)]
pub struct DeclareParams {
    pub session_token: String,
    pub op: OpId,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Default true (spec §5.3): consumed on successful invoke.
    #[serde(default)]
    pub one_shot: Option<bool>,
    /// Audit metadata only (spec §8) — never an authorization input.
    #[serde(default)]
    pub correlation_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct DeclareResult {
    /// Absent unless the gate denied or queued for review.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub capability_id: Option<String>,
    /// `"granted"`, `"pending_approval"` (P1: queued via mirror-guard
    /// concierge — no capability exists), or `"denied"`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct InvokeParams {
    pub session_token: String,
    pub capability_id: Uuid,
    #[serde(default)]
    pub correlation_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct InvokeResult {
    pub proof: ProofView,
    /// Disclosure policy applied (spec §5.2): `proof_only` or `redacted_output`
    /// (D9 delivery).
    pub disclosure: String,
    /// Schema-filtered payload for RedactedOutput contracts (D9):
    /// `{columns, rows}` over the allowlisted column subset. Absent for
    /// ProofOnly — the proof IS the delivery.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub data: Option<serde_json::Value>,
}

/// The proof object delivered to the agent (spec §7). Contains no secret-
/// derived bytes: the digest is an HMAC over an operation receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofView {
    pub op: OpId,
    /// RFC 3339 UTC timestamp of the invoke.
    pub used_at: String,
    /// Hex HMAC-SHA256 digest (D5: keyed, never plain SHA-256 of a secret).
    pub digest_hex: String,
    pub session_id: String,
    /// Ledger position of the ResultDelivered event.
    pub seq: u64,
}

// ---- proof.verify ----

#[derive(Debug, Deserialize)]
pub struct VerifyParams {
    pub session_token: String,
    pub digest_hex: String,
}

#[derive(Debug, Serialize)]
pub struct VerifyResult {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub op: Option<OpId>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub seq: Option<u64>,
}

// ---- ledger.tail ----

#[derive(Debug, Deserialize)]
pub struct LedgerTailParams {
    pub session_token: String,
    #[serde(default)]
    pub limit: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct LedgerTailResult {
    pub events: Vec<LedgerEvent>,
}

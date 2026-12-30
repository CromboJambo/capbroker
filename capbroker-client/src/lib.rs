//! Typed client for the capbroker capability broker (D8, riod-client pattern).
//!
//! Newline-framed JSON-RPC 2.0 over a Unix socket. Wire types mirror the
//! daemon envelopes exactly (`capbroker/src/types.rs`). Synchronous API; each
//! call writes exactly one request line and reads exactly one response line —
//! never waits for EOF (the riod client pitfall).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

// ---- error taxonomy (mirror of the daemon) ----

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("malformed broker response: {0}")]
    BadEnvelope(String),
    #[error("broker error {code}: {message}")]
    Rpc { code: i32, message: String },
}

impl ClientError {
    /// The JSON-RPC application code, if this is a broker-side error.
    pub fn code(&self) -> Option<i32> {
        match self {
            Self::Rpc { code, .. } => Some(*code),
            _ => None,
        }
    }
}

/// capbroker application error codes (mirror of `capbroker::error`).
pub const CODE_SESSION_INVALID: i32 = -32001;
pub const CODE_PEER_MISMATCH: i32 = -32002;
pub const CODE_DENIED: i32 = -32003;
pub const CODE_NOT_FOUND: i32 = -32004;
pub const CODE_ADAPTER: i32 = -32005;
pub const CODE_EXPIRY_OUT_OF_BOUNDS: i32 = -32006;

// ---- wire types (mirror daemon src/types.rs + src/operation.rs exactly) ----

/// Closed enum of typed operations — mirrors `capbroker::operation::OpId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OpId {
    /// Proof-of-access to a vault secret; the value never leaves the broker.
    VaultProve { secret_name: String },
    /// Bounded read against an operator-allowlisted user database (P2).
    /// `database` is a KEY into the allowlist config — never a path.
    /// Mirrors `capbroker::operation::OpId::DbQuery`.
    DbQuery {
        database: String,
        table: String,
        limit: u32,
    },
    /// Hand a vault secret to the user's clipboard for pasting (P2, D10).
    /// The value never returns to the agent; only the proof receipt does.
    /// Mirrors `capbroker::operation::OpId::AppFill`.
    AppFill {
        app: String,
        field: String,
        secret_name: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusInfo {
    pub version: String,
    pub uptime_secs: u64,
    pub sessions_active: usize,
    pub ledger_seq: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChallengeInfo {
    pub challenge_hex: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SessionInfo {
    pub session_token: String,
    pub session_id: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeclareInfo {
    #[serde(default)]
    pub capability_id: Option<String>,
    /// `"granted"`, `"pending_approval"` (P1: queued via mirror-guard
    /// concierge — no capability exists), or `"denied"`.
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InvokeInfo {
    pub proof: ProofInfo,
    /// Disclosure policy applied (`proof_only` or `redacted_output`, D9).
    pub disclosure: String,
    /// RedactedOutput delivery (D9): `{columns, rows}` over the allowlisted
    /// column subset. Absent for proof-only invokes.
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProofInfo {
    pub op: OpId,
    pub used_at: String,
    pub digest_hex: String,
    pub session_id: String,
    pub seq: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyInfo {
    pub verified: bool,
    #[serde(default)]
    pub op: Option<OpId>,
    #[serde(default)]
    pub used_at: Option<String>,
    #[serde(default)]
    pub seq: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LedgerTailInfo {
    pub events: Vec<Value>,
}

#[derive(Serialize)]
struct RpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: Value,
}

#[derive(Deserialize)]
struct RpcEnvelope {
    #[serde(default)]
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[allow(dead_code)]
    id: Value,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<RpcErrorBody>,
}

#[derive(Deserialize)]
struct RpcErrorBody {
    code: i32,
    message: String,
}

// ---- client ----

pub struct CapbrokerClient {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    next_id: u64,
}

impl CapbrokerClient {
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(socket_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let reader = BufReader::new(stream.try_clone()?);
        Ok(Self {
            stream,
            reader,
            next_id: 0,
        })
    }

    /// Override the per-call read timeout (default 10s).
    pub fn with_read_timeout(self, timeout: Duration) -> Self {
        // Best-effort: a failed set just leaves the default in place.
        let _ = self.stream.set_read_timeout(Some(timeout));
        self
    }

    /// Raw call: returns the `result` payload or maps the broker error.
    pub fn raw_call(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        self.next_id += 1;
        let req = RpcRequest {
            jsonrpc: "2.0",
            id: self.next_id,
            method,
            params,
        };
        let mut line = serde_json::to_vec(&req)?;
        line.push(b'\n');
        self.stream.write_all(&line)?;
        self.stream.flush()?;

        // Read exactly ONE response line. Never wait for EOF — the server
        // keeps the connection open (riod client pitfall).
        let mut resp = String::new();
        let n = self.reader.read_line(&mut resp)?;
        if n == 0 {
            return Err(ClientError::BadEnvelope(
                "broker closed the connection".into(),
            ));
        }
        let env: RpcEnvelope = serde_json::from_str(resp.trim())?;
        if let Some(err) = env.error {
            return Err(ClientError::Rpc {
                code: err.code,
                message: err.message,
            });
        }
        env.result
            .ok_or_else(|| ClientError::BadEnvelope("response had neither result nor error".into()))
    }

    // ---- typed methods ----

    pub fn system_status(&mut self) -> Result<StatusInfo, ClientError> {
        Ok(serde_json::from_value(
            self.raw_call("system.status", json!({}))?,
        )?)
    }

    pub fn session_challenge(&mut self, agent_id: &str) -> Result<ChallengeInfo, ClientError> {
        let params = json!({ "agent_id": agent_id });
        Ok(serde_json::from_value(
            self.raw_call("session.challenge", params)?,
        )?)
    }

    pub fn session_open(
        &mut self,
        agent_id: &str,
        signature_hex: &str,
        ttl_secs: Option<u64>,
    ) -> Result<SessionInfo, ClientError> {
        let mut params = json!({ "agent_id": agent_id, "signature_hex": signature_hex });
        if let Some(ttl) = ttl_secs {
            params["ttl_secs"] = json!(ttl);
        }
        Ok(serde_json::from_value(
            self.raw_call("session.open", params)?,
        )?)
    }

    /// Convenience: challenge → sign with the agent's Ed25519 secret key →
    /// open. Requires the `signing` feature (default on).
    #[cfg(feature = "signing")]
    pub fn open_session_signed(
        &mut self,
        agent_id: &str,
        secret_key: &[u8; 32],
        ttl_secs: Option<u64>,
    ) -> Result<SessionInfo, ClientError> {
        let challenge = self.session_challenge(agent_id)?;
        let signature = sign_challenge(secret_key, &challenge.challenge_hex)?;
        self.session_open(agent_id, &signature, ttl_secs)
    }

    pub fn session_revoke(&mut self, session_token: &str) -> Result<(), ClientError> {
        let params = json!({ "session_token": session_token });
        self.raw_call("session.revoke", params)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn capability_declare(
        &mut self,
        session_token: &str,
        op: &OpId,
        ttl_secs: Option<u64>,
        one_shot: Option<bool>,
        correlation_id: Option<String>,
    ) -> Result<DeclareInfo, ClientError> {
        let mut params = json!({ "session_token": session_token, "op": op });
        if let Some(ttl) = ttl_secs {
            params["ttl_secs"] = json!(ttl);
        }
        if let Some(one) = one_shot {
            params["one_shot"] = json!(one);
        }
        if let Some(cid) = correlation_id {
            params["correlation_id"] = json!(cid);
        }
        Ok(serde_json::from_value(
            self.raw_call("capability.declare", params)?,
        )?)
    }

    pub fn capability_invoke(
        &mut self,
        session_token: &str,
        capability_id: &str,
    ) -> Result<InvokeInfo, ClientError> {
        let params = json!({
            "session_token": session_token,
            "capability_id": capability_id,
        });
        Ok(serde_json::from_value(
            self.raw_call("capability.invoke", params)?,
        )?)
    }

    pub fn proof_verify(
        &mut self,
        session_token: &str,
        digest_hex: &str,
    ) -> Result<VerifyInfo, ClientError> {
        let params = json!({ "session_token": session_token, "digest_hex": digest_hex });
        Ok(serde_json::from_value(
            self.raw_call("proof.verify", params)?,
        )?)
    }

    pub fn ledger_tail(
        &mut self,
        session_token: &str,
        limit: Option<u64>,
    ) -> Result<LedgerTailInfo, ClientError> {
        let mut params = json!({ "session_token": session_token });
        if let Some(limit) = limit {
            params["limit"] = json!(limit);
        }
        Ok(serde_json::from_value(
            self.raw_call("ledger.tail", params)?,
        )?)
    }
}

/// Sign a challenge nonce (hex) with an Ed25519 secret key; returns the hex
/// signature. The nonce is signed as raw bytes, per spec §4.1.
#[cfg(feature = "signing")]
pub fn sign_challenge(secret_key: &[u8; 32], nonce_hex: &str) -> Result<String, ClientError> {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(secret_key);
    let nonce = hex::decode(nonce_hex)
        .map_err(|e| ClientError::BadEnvelope(format!("challenge is not hex: {e}")))?;
    Ok(hex::encode(sk.sign(&nonce).to_bytes()))
}

/// Derive the registered public key (hex) for an agent secret key — used to
/// populate the out-of-band agents registry (§4.1.1).
#[cfg(feature = "signing")]
pub fn public_key_hex(secret_key: &[u8; 32]) -> String {
    hex::encode(
        ed25519_dalek::SigningKey::from_bytes(secret_key)
            .verifying_key()
            .as_bytes(),
    )
}

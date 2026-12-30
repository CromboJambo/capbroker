//! Socket server and method dispatch (spec §9, §12).
//!
//! Threading model: one std thread per connection; dispatch is fully
//! synchronous (ledger fsync + age decryption are blocking by nature at P0
//! volume). No async runtime, so the "MutexGuard held across await" hazard
//! class does not exist. Locks are scoped inside handlers and never held
//! during adapter execution.
//!
//! Fail-closed rules enforced here:
//! - every failure path maps to a deny (error taxonomy in `crate::error`)
//! - unknown methods → `-32601`; unregistered ops → denied at the gate
//! - a session whose ledger write fails is revoked immediately (§6: no
//!   unaudited sessions)
//! - peer-credential binding is checked on EVERY authenticated request

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zeroize::Zeroize;

use crate::adapters::clipboard::ClipboardHandoff;
use crate::adapters::db::{DbAdapter, QueryRows};
use crate::adapters::vault::VaultAdapter;
use crate::capability::CapabilityStore;
use crate::error::{CapbrokerError, CODE_PARSE_ERROR};
use crate::gate::{GateDecision, GateIntegration};
use crate::grants::GrantStore;
use crate::ledger::{EventPayload, Ledger};
use crate::operation::{contract_for, DisclosurePolicy, OpId};
use crate::proof::{receipt_bytes, ProofKey};
use crate::session::{PeerBind, SessionManager};
use crate::types::*;
use crate::VERSION;

/// DoS hygiene cap on a single request line (socket is 0600 regardless).
const MAX_REQUEST_LINE: usize = 1 << 20; // 1 MiB
/// Idle connection reaper.
const CONNECTION_READ_TIMEOUT_SECS: u64 = 300;

pub struct Config {
    /// Daemon-wide default session TTL (D6-bounded; per-request override
    /// allowed within [900, 86400] at `session.open`).
    pub default_session_ttl_secs: u64,
}

pub struct ServerState {
    pub config: Config,
    pub sessions: Mutex<SessionManager>,
    pub capabilities: Mutex<CapabilityStore>,
    pub ledger: Mutex<Ledger>,
    pub vault: VaultAdapter,
    /// P2 DB-query adapter (operator allowlist; `None` = fail-closed deny).
    pub db: DbAdapter,
    /// D9 grant store — capbroker-owned authorization state (pre-grants +
    /// cycle counts), separate from guard.db: detection ≠ authorization.
    pub grants: GrantStore,
    /// D10 clipboard handoff for AppFill: bounded auto-clear window.
    pub clipboard: std::sync::Arc<ClipboardHandoff>,
    pub proof_key: ProofKey,
    /// P1: canonical mirror-guard seam (D1/D7). Opened fail-closed at startup.
    pub gate: GateIntegration,
    pub started: Instant,
}

impl ServerState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        sessions: SessionManager,
        capabilities: CapabilityStore,
        ledger: Ledger,
        vault: VaultAdapter,
        db: DbAdapter,
        grants: GrantStore,
        clipboard: std::sync::Arc<ClipboardHandoff>,
        proof_key: ProofKey,
        gate: GateIntegration,
    ) -> Self {
        Self {
            config,
            sessions: Mutex::new(sessions),
            capabilities: Mutex::new(capabilities),
            ledger: Mutex::new(ledger),
            vault,
            db,
            grants,
            clipboard,
            proof_key,
            gate,
            started: Instant::now(),
        }
    }
}

/// A poisoned mutex means a handler panicked mid-critical-section; the broker
/// is in an inconsistent state. Fail closed rather than serve on corrupt
/// state (the process should be restarted by its supervisor).
fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, CapbrokerError> {
    m.lock().map_err(|_| {
        CapbrokerError::Internal(
            "state mutex poisoned — broker in inconsistent state, restart required".into(),
        )
    })
}

/// Dispatch one request line to a serialized response line (including '\n').
pub fn dispatch(state: &ServerState, peer: &PeerBind, line: &str) -> String {
    let req: RpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            return serialize(&RpcResponse::err(
                Value::Null,
                CODE_PARSE_ERROR,
                format!("parse error: {e}"),
            ))
        }
    };
    serialize(&handle_req(state, peer, req))
}

fn handle_req(state: &ServerState, peer: &PeerBind, req: RpcRequest) -> RpcResponse {
    let id = req.id.clone();
    match handle(state, peer, &req.method, req.params) {
        Ok(value) => RpcResponse::ok(id, value),
        Err(err) => {
            tracing::debug!(method = %req.method, code = err.code(), error = %err, "request failed");
            RpcResponse::err(id, err.code(), err.to_string())
        }
    }
}

fn serialize(resp: &RpcResponse) -> String {
    let mut s = serde_json::to_string(resp)
        .expect("response serialization is infallible for Value payloads");
    s.push('\n');
    s
}

fn parse_params<T: serde::de::DeserializeOwned>(params: Value) -> Result<T, CapbrokerError> {
    serde_json::from_value(params).map_err(|e| CapbrokerError::InvalidParams(e.to_string()))
}

fn handle(
    state: &ServerState,
    peer: &PeerBind,
    method: &str,
    params: Value,
) -> Result<Value, CapbrokerError> {
    match method {
        "system.status" => Ok(status_result(state)),
        "session.challenge" => handle_challenge(state, peer, params),
        "session.open" => handle_open(state, peer, params),
        "session.revoke" => handle_revoke(state, peer, params),
        "capability.declare" => handle_declare(state, peer, params),
        "capability.invoke" => handle_invoke(state, peer, params),
        "proof.verify" => handle_proof_verify(state, peer, params),
        "ledger.tail" => handle_ledger_tail(state, peer, params),
        other => Err(CapbrokerError::UnknownMethod(other.to_string())),
    }
}

// ---- handlers ----

fn status_result(state: &ServerState) -> Value {
    // Best-effort on the health path: a poisoned mutex reports 0 rather than
    // taking down the status endpoint; every state-mutating path errors out.
    let sessions_active = state.sessions.lock().map(|m| m.active_count()).unwrap_or(0);
    let ledger_seq = state.ledger.lock().map(|l| l.seq()).unwrap_or(0);
    json!(StatusResult {
        version: VERSION.to_string(),
        uptime_secs: state.started.elapsed().as_secs(),
        sessions_active,
        ledger_seq,
    })
}

fn handle_challenge(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: ChallengeParams = parse_params(params)?;
    let (challenge_hex, expires_at) = lock(&state.sessions)?.issue_challenge(&p.agent_id, peer)?;
    Ok(json!(ChallengeResult {
        challenge_hex,
        expires_at: expires_at.to_rfc3339(),
    }))
}

fn handle_open(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: OpenSessionParams = parse_params(params)?;
    // D6 bounds are enforced inside open_session (spec §4.2), unconditionally.
    let ttl = p.ttl_secs.unwrap_or(state.config.default_session_ttl_secs);
    let session =
        lock(&state.sessions)?.open_session(&p.agent_id, &p.signature_hex, peer, Some(ttl))?;

    // Ledger the session lifecycle fact. If the ledger write fails, the
    // session we just created is revoked — no unaudited sessions (§6).
    if let Err(e) = lock(&state.ledger)?.append(
        EventPayload::SessionOpened {
            session_id: session.id.to_string(),
            agent_id: session.agent_id.clone(),
            pubkey_fp: session.pubkey_fp.clone(),
            peer_pid: peer.pid,
            peer_uid: peer.uid,
            expires_at: session.expires_at.to_rfc3339(),
        },
        None,
    ) {
        let _ = lock(&state.sessions)?.revoke(&session.token);
        return Err(e);
    }

    Ok(json!(OpenSessionResult {
        session_token: session.token,
        session_id: session.id.to_string(),
        expires_at: session.expires_at.to_rfc3339(),
    }))
}

fn handle_revoke(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: RevokeParams = parse_params(params)?;
    // Revocation is peer-bound: a stolen token cannot revoke the victim's
    // session from another process (and cannot be used at all there).
    let session = lock(&state.sessions)?.authenticate(&p.session_token, peer)?;
    let revoked = lock(&state.sessions)?.revoke(&session.token).is_ok();
    if revoked {
        // Best-effort audit: the revocation itself already took effect.
        let _ = lock(&state.ledger)?.append(
            EventPayload::SessionRevoked {
                session_id: session.id.to_string(),
                agent_id: session.agent_id.clone(),
            },
            None,
        );
    }
    Ok(json!(RevokeResult { revoked }))
}

fn handle_declare(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: DeclareParams = parse_params(params)?;
    // Authenticate FIRST (§5.3): the gate is consulted only after the session
    // has authenticated, and no session material crosses into the gate (D7).
    let session = lock(&state.sessions)?.authenticate(&p.session_token, peer)?;

    // P1: the mirror-guard seam decides. Pre-gate contract/schema checks,
    // D9 grant elevation / cycle bookkeeping / dedup, provenance anchoring,
    // the canonical gate check, and concierge verdict translation all live in
    // GateIntegration::declare (src/gate.rs).
    match state
        .gate
        .declare(&p.op, chrono::Utc::now(), &state.grants)?
    {
        GateDecision::Granted { anchor_row_id } => {
            let cap = lock(&state.capabilities)?.declare(
                &session,
                p.op.clone(),
                p.ttl_secs,
                p.one_shot,
                Some(anchor_row_id),
            )?;
            lock(&state.ledger)?.append(
                EventPayload::CapabilityAuthorized {
                    capability_id: cap.id.to_string(),
                    session_id: session.id.to_string(),
                    op: cap.op.clone(),
                    ttl_secs: cap.ttl_secs,
                    one_shot: cap.one_shot,
                    anchor_row_id: cap.anchor_row_id.clone(),
                },
                p.correlation_id,
            )?;
            Ok(json!(DeclareResult {
                capability_id: Some(cap.id.to_string()),
                status: "granted".into(),
                reason: None,
            }))
        }
        GateDecision::PendingApproval {
            reason,
            queue_entry_id,
            cycle_count,
        } => {
            // Queued for review, NOT executed (AGENTS.md concierge
            // enforcement). The durable record is the guard.db pending_queue
            // entry (persisted by the canonical concierge); this ledger event
            // is capbroker's cross-reference. Best-effort: a failed audit
            // write must not un-queue an operation that is already durably
            // queued. The wire reason carries the D9 cycle count — the
            // recursion signal reviewers and agents both see.
            let wire_reason = match &queue_entry_id {
                Some(id) => {
                    format!("{reason} [cycle {cycle_count}; guard.db pending_queue entry {id}]")
                }
                None => reason.clone(),
            };
            let _ = lock(&state.ledger)?.append(
                EventPayload::CapabilityPendingApproval {
                    session_id: session.id.to_string(),
                    op: p.op.clone(),
                    reason: wire_reason.clone(),
                    queue_entry_id: queue_entry_id.clone(),
                },
                p.correlation_id,
            );
            Ok(json!(DeclareResult {
                capability_id: None,
                status: "pending_approval".into(),
                reason: Some(wire_reason),
            }))
        }
        GateDecision::Denied { reason } => {
            // Denied declarations are ledgered too — "asked and refused" is an
            // auditable distinction (§6). Best-effort: the denial stands even
            // if the audit write fails.
            let _ = lock(&state.ledger)?.append(
                EventPayload::CapabilityDenied {
                    session_id: session.id.to_string(),
                    op: p.op.clone(),
                    reason: reason.clone(),
                },
                p.correlation_id,
            );
            Ok(json!(DeclareResult {
                capability_id: None,
                status: "denied".into(),
                reason: Some(reason),
            }))
        }
    }
}

fn handle_invoke(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: InvokeParams = parse_params(params)?;

    // 1. Authenticate — peer-bound (§4.1.2).
    let session = lock(&state.sessions)?.authenticate(&p.session_token, peer)?;

    // 2. Capability lookup in the session's namespace (lock released before
    //    any blocking work).
    let cap = {
        let store = lock(&state.capabilities)?;
        store.get_for_invoke(&session.id.to_string(), p.capability_id)?
    };

    // 3. Contract re-validation at invoke time (fail closed if the registry
    //    changed between declare and invoke). The mirror-guard verdict is
    //    bound to the DECLARE via its provenance anchor; re-running the gate
    //    here would duplicate or skip action_requests rows — both fail-open
    //    variants. The capability IS the gate's output: consume it, don't
    //    re-ask (specs/GUARD_INVENTORY.md).
    let contract = contract_for(&cap.op).ok_or_else(|| {
        CapbrokerError::Denied(format!("unregistered operation: {}", cap.op.name()))
    })?;
    if let Err(e) = cap.op.validate() {
        return Err(CapbrokerError::Denied(format!(
            "input schema violation: {e}"
        )));
    }
    // Disclosure gate (D9/D10): ProofOnly delivers proofs; RedactedOutput
    // delivers schema-filtered rows — the allowlisted column subset IS the
    // filter, so delivery is structural, never post-hoc redaction.
    // NeverDisclose delivers the proof receipt only (the operation's value
    // went to the clipboard handoff, D10). FullResult remains unsupported:
    // no adapter delivers it.
    match contract.disclosure {
        DisclosurePolicy::ProofOnly
        | DisclosurePolicy::RedactedOutput
        | DisclosurePolicy::NeverDisclose => {}
        other => {
            return Err(CapbrokerError::Denied(format!(
                "disclosure policy {other:?} not supported"
            )))
        }
    }

    // 4. Execute the typed adapter — no locks held (age decryption blocks).
    enum AdapterOutput {
        Proof,
        Rows(QueryRows),
        /// D10 clipboard handoff: the value went to the session clipboard;
        /// nothing about it returns (no data field, proof receipt only).
        Handoff,
    }
    let output = match &cap.op {
        OpId::VaultProve { secret_name } => state
            .vault
            .prove_access(secret_name)
            .map(|_| AdapterOutput::Proof),
        // D9: reachable only after operator resolution + re-declare (the
        // grant elevates the declare; without it no capability can exist).
        OpId::DbQuery { .. } => state.db.query(&cap.op).map(AdapterOutput::Rows),
        OpId::AppFill { secret_name, .. } => {
            // D10 handoff: decrypt in-broker, place on the session clipboard
            // with a bounded auto-clear, zeroize immediately after. The agent
            // receives only the proof receipt — never the value.
            let mut value = state.vault.reveal_bytes(secret_name)?;
            let result = state.clipboard.handoff(&value);
            value.zeroize();
            result.map(|_| AdapterOutput::Handoff)
        }
    };
    let output = match output {
        Ok(o) => {
            // P3/D11: record the success outcome against this declare's anchor
            // (canonical mirror-guard path; closes the D9 history loop).
            // Best-effort — delivery must not fail because detection
            // bookkeeping did. First-outcome-per-declare wins; a retry after
            // a later ledger failure hits the UNIQUE pre-check and skips.
            if let Some(anchor) = cap.anchor_row_id.as_deref() {
                if let Err(rec_err) = state.gate.record_outcome(anchor, true) {
                    tracing::warn!(
                        error = %rec_err,
                        "outcome recording failed (best-effort; delivery unaffected)"
                    );
                }
            }
            o
        }
        Err(e) => {
            // "Granted but execution failed" is an auditable distinction (§6).
            if let Ok(mut ledger) = lock(&state.ledger) {
                let _ = ledger.append(
                    EventPayload::OperationFailed {
                        capability_id: cap.id.to_string(),
                        op: cap.op.clone(),
                        error: e.to_string(),
                    },
                    p.correlation_id,
                );
            }
            // P3/D11: the failure is an outcome too — history without failures
            // would be survivorship-biased (D11 doubt discipline).
            if let Some(anchor) = cap.anchor_row_id.as_deref() {
                if let Err(rec_err) = state.gate.record_outcome(anchor, false) {
                    tracing::warn!(
                        error = %rec_err,
                        "outcome recording failed (best-effort; delivery unaffected)"
                    );
                }
            }
            return Err(e);
        }
    };

    // 5. Ledger the four distinct facts: executed → completed → delivered.
    //    (authorized was ledgered at declare time.) If an append fails
    //    mid-invoke the capability is NOT consumed — retryable within TTL;
    //    partial events remain auditable.
    let used_at = chrono::Utc::now().to_rfc3339();
    let mut ledger = lock(&state.ledger)?;
    ledger.append(
        EventPayload::OperationExecuted {
            capability_id: cap.id.to_string(),
            op: cap.op.clone(),
        },
        p.correlation_id,
    )?;
    ledger.append(
        EventPayload::OperationCompleted {
            capability_id: cap.id.to_string(),
            op: cap.op.clone(),
        },
        p.correlation_id,
    )?;

    // 6. Proof: HMAC over the canonical receipt (D5 — keyed digest, never a
    //    plain hash of secret-derived bytes).
    let receipt = receipt_bytes(&cap.op, &session.id.to_string(), &used_at);
    let digest_hex = hex::encode(state.proof_key.digest(&receipt));
    let delivered_seq = ledger.append(
        EventPayload::ResultDelivered {
            capability_id: cap.id.to_string(),
            op: cap.op.clone(),
            digest_hex: digest_hex.clone(),
            used_at: used_at.clone(),
            session_id: session.id.to_string(),
        },
        p.correlation_id,
    )?;
    drop(ledger);

    // 7. One-shot consumption (riod IntentStatus::Consumed pattern).
    if cap.one_shot {
        lock(&state.capabilities)?.mark_consumed(&cap.id);
    }

    let (disclosure, data) = match output {
        AdapterOutput::Proof => ("proof_only".to_string(), None),
        AdapterOutput::Handoff => ("never_disclose".to_string(), None),
        AdapterOutput::Rows(rows) => (
            "redacted_output".to_string(),
            Some(json!({ "columns": rows.columns, "rows": rows.rows })),
        ),
    };

    Ok(json!(InvokeResult {
        proof: ProofView {
            op: cap.op,
            used_at,
            digest_hex,
            session_id: session.id.to_string(),
            seq: delivered_seq,
        },
        disclosure,
        data,
    }))
}

fn handle_proof_verify(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: VerifyParams = parse_params(params)?;
    let session = lock(&state.sessions)?.authenticate(&p.session_token, peer)?;

    // Session-bound lookup: only ResultDelivered events belonging to the
    // authenticated session are candidates (no cross-session oracle).
    let ledger = lock(&state.ledger)?;
    let session_id = session.id.to_string();
    let matched = ledger.events().iter().find(|event| {
        matches!(
            &event.payload,
            EventPayload::ResultDelivered { digest_hex, session_id: sid, .. }
                if sid == &session_id && digest_hex == &p.digest_hex
        )
    });
    let Some(event) = matched else {
        return Ok(json!(VerifyResult {
            verified: false,
            op: None,
            used_at: None,
            seq: None,
        }));
    };

    // Recompute the receipt and constant-time compare — this proves the
    // broker issued the digest (only the broker holds the HMAC key) and
    // spot-checks ledger integrity for the matched record.
    let EventPayload::ResultDelivered { op, used_at, .. } = &event.payload else {
        unreachable!("matched event is a ResultDelivered by construction")
    };
    let receipt = receipt_bytes(op, &session_id, used_at);
    let verified = state.proof_key.verify_hex(&receipt, &p.digest_hex);
    Ok(json!(VerifyResult {
        verified,
        op: verified.then(|| op.clone()),
        used_at: verified.then(|| used_at.clone()),
        seq: verified.then_some(event.seq),
    }))
}

fn handle_ledger_tail(
    state: &ServerState,
    peer: &PeerBind,
    params: Value,
) -> Result<Value, CapbrokerError> {
    let p: LedgerTailParams = parse_params(params)?;
    lock(&state.sessions)?.authenticate(&p.session_token, peer)?;
    let events = lock(&state.ledger)?.tail(p.limit);
    Ok(json!(LedgerTailResult { events }))
}

// ---- connection loop ----

fn handle_connection(state: Arc<ServerState>, stream: UnixStream) {
    let peer = match PeerBind::from_stream(&stream) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "peer credential capture failed");
            return;
        }
    };
    tracing::debug!(peer = %peer.fingerprint(), "connection accepted");

    if stream
        .set_read_timeout(Some(Duration::from_secs(CONNECTION_READ_TIMEOUT_SECS)))
        .is_err()
    {
        return;
    }
    let mut reader = BufReader::new(stream.try_clone().expect("dup socket fd"));
    let mut writer = stream;

    loop {
        let mut line = String::new();
        match (&mut reader)
            .take(MAX_REQUEST_LINE as u64)
            .read_line(&mut line)
        {
            Ok(0) => break, // client closed
            Ok(_) => {}
            Err(e) => {
                // Includes read-timeout (WouldBlock) and connection resets.
                tracing::debug!(error = %e, peer = %peer.fingerprint(), "read ended");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = dispatch(&state, &peer, trimmed);
        if writer
            .write_all(resp.as_bytes())
            .and_then(|_| writer.flush())
            .is_err()
        {
            break;
        }
    }
    tracing::debug!(peer = %peer.fingerprint(), "connection closed");
}

/// Bind the socket (0600) and serve connections until the process is
/// signalled. Stale socket files from previous runs are removed before bind.
pub fn run(state: Arc<ServerState>, socket_path: &Path) -> Result<(), CapbrokerError> {
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    // Socket hygiene: owner-only (0600), same rule as the vault (§9.1).
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;

    tracing::info!(path = %socket_path.display(), "capbroker listening");
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let state = Arc::clone(&state);
                std::thread::spawn(move || handle_connection(state, stream));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => tracing::error!(error = %e, "accept failed"),
        }
    }
    // Only reached on listener error; clean shutdown leaves no stale socket.
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

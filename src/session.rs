//! Session model (spec §4): Ed25519 challenge-response handshake, SO_PEERCRED
//! and process start-time binding, in-memory-only liveness (D2), expiry bounds
//! (D6).
//!
//! Handshake (§4.1):
//! 1. `session.challenge` → broker issues a 32-byte nonce, single-use, bound
//!    to the requesting process.
//! 2. Agent signs the raw nonce bytes with its Ed25519 session key; public
//!    key registered out-of-band (secrets-bridge vault pattern).
//! 3. `session.open` → broker verifies the signature against the registered
//!    key and binds the new session to the CURRENT connection's peer
//!    credentials. Every post-handshake request is re-bound (§4.1.2): a
//!    stolen token presented from a different process/start-time is rejected.

use std::collections::HashMap;
use std::io;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::CapbrokerError;

/// D6 bounds (spec §3/§4.2): 15 min ≤ expiry ≤ 24 h.
pub const MIN_SESSION_TTL_SECS: u64 = 900;
pub const MAX_SESSION_TTL_SECS: u64 = 86_400;
/// P0 concrete default within D6 bounds — resolves spec §13 open question 1.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;
/// Pending challenges live 60s and are single-use (T5 replay defense).
pub const CHALLENGE_TTL_SECS: i64 = 60;

/// OS peer-credential binding (§4.1.2): SO_PEERCRED identity plus process
/// start-time to defeat PID reuse. Exact-matched on every authenticated
/// request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerBind {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    /// `/proc/<pid>/stat` field 22 (starttime, clock ticks since boot).
    pub start_time: u64,
}

/// Kernel ABI struct for SO_PEERCRED. libc 0.2 does not export `ucred` for
/// gnu/Linux legacy bindings; the layout is fixed by the kernel (12 bytes).
#[repr(C)]
struct Ucred {
    pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

impl PeerBind {
    /// Capture the connecting process's credentials from a live Unix socket.
    pub fn from_stream(stream: &UnixStream) -> io::Result<Self> {
        let mut cred = Ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<Ucred>() as libc::socklen_t;
        // SAFETY: fd is a live socket owned by `stream`; cred/len are valid
        // out-params of the documented getsockopt(2) interface.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut Ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let start_time = process_start_time(cred.pid as u32)?;
        Ok(Self {
            pid: cred.pid as u32,
            uid: cred.uid,
            gid: cred.gid,
            start_time,
        })
    }

    /// Human-readable identity for server logs (never sent to callers).
    pub fn fingerprint(&self) -> String {
        format!(
            "pid={} uid={} gid={} start={}",
            self.pid, self.uid, self.gid, self.start_time
        )
    }
}

/// Parse field 22 (starttime) from `/proc/<pid>/stat`. The comm field is
/// parenthesized and may contain spaces/parens, so split after the LAST ')';
/// field 3 (state) becomes token 0, hence field N is token N-3 and starttime
/// (field 22) is token 19.
pub fn parse_stat_start_time(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')? + 1;
    stat[close..].split_whitespace().nth(19)?.parse().ok()
}

fn process_start_time(pid: u32) -> io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_stat_start_time(&stat).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot parse starttime from /proc stat",
        )
    })
}

#[derive(Debug, Clone)]
pub struct Session {
    /// Opaque bearer token (32 random bytes, hex).
    pub token: String,
    pub id: Uuid,
    pub agent_id: String,
    /// Audit fingerprint (first 8 bytes of SHA-256 of the public key). Never
    /// an authentication factor on its own (§4.1.3).
    pub pubkey_fp: String,
    pub peer_bind: PeerBind,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug)]
struct PendingChallenge {
    nonce: [u8; 32],
    issued_at: DateTime<Utc>,
}

pub struct SessionManager {
    /// Out-of-band registered agent public keys (§4.1.1): agent_id → Ed25519
    /// verifying key. Loaded at startup from the agents registry file.
    registry: HashMap<String, VerifyingKey>,
    /// One pending challenge per (agent_id, requesting process); single-use.
    challenges: HashMap<(String, PeerBind), PendingChallenge>,
    /// token → session. In-memory only; never rehydrated from the ledger (D2:
    /// broker restart invalidates all outstanding sessions).
    sessions: HashMap<String, Session>,
}

impl SessionManager {
    pub fn new(registry: HashMap<String, VerifyingKey>) -> Self {
        Self {
            registry,
            challenges: HashMap::new(),
            sessions: HashMap::new(),
        }
    }

    /// Issue a single-use challenge nonce for `agent_id`, bound to the
    /// requesting process. Unknown agents are denied (§9.5 deny-by-default).
    pub fn issue_challenge(
        &mut self,
        agent_id: &str,
        peer: &PeerBind,
    ) -> Result<(String, DateTime<Utc>), CapbrokerError> {
        if !self.registry.contains_key(agent_id) {
            return Err(CapbrokerError::NotFound(format!(
                "unknown agent '{agent_id}'"
            )));
        }
        self.prune_expired();
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let challenge_hex = hex::encode(nonce);
        let expires_at = Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS);
        self.challenges.insert(
            (agent_id.to_string(), peer.clone()),
            PendingChallenge {
                nonce,
                issued_at: Utc::now(),
            },
        );
        Ok((challenge_hex, expires_at))
    }

    /// Challenge-response open. The signature is over the raw 32 nonce bytes.
    pub fn open_session(
        &mut self,
        agent_id: &str,
        signature_hex: &str,
        peer: &PeerBind,
        ttl_secs: Option<u64>,
    ) -> Result<Session, CapbrokerError> {
        // D6 bounds are enforced unconditionally at session.open (§4.2),
        // before any other state is touched.
        let ttl = ttl_secs.unwrap_or(DEFAULT_SESSION_TTL_SECS);
        if !(MIN_SESSION_TTL_SECS..=MAX_SESSION_TTL_SECS).contains(&ttl) {
            return Err(CapbrokerError::ExpiryOutOfBounds {
                ttl_secs: ttl,
                min_secs: MIN_SESSION_TTL_SECS,
                max_secs: MAX_SESSION_TTL_SECS,
            });
        }

        self.prune_expired();

        // The challenge must have been requested by THIS process (§4.1
        // binding) and is consumed on use (single-use, T5).
        let key = (agent_id.to_string(), peer.clone());
        let challenge = self.challenges.remove(&key).ok_or_else(|| {
            CapbrokerError::NotFound("no pending challenge for this agent from this process".into())
        })?;
        if challenge.issued_at + Duration::seconds(CHALLENGE_TTL_SECS) < Utc::now() {
            return Err(CapbrokerError::NotFound("challenge expired".into()));
        }

        let vk = self
            .registry
            .get(agent_id)
            .ok_or_else(|| CapbrokerError::NotFound(format!("unknown agent '{agent_id}'")))?;
        let sig_bytes = hex::decode(signature_hex)
            .map_err(|_| CapbrokerError::InvalidParams("signature_hex is not valid hex".into()))?;
        let sig_array: &[u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CapbrokerError::InvalidParams("signature must be 64 bytes".into()))?;
        let signature = Signature::from_bytes(sig_array);
        vk.verify_strict(&challenge.nonce, &signature)
            .map_err(|_| {
                CapbrokerError::SessionInvalid("challenge signature verification failed".into())
            })?;

        let mut token_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut token_bytes);
        let now = Utc::now();
        let session = Session {
            token: hex::encode(token_bytes),
            id: Uuid::new_v4(),
            agent_id: agent_id.to_string(),
            pubkey_fp: pubkey_fingerprint(vk),
            peer_bind: peer.clone(),
            created_at: now,
            expires_at: now + Duration::seconds(ttl as i64),
        };
        self.sessions.insert(session.token.clone(), session.clone());
        Ok(session)
    }

    /// Authenticate a request token against the CURRENT connection's peer
    /// binding. Every post-handshake request is bound (§4.1.2): a stolen
    /// token presented from a different process/start-time fails here
    /// (acceptance test d).
    pub fn authenticate(
        &mut self,
        token: &str,
        peer: &PeerBind,
    ) -> Result<Session, CapbrokerError> {
        self.prune_expired();
        let session = self.sessions.get(token).cloned().ok_or_else(|| {
            CapbrokerError::SessionInvalid("session not found, expired, or revoked".into())
        })?;
        if session.peer_bind != *peer {
            // Details stay in the server log; the wire message is generic.
            return Err(CapbrokerError::PeerMismatch);
        }
        Ok(session)
    }

    /// Remove a session (revocation). Ledgered by the caller; takes effect on
    /// the next request (§4.2).
    pub fn revoke(&mut self, token: &str) -> Result<Session, CapbrokerError> {
        self.sessions
            .remove(token)
            .ok_or_else(|| CapbrokerError::SessionInvalid("session not found".into()))
    }

    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    fn prune_expired(&mut self) {
        let now = Utc::now();
        self.sessions.retain(|_, s| s.expires_at > now);
        self.challenges
            .retain(|_, c| c.issued_at + Duration::seconds(CHALLENGE_TTL_SECS) > now);
    }
}

/// Audit fingerprint of a registered key: first 8 bytes of SHA-256, hex.
pub fn pubkey_fingerprint(vk: &VerifyingKey) -> String {
    let digest = Sha256::digest(vk.as_bytes());
    hex::encode(&digest[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "test-agent";

    fn test_keypair() -> (ed25519_dalek::SigningKey, VerifyingKey) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn peer(pid: u32) -> PeerBind {
        PeerBind {
            pid,
            uid: 1000,
            gid: 1000,
            start_time: 12345,
        }
    }

    fn manager() -> SessionManager {
        let (_, vk) = test_keypair();
        let mut registry = HashMap::new();
        registry.insert(AGENT.to_string(), vk);
        SessionManager::new(registry)
    }

    fn sign(sk: &ed25519_dalek::SigningKey, nonce_hex: &str) -> String {
        use ed25519_dalek::Signer;
        let nonce = hex::decode(nonce_hex).unwrap();
        hex::encode(sk.sign(&nonce).to_bytes())
    }

    #[test]
    fn test_full_handshake_succeeds() {
        let (sk, _) = test_keypair();
        let mut mgr = manager();
        let p = peer(4242);
        let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
        let session = mgr
            .open_session(AGENT, &sign(&sk, &nonce), &p, None)
            .unwrap();
        assert!(!session.token.is_empty());
        assert_eq!(mgr.active_count(), 1);
    }

    #[test]
    fn test_unknown_agent_is_denied() {
        let mut mgr = manager();
        let err = mgr.issue_challenge("ghost", &peer(1)).unwrap_err();
        assert!(matches!(err, CapbrokerError::NotFound(_)));
    }

    #[test]
    fn test_wrong_signature_rejected() {
        let (_, _) = test_keypair();
        let other_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let mut mgr = manager();
        let p = peer(4242);
        let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
        let err = mgr
            .open_session(AGENT, &sign(&other_sk, &nonce), &p, None)
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::SessionInvalid(_)));
    }

    #[test]
    fn test_challenge_is_single_use() {
        let (sk, _) = test_keypair();
        let mut mgr = manager();
        let p = peer(4242);
        let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
        let sig = sign(&sk, &nonce);
        mgr.open_session(AGENT, &sig, &p, None).unwrap();
        // Same nonce presented again: challenge consumed → denied.
        let err = mgr.open_session(AGENT, &sig, &p, None).unwrap_err();
        assert!(matches!(err, CapbrokerError::NotFound(_)));
    }

    #[test]
    fn test_challenge_bound_to_requesting_process() {
        let (sk, _) = test_keypair();
        let mut mgr = manager();
        let (nonce, _) = mgr.issue_challenge(AGENT, &peer(111)).unwrap();
        // A different process presenting the signature cannot complete it.
        let err = mgr
            .open_session(AGENT, &sign(&sk, &nonce), &peer(222), None)
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::NotFound(_)));
    }

    #[test]
    fn test_stolen_token_from_other_process_rejected() {
        let (sk, _) = test_keypair();
        let mut mgr = manager();
        let p = peer(4242);
        let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
        let session = mgr
            .open_session(AGENT, &sign(&sk, &nonce), &p, None)
            .unwrap();
        // Same token, different pid → peer binding fails.
        let err = mgr.authenticate(&session.token, &peer(9999)).unwrap_err();
        assert!(matches!(err, CapbrokerError::PeerMismatch));
        // Same token, same pid but different start-time (PID reuse) → fails.
        let reused = PeerBind {
            start_time: 54321,
            ..peer(4242)
        };
        let err = mgr.authenticate(&session.token, &reused).unwrap_err();
        assert!(matches!(err, CapbrokerError::PeerMismatch));
    }

    #[test]
    fn test_expiry_bounds_enforced() {
        let (sk, _) = test_keypair();
        let mut mgr = manager();
        let p = peer(4242);
        for bad in [899u64, 60, 86_401, 90_000] {
            let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
            let err = mgr
                .open_session(AGENT, &sign(&sk, &nonce), &p, Some(bad))
                .unwrap_err();
            assert!(
                matches!(err, CapbrokerError::ExpiryOutOfBounds { .. }),
                "ttl {bad} should be rejected"
            );
        }
        // Bounds themselves are accepted.
        for good in [MIN_SESSION_TTL_SECS, MAX_SESSION_TTL_SECS] {
            let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
            assert!(mgr
                .open_session(AGENT, &sign(&sk, &nonce), &p, Some(good))
                .is_ok());
        }
    }

    #[test]
    fn test_revocation_kills_session() {
        let (sk, _) = test_keypair();
        let mut mgr = manager();
        let p = peer(4242);
        let (nonce, _) = mgr.issue_challenge(AGENT, &p).unwrap();
        let session = mgr
            .open_session(AGENT, &sign(&sk, &nonce), &p, None)
            .unwrap();
        mgr.revoke(&session.token).unwrap();
        let err = mgr.authenticate(&session.token, &p).unwrap_err();
        assert!(matches!(err, CapbrokerError::SessionInvalid(_)));
    }

    #[test]
    fn test_parse_stat_start_time_handles_nasty_comm() {
        // comm contains spaces and a closing paren; starttime is field 22.
        // After the last ')', token 0 = field 3 (state), so field N = token
        // N-3 and starttime (field 22) = token 19.
        let stat =
            "1234 (my proc (x)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 78900 20 21 22";
        assert_eq!(parse_stat_start_time(stat), Some(78900));
        // Real-world shape: verify against a genuine /proc/self/stat.
        if let Ok(real) = std::fs::read_to_string("/proc/self/stat") {
            assert!(parse_stat_start_time(&real).is_some());
        }
        assert_eq!(parse_stat_start_time("garbage"), None);
    }
}

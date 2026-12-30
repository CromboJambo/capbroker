//! Error taxonomy and JSON-RPC application error codes (spec §9.5).
//!
//! Fail-closed rule: every failure path maps to a deny. There is no
//! fail-open path for protected operations — contrast riod, whose wrappers
//! fail open for *resources*.

use thiserror::Error;

/// Standard JSON-RPC 2.0 codes.
pub const CODE_PARSE_ERROR: i32 = -32700;
pub const CODE_INVALID_REQUEST: i32 = -32600;
pub const CODE_METHOD_NOT_FOUND: i32 = -32601;
pub const CODE_INVALID_PARAMS: i32 = -32602;

/// capbroker application codes.
pub const CODE_INTERNAL: i32 = -32000;
/// Session unknown, expired, or revoked. Message stays generic — no oracle
/// distinguishing "never existed" from "revoked" from "expired".
pub const CODE_SESSION_INVALID: i32 = -32001;
/// Peer-credential binding failed (SO_PEERCRED + start-time mismatch).
pub const CODE_PEER_MISMATCH: i32 = -32002;
/// Gate or capability policy denial.
pub const CODE_DENIED: i32 = -32003;
/// Capability, agent, or challenge not found.
pub const CODE_NOT_FOUND: i32 = -32004;
/// Adapter (vault) failure.
pub const CODE_ADAPTER: i32 = -32005;
/// Session expiry outside D6 bounds [15 min, 24 h] at `session.open`.
pub const CODE_EXPIRY_OUT_OF_BOUNDS: i32 = -32006;

#[derive(Debug, Error)]
pub enum CapbrokerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("invalid params: {0}")]
    InvalidParams(String),

    #[error("unknown method: {0}")]
    UnknownMethod(String),

    #[error("session invalid: {0}")]
    SessionInvalid(String),

    /// Wire message stays generic; details go to the server log only, never
    /// to the caller (no oracle about which process holds a session).
    #[error("peer credential binding failed")]
    PeerMismatch,

    #[error("denied: {0}")]
    Denied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("adapter error: {0}")]
    Adapter(String),

    #[error("session expiry {ttl_secs}s out of bounds [{min_secs}s, {max_secs}s] (D6)")]
    ExpiryOutOfBounds {
        ttl_secs: u64,
        min_secs: u64,
        max_secs: u64,
    },

    #[error("ledger error: {0}")]
    Ledger(String),
}

impl CapbrokerError {
    /// JSON-RPC application error code for this failure.
    pub fn code(&self) -> i32 {
        match self {
            Self::Io(_) | Self::Internal(_) | Self::Ledger(_) => CODE_INTERNAL,
            Self::InvalidParams(_) => CODE_INVALID_PARAMS,
            Self::UnknownMethod(_) => CODE_METHOD_NOT_FOUND,
            Self::SessionInvalid(_) => CODE_SESSION_INVALID,
            Self::PeerMismatch => CODE_PEER_MISMATCH,
            Self::Denied(_) => CODE_DENIED,
            Self::NotFound(_) => CODE_NOT_FOUND,
            Self::Adapter(_) => CODE_ADAPTER,
            Self::ExpiryOutOfBounds { .. } => CODE_EXPIRY_OUT_OF_BOUNDS,
        }
    }
}

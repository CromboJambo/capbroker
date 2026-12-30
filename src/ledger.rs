//! Append-only hash-chained ledger (spec §6, D4).
//!
//! JSONL, one event per line; each event carries `seq` and `prev_hash` =
//! SHA-256 (hex) of the previous event's canonical JSON bytes. The chain
//! detects modification, truncation, and reordering of existing records.
//!
//! Honest residuals (spec §6): the chain does NOT prevent a compromised
//! broker from fabricating new internally-consistent events — that is
//! addressed only by external anchoring (mirror-log ingestion; optional
//! remote anchor later, §13.3). And because nothing forward-references the
//! most recent record, rewriting *only the tail line* passes chain
//! verification; same residual class, same mitigation.
//!
//! Recovery semantics (§6): on restart the ledger replays to rebuild
//! capability and audit history. Sessions are NOT restored (D2). One-shot
//! capabilities already consumed stay consumed. State is derived from events,
//! never stored as an independent mutable field (riod constraint #6).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::CapbrokerError;
use crate::operation::OpId;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// The four distinct facts (spec §6) are four distinct event types — never
/// conflated. Session lifecycle and denial/failure variants are auditable
/// distinctions ("granted but execution failed", "completed but not
/// delivered"), not log-line ambiguities.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventPayload {
    SessionOpened {
        session_id: String,
        agent_id: String,
        pubkey_fp: String,
        peer_pid: u32,
        peer_uid: u32,
        expires_at: String,
    },
    SessionRevoked {
        session_id: String,
        agent_id: String,
    },
    CapabilityAuthorized {
        capability_id: String,
        session_id: String,
        op: OpId,
        ttl_secs: u64,
        one_shot: bool,
        /// P3/D11: the `action_requests` anchor row id this capability's
        /// declare created — invoke records the canonical outcome against it.
        /// Absent in pre-P3 ledger events (`serde(default)`) and for legacy
        /// rehydrated capabilities; outcome recording skips those honestly.
        #[serde(default)]
        anchor_row_id: Option<String>,
    },
    CapabilityDenied {
        session_id: String,
        op: OpId,
        reason: String,
    },
    /// Queued for human review via the mirror-guard PendingQueue (P1). No
    /// capability exists; the durable record is the guard.db queue entry.
    CapabilityPendingApproval {
        session_id: String,
        op: OpId,
        reason: String,
        queue_entry_id: Option<String>,
    },
    OperationExecuted {
        capability_id: String,
        op: OpId,
    },
    OperationCompleted {
        capability_id: String,
        op: OpId,
    },
    OperationFailed {
        capability_id: String,
        op: OpId,
        error: String,
    },
    ResultDelivered {
        capability_id: String,
        op: OpId,
        digest_hex: String,
        used_at: String,
        session_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEvent {
    pub seq: u64,
    /// Hex SHA-256 of the previous event's canonical bytes; `null` for the
    /// genesis event. (Spec §6 sketches `[u8; 32]`; JSON null is the honest
    /// encoding of "no predecessor".)
    pub prev_hash: Option<String>,
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<Uuid>,
    pub payload: EventPayload,
}

#[derive(Debug)]
pub struct Ledger {
    path: PathBuf,
    file: File,
    events: Vec<LedgerEvent>,
    last_hash: Option<String>,
}

/// Result of a read-only chain verification: the parsed events plus the head
/// hash (sha256 of the last line's canonical bytes).
#[derive(Debug)]
pub struct ChainReport {
    pub events: Vec<LedgerEvent>,
    pub last_hash: Option<String>,
}

/// Read-only integrity check: parse every line, verify seq contiguity and
/// prev_hash linkage. Never creates or writes — safe against a live broker's
/// ledger without disrupting sessions (D2: a restart would kill them all).
/// Used by [`Ledger::open`] at startup and by `capbroker-verify` for
/// post-hoc forensics: T7 detection needs a detector that isn't the broker.
pub fn verify_chain(path: &Path) -> Result<ChainReport, CapbrokerError> {
    if !path.exists() {
        return Err(CapbrokerError::Ledger(format!(
            "ledger file {} does not exist",
            path.display()
        )));
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut events: Vec<LedgerEvent> = Vec::new();
    let mut last_hash: Option<String> = None;
    let mut line = String::new();
    let mut idx: u64 = 0;
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if trimmed.is_empty() {
            continue;
        }
        let event: LedgerEvent = serde_json::from_str(trimmed).map_err(|e| {
            CapbrokerError::Ledger(format!("line {} is not valid JSON: {e}", idx + 1))
        })?;
        if event.seq != idx {
            return Err(CapbrokerError::Ledger(format!(
                "seq gap at line {}: expected {}, found {}",
                idx + 1,
                idx,
                event.seq
            )));
        }
        match (&event.prev_hash, &last_hash) {
            (None, None) => {} // genesis
            (Some(h), Some(prev)) if h == prev => {}
            _ => {
                return Err(CapbrokerError::Ledger(format!(
                    "hash chain break at line {}",
                    idx + 1
                )));
            }
        }
        last_hash = Some(sha256_hex(trimmed.as_bytes()));
        events.push(event);
        idx += 1;
    }
    Ok(ChainReport { events, last_hash })
}

impl Ledger {
    /// Open (creating if needed) and verify the existing hash chain.
    /// A corrupt ledger is a fail-closed condition: refuse to run (§9.5).
    pub fn open(path: &Path) -> Result<Self, CapbrokerError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                return Err(CapbrokerError::Ledger(format!(
                    "ledger parent directory {} does not exist",
                    parent.display()
                )));
            }
        }

        let report = if path.exists() {
            verify_chain(path)?
        } else {
            ChainReport {
                events: Vec::new(),
                last_hash: None,
            }
        };

        let file = OpenOptions::new().append(true).create(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            events: report.events,
            last_hash: report.last_hash,
        })
    }

    /// Append one event. fsync per append — audit-grade durability at P0
    /// volume (a kill never loses a ledgered fact).
    pub fn append(
        &mut self,
        payload: EventPayload,
        correlation_id: Option<Uuid>,
    ) -> Result<u64, CapbrokerError> {
        let event = LedgerEvent {
            seq: self.events.len() as u64,
            prev_hash: self.last_hash.clone(),
            ts: Utc::now().to_rfc3339(),
            correlation_id,
            payload,
        };
        let mut line = serde_json::to_vec(&event)
            .map_err(|e| CapbrokerError::Ledger(format!("event serialization failed: {e}")))?;
        let hash = sha256_hex(&line);
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.flush()?;
        self.file.sync_data()?;
        self.last_hash = Some(hash);
        self.events.push(event);
        Ok(self.events.len() as u64 - 1)
    }

    /// Last `limit` events in chronological order (default 50, capped 1000).
    pub fn tail(&self, limit: Option<u64>) -> Vec<LedgerEvent> {
        let n = limit.unwrap_or(50).clamp(1, 1000) as usize;
        let start = self.events.len().saturating_sub(n);
        self.events[start..].to_vec()
    }

    pub fn events(&self) -> &[LedgerEvent] {
        &self.events
    }

    /// Total event count (= next seq).
    pub fn seq(&self) -> u64 {
        self.events.len() as u64
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(n: u64) -> EventPayload {
        EventPayload::CapabilityAuthorized {
            capability_id: Uuid::new_v4().to_string(),
            session_id: "sess-1".into(),
            op: OpId::VaultProve {
                secret_name: format!("s{n}"),
            },
            ttl_secs: 300,
            one_shot: true,
            anchor_row_id: None,
        }
    }

    #[test]
    fn test_append_and_reopen_verifies_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        {
            let mut ledger = Ledger::open(&path).unwrap();
            for i in 0..5 {
                ledger.append(payload(i), None).unwrap();
            }
            assert_eq!(ledger.seq(), 5);
        }
        // Reopen re-verifies the chain from disk.
        let ledger = Ledger::open(&path).unwrap();
        assert_eq!(ledger.seq(), 5);
        assert_eq!(ledger.events()[0].prev_hash, None);
        assert!(ledger.events()[1].prev_hash.is_some());
    }

    #[test]
    fn test_tampered_middle_line_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        {
            let mut ledger = Ledger::open(&path).unwrap();
            for i in 0..5 {
                ledger.append(payload(i), None).unwrap();
            }
        }
        // Flip one bit in a middle line (not the tail — see module docs on
        // the unanchored-tail residual).
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        let mutated: Vec<u8> = lines[2]
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if i == lines[2].len() / 2 {
                    b ^ 0x01
                } else {
                    *b
                }
            })
            .collect();
        lines[2] = std::str::from_utf8(&mutated).unwrap();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let err = Ledger::open(&path).unwrap_err();
        assert!(
            matches!(err, CapbrokerError::Ledger(_)),
            "expected chain-break detection, got {err:?}"
        );
    }

    #[test]
    fn test_truncated_middle_line_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        {
            let mut ledger = Ledger::open(&path).unwrap();
            for i in 0..5 {
                ledger.append(payload(i), None).unwrap();
            }
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1); // drop a middle event → seq gap + chain break
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert!(Ledger::open(&path).is_err());
    }

    #[test]
    fn test_reordered_lines_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        {
            let mut ledger = Ledger::open(&path).unwrap();
            for i in 0..5 {
                ledger.append(payload(i), None).unwrap();
            }
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 2);
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert!(Ledger::open(&path).is_err());
    }

    #[test]
    fn test_verify_chain_reports_intact_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        {
            let mut ledger = Ledger::open(&path).unwrap();
            for i in 0..5 {
                ledger.append(payload(i), None).unwrap();
            }
        }
        let report = verify_chain(&path).unwrap();
        assert_eq!(report.events.len(), 5);
        assert!(report.last_hash.is_some(), "head hash present");
        // The head hash must equal the sha256 of the final line's bytes —
        // that invariant is what makes the chain verifiable from outside.
        let text = std::fs::read_to_string(&path).unwrap();
        let last = text.lines().last().unwrap();
        assert_eq!(
            report.last_hash.as_deref(),
            Some(sha256_hex(last.as_bytes()).as_str())
        );
    }

    #[test]
    fn test_verify_chain_missing_file_errors_without_creating() {
        // Read-only contract: the standalone verifier must never create a
        // ledger — a wrong path is a diagnostic, not a side effect.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.jsonl");
        let err = verify_chain(&path).unwrap_err();
        assert!(matches!(err, CapbrokerError::Ledger(_)), "{err:?}");
        assert!(!path.exists(), "verify_chain must not create the file");
    }

    #[test]
    fn test_tail_returns_chronological_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut ledger = Ledger::open(&path).unwrap();
        for i in 0..10 {
            ledger.append(payload(i), None).unwrap();
        }
        let tail = ledger.tail(Some(3));
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[0].seq, 7);
        assert_eq!(tail[2].seq, 9);
    }
}

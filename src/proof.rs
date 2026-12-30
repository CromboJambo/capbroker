//! Proof format (spec §7, D5): keyed digest (HMAC-SHA256) over canonical
//! receipt bytes. The verification key never leaves the broker.
//!
//! Design choice: the digest binds to the operation RECEIPT (op name, scope
//! binding, session id, timestamp), not to secret-derived bytes. Successful
//! in-memory decryption — the age AEAD tag check — is what gates proof
//! issuance; the plaintext influences no broker-held byte. That is strictly
//! stronger than hashing the plaintext under a key: D5's oracle concern
//! (low-entropy secret + attacker-chosen digest input) applies with extra
//! force to exactly the secrets this broker exists to protect.

use std::path::Path;

use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::Serialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::CapbrokerError;
use crate::operation::OpId;

type HmacSha256 = Hmac<Sha256>;

/// Broker-held HMAC key. Loaded from a raw-bytes file; bootstrapped with 32
/// random bytes at mode 0600 when absent (local-broker convenience, the
/// age-keygen pattern). Key rotation invalidates proof verification —
/// documented residual, not a silent migration.
pub struct ProofKey([u8; 32]);

impl ProofKey {
    /// Returns `(key, bootstrapped_fresh)`.
    pub fn load_or_bootstrap(path: &Path) -> Result<(Self, bool), CapbrokerError> {
        match std::fs::read(path) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Ok((Self(key), false))
            }
            Ok(_) => Err(CapbrokerError::Internal(format!(
                "HMAC key file {} must be exactly 32 bytes",
                path.display()
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                std::fs::write(path, key)?;
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                Ok((Self(key), true))
            }
            Err(e) => Err(CapbrokerError::Io(e)),
        }
    }

    /// HMAC-SHA256 digest of the canonical receipt bytes.
    pub fn digest(&self, receipt: &[u8]) -> [u8; 32] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.0)
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(receipt);
        mac.finalize().into_bytes().into()
    }

    /// Constant-time verification of a hex digest against recomputed receipt
    /// bytes. Malformed input (bad hex, wrong length) is simply false — the
    /// verify path never panics and never distinguishes failure modes.
    pub fn verify_hex(&self, receipt: &[u8], digest_hex: &str) -> bool {
        let Ok(expected) = hex::decode(digest_hex) else {
            return false;
        };
        if expected.len() != 32 {
            return false;
        }
        let computed = self.digest(receipt);
        bool::from(computed.ct_eq(&expected))
    }
}

/// Canonical receipt bytes — fixed field order, deterministic serialization.
/// This struct IS the wire format of a proof's preimage; changing field order
/// or names invalidates every previously issued proof (documented residual).
#[derive(Serialize)]
struct ReceiptBytes<'a> {
    op: &'a str,
    scope: &'a str,
    session_id: &'a str,
    used_at: &'a str,
}

/// Build the canonical receipt for an operation invocation.
pub fn receipt_bytes(op: &OpId, session_id: &str, used_at: &str) -> Vec<u8> {
    let scope = op.scope_binding();
    serde_json::to_vec(&ReceiptBytes {
        op: op.name(),
        scope: &scope,
        session_id,
        used_at,
    })
    .expect("receipt serialization is infallible for a fixed-order struct")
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
    fn test_receipt_bytes_are_deterministic() {
        let op = prove("github-pat");
        let a = receipt_bytes(&op, "sess-1", "2026-12-30T08:00:00+00:00");
        let b = receipt_bytes(&op, "sess-1", "2026-12-30T08:00:00+00:00");
        assert_eq!(a, b);
    }

    #[test]
    fn test_digest_verifies_and_rejects_tampering() {
        let key = ProofKey([0xABu8; 32]);
        let op = prove("github-pat");
        let receipt = receipt_bytes(&op, "sess-1", "2026-12-30T08:00:00+00:00");
        let digest = key.digest(&receipt);
        let hex_str = hex::encode(digest);

        assert!(key.verify_hex(&receipt, &hex_str));
        // Different session → different receipt → no match.
        let other = receipt_bytes(&op, "sess-2", "2026-12-30T08:00:00+00:00");
        assert!(!key.verify_hex(&other, &hex_str));
        // Malformed digests are false, never panic.
        assert!(!key.verify_hex(&receipt, "nothex"));
        assert!(!key.verify_hex(&receipt, ""));
        assert!(!key.verify_hex(&receipt, &"00".repeat(31)));
    }

    #[test]
    fn test_bootstrap_creates_0600_key_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hmac.key");
        let (key, fresh) = ProofKey::load_or_bootstrap(&path).unwrap();
        assert!(fresh);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Second load returns the same key, not fresh.
        let (key2, fresh2) = ProofKey::load_or_bootstrap(&path).unwrap();
        assert!(!fresh2);
        let op = prove("x");
        let receipt = receipt_bytes(&op, "s", "t");
        assert_eq!(key.digest(&receipt), key2.digest(&receipt));
    }

    #[test]
    fn test_wrong_length_key_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hmac.key");
        std::fs::write(&path, [0u8; 16]).unwrap();
        assert!(ProofKey::load_or_bootstrap(&path).is_err());
    }
}

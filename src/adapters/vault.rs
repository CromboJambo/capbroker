//! Vault adapter (spec §9.1): secrets-bridge layout — `<vault_dir>/secrets/
//! <name>.age`, age X25519 identity file. Decryption happens in-memory only;
//! plaintext never touches disk and is zeroized before return.
//!
//! Note: secrets-bridge's own verify script writes `sha256(plaintext)` proofs
//! — an offline guessing oracle for low-entropy secrets (D5). capbroker
//! replaces that with receipt-bound HMAC digests; the plaintext influences no
//! recorded byte.

use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use crate::error::CapbrokerError;

pub struct VaultAdapter {
    vault_dir: PathBuf,
    identity_path: PathBuf,
}

impl VaultAdapter {
    pub fn new(vault_dir: PathBuf, identity_path: PathBuf) -> Self {
        Self {
            vault_dir,
            identity_path,
        }
    }

    /// Fail-closed startup enforcement (§9.1): the vault directory and
    /// identity file must be owner-only (no group/other bits). This is the
    /// P0-enforceable slice of "agent uid cannot read the vault directory";
    /// true uid separation is a deployment property (§9) — see acceptance
    /// test (a), which exercises this enforcement.
    pub fn check_permissions(&self) -> Result<(), CapbrokerError> {
        use std::os::unix::fs::PermissionsExt;
        let check = |path: &Path, kind: &str| -> Result<(), CapbrokerError> {
            let meta = std::fs::metadata(path).map_err(|_| {
                CapbrokerError::Internal(format!("{kind} {} does not exist", path.display()))
            })?;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(CapbrokerError::Internal(format!(
                    "{kind} {} is group/world accessible (mode {mode:o}); \
                     refusing to start — §9.1 requires owner-only access",
                    path.display()
                )));
            }
            Ok(())
        };
        check(&self.vault_dir, "vault directory")?;
        let secrets = self.vault_dir.join("secrets");
        if secrets.is_dir() {
            check(&secrets, "vault secrets directory")?;
        }
        check(&self.identity_path, "identity file")?;
        Ok(())
    }

    /// `VaultProve`: prove access to `secret_name` without disclosing the
    /// value. Success = the age blob decrypted and its AEAD tag verified
    /// in-memory. The plaintext is zeroized before this function returns; it
    /// influences no recorded byte (D5).
    pub fn prove_access(&self, secret_name: &str) -> Result<(), CapbrokerError> {
        let mut plaintext = self.decrypt_raw(secret_name)?;
        // The value influenced nothing observable; zeroize and drop.
        plaintext.zeroize();
        Ok(())
    }

    /// `AppFill` handoff (D10): decrypt and return the value for broker-side
    /// clipboard handoff. This is the only capbroker path where plaintext
    /// leaves an adapter — the trust boundary is the broker process itself,
    /// and the caller owns zeroization after the handoff completes. Proof
    /// issuance still binds to receipt bytes, never to this value (D5).
    pub fn reveal_bytes(&self, secret_name: &str) -> Result<Vec<u8>, CapbrokerError> {
        self.decrypt_raw(secret_name)
    }

    /// Shared decrypt path: read the age blob, parse the identity fresh per
    /// operation (keys are not held in memory between operations), decrypt
    /// in-memory. The AEAD tag check is what gates both prove and reveal.
    fn decrypt_raw(&self, secret_name: &str) -> Result<Vec<u8>, CapbrokerError> {
        let path = self.secret_path(secret_name)?;
        let ciphertext = std::fs::read(&path).map_err(|_| {
            CapbrokerError::Adapter(format!("secret '{secret_name}' not found in vault"))
        })?;
        let contents = std::fs::read_to_string(&self.identity_path)
            .map_err(|_| CapbrokerError::Adapter("vault identity file unreadable".into()))?;
        let identity = contents
            .trim()
            .parse::<age::x25519::Identity>()
            .map_err(|_| {
                CapbrokerError::Adapter("identity file is not a valid age X25519 secret key".into())
            })?;
        age::decrypt(&identity, &ciphertext).map_err(|_| {
            CapbrokerError::Adapter(
                "decryption failed: identity cannot open this secret or the blob is corrupt"
                    .to_string(),
            )
        })
    }

    /// Defense in depth: resolve `<vault_dir>/secrets/<name>.age` and verify
    /// the canonical path stays inside the vault. The name charset is already
    /// validated at the operation-schema layer; this catches anything that
    /// slips through (symlinks, future validator drift).
    fn secret_path(&self, secret_name: &str) -> Result<PathBuf, CapbrokerError> {
        let base = self.vault_dir.join("secrets");
        let canon_base = base
            .canonicalize()
            .map_err(|_| CapbrokerError::Adapter("vault secrets directory missing".into()))?;
        let candidate = base.join(format!("{secret_name}.age"));
        let canon = candidate.canonicalize().map_err(|_| {
            CapbrokerError::Adapter(format!("secret '{secret_name}' not found in vault"))
        })?;
        if !canon.starts_with(&canon_base) {
            return Err(CapbrokerError::Adapter("path containment violation".into()));
        }
        Ok(canon)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_vault(dir: &Path, secret_value: &[u8]) -> (VaultAdapter, age::x25519::Identity) {
        use std::os::unix::fs::PermissionsExt;
        let identity = age::x25519::Identity::generate();
        // tempfile creates its root at umask mode (0755 here); §9.1 requires
        // owner-only, so tighten explicitly — deployment does the same.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let secrets = dir.join("secrets");
        std::fs::create_dir_all(&secrets).unwrap();
        // create_dir_all inherits the umask; deployment hygiene (and the
        // §9.1 check) requires owner-only explicitly.
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ciphertext = age::encrypt(&identity.to_public(), secret_value).unwrap();
        std::fs::write(secrets.join("fixture.age"), ciphertext).unwrap();
        let identity_path = dir.join("identity.txt");
        use age::secrecy::ExposeSecret;
        std::fs::write(
            &identity_path,
            format!("{}\n", identity.to_string().expose_secret()),
        )
        .unwrap();
        std::fs::set_permissions(&identity_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        (
            VaultAdapter::new(dir.to_path_buf(), identity_path),
            identity,
        )
    }

    #[test]
    fn test_prove_access_succeeds_on_valid_secret() {
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"s3cret-value");
        assert!(adapter.prove_access("fixture").is_ok());
    }

    #[test]
    fn test_reveal_bytes_returns_plaintext_for_handoff() {
        // D10: the AppFill path returns the value for broker-side clipboard
        // handoff. Same decrypt discipline (AEAD tag gates it); the caller
        // owns zeroization.
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"s3cret-value");
        let mut value = adapter.reveal_bytes("fixture").unwrap();
        assert_eq!(value, b"s3cret-value");
        value.zeroize();
    }

    #[test]
    fn test_reveal_bytes_fails_on_missing_secret() {
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"v");
        assert!(adapter.reveal_bytes("nonexistent").is_err());
    }

    #[test]
    fn test_prove_access_fails_on_missing_secret() {
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"v");
        let err = adapter.prove_access("nonexistent").unwrap_err();
        assert!(matches!(err, CapbrokerError::Adapter(_)));
    }

    #[test]
    fn test_prove_access_fails_on_wrong_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"v");
        // Replace the identity with a different key: decryption must fail.
        let other = age::x25519::Identity::generate();
        use age::secrecy::ExposeSecret;
        std::fs::write(
            adapter.identity_path.clone(),
            format!("{}\n", other.to_string().expose_secret()),
        )
        .unwrap();
        assert!(adapter.prove_access("fixture").is_err());
    }

    #[test]
    fn test_permission_enforcement_rejects_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"v");
        if let Err(e) = adapter.check_permissions() {
            panic!("fresh owner-only setup should pass §9.1 check: {e}");
        }

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = adapter.check_permissions().unwrap_err();
        assert!(err.to_string().contains("group/world accessible"));

        // Restore dir, break the identity file instead.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            &adapter.identity_path,
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(adapter.check_permissions().is_err());
    }

    #[test]
    fn test_path_containment_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let (adapter, _) = setup_vault(dir.path(), b"v");
        // The schema layer rejects these names before the adapter runs; this
        // is the defense-in-depth check.
        assert!(adapter.secret_path("../escape").is_err());
        assert!(adapter.secret_path("a/b").is_err());
    }
}

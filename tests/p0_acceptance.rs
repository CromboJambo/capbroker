//! P0 acceptance tests (spec §11): the first vertical slice end-to-end
//! through the typed client against the real daemon binary.
//!
//! (a) vault permissions enforced at startup — the P0-enforceable slice of
//!     "agent uid cannot read the vault directory"; true uid separation is a
//!     deployment property (§9) that a single-uid test environment cannot exercise.
//! (b) proof verifies against the broker without re-disclosure.
//! (c) ledger replay reconstructs all four facts; consumed one-shots stay consumed.
//! (d) stolen token from a different process is rejected (peer-credential binding).
//! (e) broker restart kills the session; ledger history survives.
//! (f) out-of-bounds expiry (D6) rejected at session.open.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use capbroker_client::{
    CapbrokerClient, ClientError, OpId, CODE_ADAPTER, CODE_DENIED, CODE_EXPIRY_OUT_OF_BOUNDS,
    CODE_NOT_FOUND, CODE_PEER_MISMATCH, CODE_SESSION_INVALID,
};
use tempfile::TempDir;

/// Local alias — keeps bracketed array types away from secret-ish identifiers.
type Key32 = [u8; 32];

const AGENT_ID: &str = "test-agent";
/// Deterministic test keypair — never use a fixed key outside tests.
const AGENT_SIGNING: Key32 = [7u8; 32];

#[derive(Clone)]
struct RigConfig {
    vault_mode: u32,
    identity_mode: u32,
    session_ttl_secs: Option<u64>,
}

impl Default for RigConfig {
    fn default() -> Self {
        Self {
            vault_mode: 0o700,
            identity_mode: 0o600,
            session_ttl_secs: None,
        }
    }
}

struct TestRig {
    dir: TempDir,
    socket_path: PathBuf,
    ledger_path: PathBuf,
    vault_dir: PathBuf,
    identity_path: PathBuf,
    agents_path: PathBuf,
    hmac_key_path: PathBuf,
    agent_signing: Key32,
    /// Unique per rig — leak scans assert its absence from broker outputs.
    fixture_value: String,
    daemon: Option<Child>,
    log_rx: Option<mpsc::Receiver<String>>,
    config: RigConfig,
}

impl TestRig {
    fn setup(config: RigConfig) -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        // tempfile creates at umask mode; §9.1 requires owner-only.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let vault_dir = root.join("vault");
        std::fs::create_dir_all(vault_dir.join("secrets")).unwrap();
        std::fs::set_permissions(
            &vault_dir,
            std::fs::Permissions::from_mode(config.vault_mode),
        )
        .unwrap();
        // create_dir inherits the umask; §9.1 requires owner-only on secrets/.
        std::fs::set_permissions(
            vault_dir.join("secrets"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        // age identity + encrypted fixture secret (secrets-bridge layout).
        let identity = age::x25519::Identity::generate();
        use age::secrecy::ExposeSecret;
        let identity_path = root.join("identity.txt");
        std::fs::write(
            &identity_path,
            format!("{}\n", identity.to_string().expose_secret()),
        )
        .unwrap();
        std::fs::set_permissions(
            &identity_path,
            std::fs::Permissions::from_mode(config.identity_mode),
        )
        .unwrap();

        let fixture_value = format!("fixture-{}-value", uuid::Uuid::new_v4());
        let ciphertext = age::encrypt(&identity.to_public(), fixture_value.as_bytes()).unwrap();
        std::fs::write(vault_dir.join("secrets").join("fixture.age"), ciphertext).unwrap();

        // Agent registry: out-of-band Ed25519 public key (§4.1.1).
        let agents_path = root.join("agents.json");
        let pubkey_hex = capbroker_client::public_key_hex(&AGENT_SIGNING);
        std::fs::write(
            &agents_path,
            serde_json::json!({ "agents": { AGENT_ID: pubkey_hex } }).to_string(),
        )
        .unwrap();

        Self {
            dir,
            socket_path: root.join("capbroker.sock"),
            ledger_path: root.join("ledger.jsonl"),
            vault_dir,
            identity_path,
            agents_path,
            hmac_key_path: root.join("hmac.key"),
            agent_signing: AGENT_SIGNING,
            fixture_value,
            daemon: None,
            log_rx: None,
            config,
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_capbroker"));
        cmd.args([
            "--socket-path",
            self.socket_path.to_str().unwrap(),
            "--ledger-path",
            self.ledger_path.to_str().unwrap(),
            "--vault-dir",
            self.vault_dir.to_str().unwrap(),
            "--identity-file",
            self.identity_path.to_str().unwrap(),
            "--agents-file",
            self.agents_path.to_str().unwrap(),
            "--hmac-key-file",
            self.hmac_key_path.to_str().unwrap(),
        ]);
        if let Some(ttl) = self.config.session_ttl_secs {
            cmd.args(["--session-ttl-secs", &ttl.to_string()]);
        }
        cmd.stderr(Stdio::piped()).stdout(Stdio::null());
        cmd
    }

    /// Spawn and capture stderr via a drain thread.
    fn spawn(&mut self) -> Child {
        let mut child = self.command().spawn().expect("spawn capbroker");
        let mut stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stderr.read_to_string(&mut s);
            let _ = tx.send(s);
        });
        self.log_rx = Some(rx);
        child
    }

    /// Start the daemon and wait for the socket (up to 5s).
    fn start(&mut self) {
        self.daemon = Some(self.spawn());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if UnixStream::connect(&self.socket_path).is_ok() {
                return;
            }
            if Instant::now() > deadline {
                panic!(
                    "daemon did not start within 5s; stderr:\n{}",
                    self.drain_log()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Start and expect immediate refusal (non-zero exit); returns stderr.
    fn start_expect_refusal(&mut self) -> String {
        let mut child = self.spawn();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match child.try_wait().unwrap() {
                Some(status) => {
                    assert!(
                        !status.success(),
                        "daemon should have refused to start; stderr:\n{}",
                        self.drain_log()
                    );
                    return self.drain_log();
                }
                None => {
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        panic!("daemon should have refused to start but kept running");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn drain_log(&mut self) -> String {
        match self.log_rx.take() {
            Some(rx) => rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default(),
            None => String::new(),
        }
    }

    fn client(&self) -> CapbrokerClient {
        CapbrokerClient::connect(&self.socket_path).unwrap()
    }

    /// Full handshake: challenge → sign → open.
    fn open_session(&self, ttl_secs: Option<u64>) -> capbroker_client::SessionInfo {
        let mut client = self.client();
        client
            .open_session_signed(AGENT_ID, &self.agent_signing, ttl_secs)
            .unwrap()
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn restart(&mut self) {
        self.stop();
        self.start();
    }
}

impl Drop for TestRig {
    fn drop(&mut self) {
        self.stop();
    }
}

fn prove(name: &str) -> OpId {
    OpId::VaultProve {
        secret_name: name.into(),
    }
}

// ---- (a) vault permissions enforced at startup ----

#[test]
fn a_vault_permissions_enforced_at_startup() {
    // World-readable vault dir → refuse to start (§9.1).
    let mut rig = TestRig::setup(RigConfig {
        vault_mode: 0o755,
        ..Default::default()
    });
    let log = rig.start_expect_refusal();
    assert!(
        log.contains("group/world accessible"),
        "unexpected refusal log: {log}"
    );

    // World-readable identity file → refuse.
    let mut rig = TestRig::setup(RigConfig {
        identity_mode: 0o644,
        ..Default::default()
    });
    let log = rig.start_expect_refusal();
    assert!(log.contains("refusing to start"), "{log}");

    // Owner-only → starts fine (control).
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    assert!(rig.client().system_status().is_ok());
}

// ---- (b) proof verifies without re-disclosure ----

#[test]
fn b_proof_verifies_without_redisclosure() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);

    let mut client = rig.client();
    let op = prove("fixture");
    let decl = client
        .capability_declare(&session.session_token, &op, None, Some(true), None)
        .unwrap();
    assert_eq!(decl.status, "granted");
    let cap_id = decl.capability_id.unwrap();

    // Raw invoke so the leak scan sees the full delivered envelope.
    let raw = client
        .raw_call(
            "capability.invoke",
            serde_json::json!({
                "session_token": session.session_token,
                "capability_id": cap_id,
            }),
        )
        .unwrap();
    let raw_text = serde_json::to_string(&raw).unwrap();
    assert!(
        !raw_text.contains(&rig.fixture_value),
        "invoke response leaked the secret"
    );

    let inv: capbroker_client::InvokeInfo = serde_json::from_value(raw).unwrap();
    assert_eq!(inv.disclosure, "proof_only");
    assert_eq!(inv.proof.digest_hex.len(), 64);
    assert!(!inv.proof.digest_hex.contains(&rig.fixture_value));

    // Verify against the broker — no re-disclosure.
    let ver = client
        .proof_verify(&session.session_token, &inv.proof.digest_hex)
        .unwrap();
    assert!(ver.verified);
    assert_eq!(ver.seq, Some(inv.proof.seq));
    assert_eq!(ver.op, Some(op));

    // Tampered digest → not verified.
    let mut bad = inv.proof.digest_hex.clone();
    let first = if bad.starts_with('0') { '1' } else { '0' };
    bad.replace_range(0..1, &first.to_string());
    let ver2 = client.proof_verify(&session.session_token, &bad).unwrap();
    assert!(!ver2.verified);

    // The ledger contains no plaintext either.
    let ledger_text = std::fs::read_to_string(&rig.ledger_path).unwrap();
    assert!(
        !ledger_text.contains(&rig.fixture_value),
        "ledger leaked the secret"
    );
}

// ---- (c) ledger replay reconstructs the four facts ----

#[test]
fn c_ledger_replay_reconstructs_four_facts() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);
    let mut client = rig.client();
    let op = prove("fixture");
    let decl = client
        .capability_declare(&session.session_token, &op, None, None, None)
        .unwrap(); // one_shot defaults to true
    let cap_id = decl.capability_id.unwrap();
    client
        .capability_invoke(&session.session_token, &cap_id)
        .unwrap();

    // Ledger::open verifies the hash chain on open.
    let ledger = capbroker::ledger::Ledger::open(&rig.ledger_path).unwrap();
    let events = ledger.events();

    // The four distinct facts (§6), in order, for this capability.
    let facts: Vec<&str> = events
        .iter()
        .filter_map(|e| match &e.payload {
            capbroker::ledger::EventPayload::CapabilityAuthorized { capability_id, .. }
                if capability_id == &cap_id =>
            {
                Some("authorized")
            }
            capbroker::ledger::EventPayload::OperationExecuted { capability_id, .. }
                if capability_id == &cap_id =>
            {
                Some("executed")
            }
            capbroker::ledger::EventPayload::OperationCompleted { capability_id, .. }
                if capability_id == &cap_id =>
            {
                Some("completed")
            }
            capbroker::ledger::EventPayload::ResultDelivered { capability_id, .. }
                if capability_id == &cap_id =>
            {
                Some("delivered")
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        facts,
        vec!["authorized", "executed", "completed", "delivered"]
    );

    // Session lifecycle is ledgered too.
    assert!(events.iter().any(|e| matches!(
        e.payload,
        capbroker::ledger::EventPayload::SessionOpened { .. }
    )));

    // Replay reconstructs capability state; consumed one-shot stays consumed (§6/D2).
    let mut store = capbroker::capability::CapabilityStore::default();
    store.rehydrate(events);
    let cap = store
        .get(uuid::Uuid::parse_str(&cap_id).unwrap())
        .expect("rehydrated");
    assert!(cap.consumed);

    // Chain tamper detection: flip one bit in a middle line → open fails.
    let text = std::fs::read_to_string(&rig.ledger_path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 4);
    let mut tampered = lines.to_vec();
    let mutated: Vec<u8> = tampered[1]
        .as_bytes()
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if i == tampered[1].len() / 2 {
                b ^ 0x01
            } else {
                *b
            }
        })
        .collect();
    tampered[1] = std::str::from_utf8(&mutated).unwrap();
    let tampered_path = rig.dir.path().join("tampered.jsonl");
    std::fs::write(&tampered_path, tampered.join("\n") + "\n").unwrap();
    assert!(capbroker::ledger::Ledger::open(&tampered_path).is_err());

    // Middle-line deletion → seq gap detected.
    let mut truncated = lines.to_vec();
    truncated.remove(1);
    let trunc_path = rig.dir.path().join("truncated.jsonl");
    std::fs::write(&trunc_path, truncated.join("\n") + "\n").unwrap();
    assert!(capbroker::ledger::Ledger::open(&trunc_path).is_err());

    // Reordering → detected.
    let mut reordered = lines.to_vec();
    reordered.swap(1, 2);
    let reorder_path = rig.dir.path().join("reordered.jsonl");
    std::fs::write(&reorder_path, reordered.join("\n") + "\n").unwrap();
    assert!(capbroker::ledger::Ledger::open(&reorder_path).is_err());
}

// ---- (d) stolen token rejected from another process ----

#[test]
fn d_stolen_token_rejected_from_other_process() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);

    // Declare a capability so the stolen-token attempt has a realistic target.
    let mut client = rig.client();
    let decl = client
        .capability_declare(
            &session.session_token,
            &prove("fixture"),
            None,
            Some(false),
            None,
        )
        .unwrap();
    let cap_id = decl.capability_id.unwrap();

    // A DIFFERENT process presents the stolen token. Peer-credential binding
    // rejects it before capability state is consulted. Self-exec probe: this
    // test binary re-spawned with env markers; runs as a no-op in normal runs.
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["stolen_token_child_probe", "--exact", "--nocapture"])
        .env("CAPBROKER_STOLEN_SOCKET", rig.socket_path.to_str().unwrap())
        .env("CAPBROKER_STOLEN_TOKEN", &session.session_token)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("CHILD_OK"),
        "child probe failed: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Control: the SAME token works from THIS process — rejection is process
    // identity, not token invalidity.
    let inv = client
        .capability_invoke(&session.session_token, &cap_id)
        .unwrap();
    assert!(!inv.proof.digest_hex.is_empty());
}

#[test]
fn stolen_token_child_probe() {
    // Spawned by d_stolen_token_rejected_from_other_process with env markers;
    // a no-op pass in ordinary runs.
    let Ok(socket) = std::env::var("CAPBROKER_STOLEN_SOCKET") else {
        return;
    };
    let token = std::env::var("CAPBROKER_STOLEN_TOKEN").unwrap();
    let mut client = CapbrokerClient::connect(&socket).unwrap();
    let err = client
        .capability_invoke(&token, "00000000-0000-0000-0000-000000000000")
        .unwrap_err();
    match err {
        ClientError::Rpc { code, .. } if code == CODE_PEER_MISMATCH => {
            println!("CHILD_OK peer-credential binding rejected the stolen token");
        }
        other => panic!("expected peer mismatch (-32002), got {other:?}"),
    }
}

// ---- (e) restart kills session, preserves history ----

#[test]
fn e_restart_kills_session_preserves_history() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);
    let old_token = session.session_token.clone();
    let old_session_id = session.session_id.clone();

    let mut client = rig.client();
    let decl = client
        .capability_declare(&old_token, &prove("fixture"), None, Some(false), None)
        .unwrap();
    assert_eq!(decl.status, "granted");
    let cap_id = decl.capability_id.clone().unwrap();

    rig.restart(); // broker restart: sessions die (D2), ledger survives

    // Old token is dead.
    let mut client = rig.client();
    let err = client.capability_invoke(&old_token, &cap_id).unwrap_err();
    assert_eq!(err.code(), Some(CODE_SESSION_INVALID));

    // History survived: a fresh session can read pre-restart events.
    let fresh = rig.open_session(None);
    let tail = client.ledger_tail(&fresh.session_token, Some(100)).unwrap();
    let texts: Vec<String> = tail.events.iter().map(|e| e.to_string()).collect();
    assert!(
        texts
            .iter()
            .any(|t| t.contains("session_opened") && t.contains(&old_session_id)),
        "pre-restart session_opened missing from replayed ledger"
    );

    // The old capability belongs to a dead session's namespace: cross-session
    // lookup is NotFound (no existence oracle).
    let err = client
        .capability_invoke(&fresh.session_token, &cap_id)
        .unwrap_err();
    assert_eq!(err.code(), Some(CODE_NOT_FOUND));
}

// ---- (f) expiry bounds enforced at session.open (D6) ----

#[test]
fn f_expiry_bounds_enforced_at_session_open() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();

    // Out of bounds (15 min ≤ expiry ≤ 24 h) → rejected unconditionally,
    // before challenge or signature state is consulted.
    for bad_ttl in [60u64, 899, 86_401, 90_000] {
        let mut client = rig.client();
        let err = client
            .session_open(AGENT_ID, "deadbeef", Some(bad_ttl))
            .unwrap_err();
        assert_eq!(
            err.code(),
            Some(CODE_EXPIRY_OUT_OF_BOUNDS),
            "ttl {bad_ttl} should be rejected"
        );
    }

    // Bounds themselves are accepted, with expiry ≈ now + ttl.
    for good_ttl in [900u64, 3_600, 86_400] {
        let session = rig.open_session(Some(good_ttl));
        let expires = chrono::DateTime::parse_from_rfc3339(&session.expires_at).unwrap();
        let delta = expires.with_timezone(&chrono::Utc) - chrono::Utc::now();
        let expected = chrono::Duration::seconds(good_ttl as i64);
        assert!(
            (delta - expected).abs() < chrono::Duration::seconds(120),
            "ttl {good_ttl}: expiry delta {delta:?} far from expected"
        );
    }

    // Default (no ttl) → within bounds, ≈ DEFAULT_SESSION_TTL_SECS.
    let session = rig.open_session(None);
    let expires = chrono::DateTime::parse_from_rfc3339(&session.expires_at).unwrap();
    let delta = expires.with_timezone(&chrono::Utc) - chrono::Utc::now();
    let expected = chrono::Duration::seconds(capbroker::session::DEFAULT_SESSION_TTL_SECS as i64);
    assert!((delta - expected).abs() < chrono::Duration::seconds(120));
}

// ---- hardening extras ----

#[test]
fn unknown_agent_denied() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let mut client = rig.client();
    let err = client.session_challenge("ghost-agent").unwrap_err();
    assert_eq!(err.code(), Some(CODE_NOT_FOUND));
}

#[test]
fn unknown_method_rejected() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let mut client = rig.client();
    let err = client
        .raw_call("bogus.method", serde_json::json!({}))
        .unwrap_err();
    assert_eq!(err.code(), Some(-32601)); // JSON-RPC method-not-found
}

#[test]
fn one_shot_consumed_after_success() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);
    let mut client = rig.client();
    let decl = client
        .capability_declare(&session.session_token, &prove("fixture"), None, None, None)
        .unwrap();
    let cap_id = decl.capability_id.unwrap();
    client
        .capability_invoke(&session.session_token, &cap_id)
        .unwrap();
    // Second invoke: one-shot consumed → denied.
    let err = client
        .capability_invoke(&session.session_token, &cap_id)
        .unwrap_err();
    assert_eq!(err.code(), Some(CODE_DENIED));
}

#[test]
fn cross_session_namespace_isolation() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session_a = rig.open_session(None);
    let session_b = rig.open_session(None);

    let mut client_a = rig.client();
    let decl = client_a
        .capability_declare(
            &session_a.session_token,
            &prove("fixture"),
            None,
            None,
            None,
        )
        .unwrap();
    let cap_id = decl.capability_id.clone().unwrap();

    // B invokes A's capability → NotFound (no existence oracle).
    let mut client_b = rig.client();
    let err = client_b
        .capability_invoke(&session_b.session_token, &cap_id)
        .unwrap_err();
    assert_eq!(err.code(), Some(CODE_NOT_FOUND));

    // A invokes; B tries to verify A's proof digest → not verified (session-bound).
    let inv = client_a
        .capability_invoke(&session_a.session_token, &cap_id)
        .unwrap();
    let ver = client_b
        .proof_verify(&session_b.session_token, &inv.proof.digest_hex)
        .unwrap();
    assert!(!ver.verified);
}

#[test]
fn missing_secret_fails_closed() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);
    let mut client = rig.client();
    let decl = client
        .capability_declare(
            &session.session_token,
            &prove("nonexistent"),
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(decl.status, "granted"); // gate grants; the adapter fails closed
    let err = client
        .capability_invoke(&session.session_token, &decl.capability_id.unwrap())
        .unwrap_err();
    assert_eq!(err.code(), Some(CODE_ADAPTER));

    // The failure is auditable: operation_failed in the ledger.
    let ledger_text = std::fs::read_to_string(&rig.ledger_path).unwrap();
    assert!(ledger_text.contains("operation_failed"));
}

#[test]
fn challenge_single_use_and_process_bound() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let mut client = rig.client();

    // Full handshake works.
    let session = client
        .open_session_signed(AGENT_ID, &rig.agent_signing, None)
        .unwrap();
    assert!(!session.session_token.is_empty());

    // Same challenge presented again → consumed → denied.
    let challenge = client.session_challenge(AGENT_ID).unwrap();
    let sig =
        capbroker_client::sign_challenge(&rig.agent_signing, &challenge.challenge_hex).unwrap();
    client.session_open(AGENT_ID, &sig, None).unwrap();
    let err = client.session_open(AGENT_ID, &sig, None).unwrap_err();
    assert_eq!(err.code(), Some(CODE_NOT_FOUND));

    // Wrong key → signature verification fails.
    let challenge2 = client.session_challenge(AGENT_ID).unwrap();
    let wrong_key = [9u8; 32];
    let bad_sig = capbroker_client::sign_challenge(&wrong_key, &challenge2.challenge_hex).unwrap();
    let err = client.session_open(AGENT_ID, &bad_sig, None).unwrap_err();
    assert_eq!(err.code(), Some(CODE_SESSION_INVALID));
}

#[test]
fn path_traversal_op_denied_at_gate() {
    let mut rig = TestRig::setup(RigConfig::default());
    rig.start();
    let session = rig.open_session(None);
    let mut client = rig.client();
    // The schema layer rejects traversal names before the gate grants.
    let decl = client
        .capability_declare(
            &session.session_token,
            &prove("../etc/passwd"),
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(decl.status, "denied");
    assert!(decl.capability_id.is_none());
    // Denied declarations are ledgered.
    let ledger_text = std::fs::read_to_string(&rig.ledger_path).unwrap();
    assert!(ledger_text.contains("capability_denied"));
}

/// Helper kept out of the test list: ensure a path exists for diagnostics.
#[allow(dead_code)]
fn _assert_path(_p: &Path) {}

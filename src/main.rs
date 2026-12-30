//! capbroker daemon entry point.
//!
//! Startup is fail-closed in order: agents registry → vault permissions
//! (§9.1) → ledger chain verification (§6, corrupt = refuse to run) → guard
//! database (canonical mirror-guard, D1 — unreachable gate infrastructure =
//! refuse to run) → HMAC key → capability rehydration from ledger events.
//! Sessions are never restored (D2).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use ed25519_dalek::VerifyingKey;

use capbroker::adapters::clipboard::{ClipboardHandoff, SessionClipboard};
use capbroker::adapters::db::DbAdapter;
use capbroker::adapters::vault::VaultAdapter;
use capbroker::capability::CapabilityStore;
use capbroker::error::CapbrokerError;
use capbroker::gate::GateIntegration;
use capbroker::grants::GrantStore;
use capbroker::ledger::Ledger;
use capbroker::proof::ProofKey;
use capbroker::server::{run, Config, ServerState};
use capbroker::session::{SessionManager, DEFAULT_SESSION_TTL_SECS};

#[derive(Parser)]
#[command(
    name = "capbroker",
    version,
    about = "Fail-closed capability broker for user-session authority"
)]
struct Args {
    /// Unix socket path (created 0600). Default: $XDG_RUNTIME_DIR/capbroker.sock.
    #[arg(long)]
    socket_path: Option<PathBuf>,

    /// Append-only ledger path. Default: ~/.local/state/capbroker/ledger.jsonl.
    #[arg(long)]
    ledger_path: Option<PathBuf>,

    /// Vault directory (secrets-bridge layout: <dir>/secrets/<name>.age).
    /// Must be owner-only (0700) or the broker refuses to start (§9.1).
    #[arg(long)]
    vault_dir: PathBuf,

    /// age X25519 identity file for vault decryption. Must be owner-only.
    #[arg(long)]
    identity_file: PathBuf,

    /// Agents registry JSON: {"agents": {"<agent_id>": "<ed25519 pubkey hex>"}}.
    /// Public keys are registered out-of-band (§4.1.1).
    #[arg(long)]
    agents_file: PathBuf,

    /// HMAC proof key (32 raw bytes). Bootstrapped with random bytes at 0600
    /// when absent. Default: next to the ledger. Rotation invalidates proofs.
    #[arg(long)]
    hmac_key_file: Option<PathBuf>,

    /// mirror-guard database (action_requests provenance anchors + concierge
    /// pending/interrupted queues). Created 0600 if absent; the broker refuses
    /// to start if it cannot be opened (§5.3, §9.5). Default: next to the ledger.
    #[arg(long)]
    guard_db: Option<PathBuf>,

    /// Operator DB allowlist for the P2 db_query adapter (JSON: database keys
    /// → absolute SQLite paths → allowlisted tables/columns). Must be
    /// owner-only or the broker refuses to start (§9.1 discipline). When
    /// absent, db_query ops are denied fail-closed at execution.
    #[arg(long)]
    db_allowlist: Option<PathBuf>,

    /// D9 grant store — capbroker-owned authorization state (pre-grants +
    /// cycle counts), kept separate from guard.db: detection ≠ authorization.
    /// Created 0600 if absent; the broker refuses to start if it cannot be
    /// opened (§5.3 discipline). Default: next to the ledger.
    #[arg(long)]
    grants_db: Option<PathBuf>,

    /// D10 auto-clear window for AppFill clipboard handoffs: seconds a secret
    /// stays on the session clipboard before the broker clears it. This is
    /// the bound on the documented residual (clipboard briefly readable by
    /// other apps). Provenance: set_at 2026-12-30, reason "D10 bounded
    /// exposure window — user decision", source "specs/CAPBROKER_SPEC.md D10".
    #[arg(long, default_value_t = 30)]
    clipboard_clear_after_secs: u64,

    /// Daemon-wide default session TTL in seconds (D6 bounds: 900..=86400).
    #[arg(long, default_value_t = DEFAULT_SESSION_TTL_SECS)]
    session_ttl_secs: u64,
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("capbroker: {e}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<(), CapbrokerError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    let socket_path = args.socket_path.unwrap_or_else(|| {
        let dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(dir).join("capbroker.sock")
    });
    let ledger_path = args.ledger_path.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
        Path::new(&home).join(".local/state/capbroker/ledger.jsonl")
    });
    let hmac_key_file = args.hmac_key_file.unwrap_or_else(|| {
        ledger_path
            .parent()
            .map(|p| p.join("hmac.key"))
            .unwrap_or_else(|| PathBuf::from("hmac.key"))
    });
    let guard_db_path = args.guard_db.unwrap_or_else(|| {
        ledger_path
            .parent()
            .map(|p| p.join("guard.db"))
            .unwrap_or_else(|| PathBuf::from("guard.db"))
    });
    let grants_db_path = args.grants_db.unwrap_or_else(|| {
        ledger_path
            .parent()
            .map(|p| p.join("grants.db"))
            .unwrap_or_else(|| PathBuf::from("grants.db"))
    });

    // 1. Agents registry — out-of-band Ed25519 public keys (§4.1.1).
    let registry = load_agents(&args.agents_file)?;
    tracing::info!(agents = registry.len(), "agents registry loaded");

    // 2. Vault permissions — fail closed BEFORE touching the ledger, so a
    //    refused start leaves no side effects (§9.1, acceptance test a).
    let vault = VaultAdapter::new(args.vault_dir.clone(), args.identity_file.clone());
    vault.check_permissions()?;

    // 2b. DB adapter allowlist (P2) — same §9.1 discipline: owner-only or
    //     refuse to start. Absent allowlist = db_query denied fail-closed at
    //     execution (the op still pends at the gate like any review-tier op).
    let db = DbAdapter::new(args.db_allowlist.clone())?;
    if db.is_configured() {
        tracing::info!("db query allowlist loaded");
    } else {
        tracing::info!("no --db-allowlist configured — db_query ops denied fail-closed");
    }

    // 3. Ledger — chain verification; corrupt ledger = refuse to run (§6/§9.5).
    if let Some(parent) = ledger_path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let ledger = Ledger::open(&ledger_path)?;
    if ledger.seq() > 0 {
        tracing::info!(events = ledger.seq(), "ledger replayed");
    }

    // 3b. Guard database (canonical mirror-guard, D1) — fail closed: a broker
    // that cannot reach its gate infrastructure would deny every declare with
    // an opaque error, so refuse to start instead (§5.3, §9.5).
    let gate = GateIntegration::open(&guard_db_path)?;
    tracing::info!(path = %guard_db_path.display(), "guard database ready");

    // 3c. Grant store (D9) — capbroker-owned authorization state, separate
    //     from guard.db (detection ≠ authorization). Fail closed like the
    //     gate: a broker that cannot reach its grant infrastructure refuses
    //     to start rather than serving fail-closed-by-accident (§5.3).
    let grants = GrantStore::open(&grants_db_path)?;
    tracing::info!(path = %grants_db_path.display(), "grant store ready");

    // 3d. Clipboard handoff (D10) — AppFill places secrets on the session
    //     clipboard with a bounded auto-clear. The daemon starts without a
    //     graphical session; AppFill then fails honestly at handoff time
    //     (no startup refusal — other ops don't need it).
    if args.clipboard_clear_after_secs < 1 {
        return Err(CapbrokerError::InvalidParams(
            "--clipboard-clear-after-secs must be >= 1".into(),
        ));
    }
    let clipboard = Arc::new(ClipboardHandoff::new(
        Arc::new(SessionClipboard),
        Duration::from_secs(args.clipboard_clear_after_secs),
    ));

    // 4. Capability rehydration from ledger events (§6). Sessions are NOT
    //    restored (D2): broker restart invalidates all outstanding sessions.
    let mut capabilities = CapabilityStore::default();
    capabilities.rehydrate(ledger.events());

    // 5. HMAC proof key.
    let (proof_key, bootstrapped) = ProofKey::load_or_bootstrap(&hmac_key_file)?;
    if bootstrapped {
        tracing::warn!(
            path = %hmac_key_file.display(),
            "bootstrapped fresh HMAC proof key — existing proofs will not verify"
        );
    }

    let sessions = SessionManager::new(registry);
    let state = Arc::new(ServerState::new(
        Config {
            default_session_ttl_secs: args.session_ttl_secs,
        },
        sessions,
        capabilities,
        ledger,
        vault,
        db,
        grants,
        clipboard,
        proof_key,
        gate,
    ));

    run(state, &socket_path)
}

/// Load the out-of-band agent registry: `{"agents": {"<id>": "<pubkey hex>"}}`.
fn load_agents(path: &Path) -> Result<HashMap<String, VerifyingKey>, CapbrokerError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| CapbrokerError::Internal(format!("agents file {}: {e}", path.display())))?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
        CapbrokerError::Internal(format!("agents file {}: invalid JSON: {e}", path.display()))
    })?;
    let agents = value
        .get("agents")
        .and_then(|a| a.as_object())
        .ok_or_else(|| {
            CapbrokerError::Internal(
                "agents file must contain an \"agents\" object mapping id → pubkey hex".into(),
            )
        })?;

    let mut registry = HashMap::new();
    for (agent_id, key_hex) in agents {
        let Some(hex_str) = key_hex.as_str() else {
            return Err(CapbrokerError::Internal(format!(
                "agent '{agent_id}': public key must be a hex string"
            )));
        };
        let bytes = hex::decode(hex_str.trim()).map_err(|_| {
            CapbrokerError::Internal(format!("agent '{agent_id}': invalid hex public key"))
        })?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            CapbrokerError::Internal(format!("agent '{agent_id}': public key must be 32 bytes"))
        })?;
        let vk = VerifyingKey::from_bytes(&arr).map_err(|_| {
            CapbrokerError::Internal(format!("agent '{agent_id}': invalid ed25519 public key"))
        })?;
        registry.insert(agent_id.clone(), vk);
    }
    if registry.is_empty() {
        return Err(CapbrokerError::Internal(
            "agents registry is empty — no agent could authenticate".into(),
        ));
    }
    Ok(registry)
}

//! capbroker-anchor — P3 thread 2 tailer (specs/P3_ANCHORING_SCOPE.md §3).
//!
//! Runs one anchor pass and exits: cron/dinit-timer friendly, idempotent via
//! resume-from-max-anchored-seq in the mirror-log db itself. Watch mode is
//! deferred — a periodic oneshot has no long-running process to babysit, and
//! every run re-verifies continuity from the ledger head anyway.
//!
//! Deployment (§8): runs under its own uid, reads the broker ledger via ACL,
//! writes only through mirror-log's CLI path (`mirror-log --db <db> append`).
//! The tailer never creates the mirror-log db — initialize it first
//! (`mirror-log --db <path> info`) if it does not exist.
//!
//! Exit codes: 0 = ingested or nothing new; 1 = gap alarm or any failure
//! (gaps are security events — §3.3 — framed distinctly on stderr).

use std::path::PathBuf;

use clap::Parser;

use capbroker::anchor::{anchor_once, open_mirror_readonly, AnchorError, CliIngest};

#[derive(Parser)]
#[command(about = "Anchor a capbroker ledger into mirror-log (one idempotent pass)")]
struct Args {
    /// Path to the broker's ledger JSONL (read-only; ACL-granted).
    #[arg(long)]
    ledger: PathBuf,

    /// Path to the mirror-log SQLite db.
    #[arg(long)]
    mirror_log_db: PathBuf,

    /// mirror-log binary.
    #[arg(long, default_value = "mirror-log")]
    mirror_log_bin: PathBuf,

    /// Event source tag stored in mirror-log.
    #[arg(long, default_value = "capbroker-ledger")]
    source: String,

    /// Meta JSON stored with each event.
    #[arg(long, default_value = r#"{"broker":"capbroker"}"#)]
    meta: String,
}

fn main() {
    let args = Args::parse();

    // Resume read is read-only; the CLI spawn does the writing with its own
    // connection. A missing db is an honest error with a hint, never a silent
    // create (§8 posture).
    let conn = match open_mirror_readonly(&args.mirror_log_db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mirror-log db unavailable: {e}");
            std::process::exit(1);
        }
    };

    let ingest = CliIngest::new(&args.mirror_log_bin, &args.mirror_log_db);
    match anchor_once(&args.ledger, &ingest, &args.source, &args.meta, &conn) {
        Ok(stats) => {
            println!(
                "anchor pass: {} event(s) ingested, {} already anchored (resumed from {}, ledger head {})",
                stats.ingested,
                stats.already_anchored,
                match stats.resumed_from {
                    Some(s) => s.to_string(),
                    None => "genesis".into(),
                },
                match stats.ledger_max_seq {
                    Some(s) => s.to_string(),
                    None => "empty ledger".into(),
                },
            );
        }
        Err(e @ AnchorError::Gap(_)) => {
            // Security event framing (§3.3): stop, report, never resync.
            eprintln!("{e}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("anchor failed: {e}");
            std::process::exit(1);
        }
    }
}

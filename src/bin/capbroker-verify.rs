//! capbroker-verify — standalone ledger chain integrity check (T7 detection).
//!
//! The hash chain detects rewriting of existing records; this tool is the
//! detector operators can run without touching the broker. Read-only by
//! contract: it never creates, appends, or locks the ledger file, so it is
//! safe against a live daemon — and necessary, because the alternative
//! (restarting the broker to force a re-verify) would kill every session (D2).
//!
//! Checks, per line: valid JSON, contiguous `seq`, and `prev_hash` linkage to
//! the sha256 of the previous line's canonical bytes. Exit 0 = intact,
//! exit 1 = broken or unreadable (diagnostic on stderr).
//!
//! Residual risk, stated honestly (spec §10 T3/T7): the chain detects
//! rewriting, truncation, and reordering — not fabrication. A compromised
//! broker can emit internally-consistent new events; only external anchoring
//! (mirror-log ingestion, P3) detects that.

use std::path::PathBuf;

use clap::Parser;

use capbroker::ledger::verify_chain;

#[derive(Parser)]
#[command(about = "Verify a capbroker ledger's hash chain (read-only)")]
struct Args {
    /// Path to the broker's ledger JSONL.
    ledger: PathBuf,

    /// Print a summary of the last N events on success.
    #[arg(long, default_value_t = 5)]
    tail: u64,
}

fn main() {
    let args = Args::parse();
    match verify_chain(&args.ledger) {
        Ok(report) => {
            let count = report.events.len();
            println!(
                "ledger intact: {count} event{} (seq 0..={})",
                if count == 1 { "" } else { "s" },
                count.saturating_sub(1)
            );
            if let Some(head) = &report.last_hash {
                println!("head hash: {head}");
            }
            if args.tail > 0 && count > 0 {
                println!(
                    "last {} event{}:",
                    args.tail.min(count as u64),
                    if args.tail == 1 { "" } else { "s" }
                );
                for event in report.events.iter().rev().take(args.tail as usize) {
                    // EventPayload is serde-tagged ("event"): the tag key is
                    // the variant name — a stable, human-readable kind.
                    let kind = serde_json::to_value(&event.payload)
                        .ok()
                        .and_then(|v| v.get("event").and_then(|e| e.as_str().map(String::from)))
                        .unwrap_or_else(|| "?".into());
                    println!("  #{} {} @ {}", event.seq, kind, event.ts);
                }
            }
        }
        Err(e) => {
            eprintln!("capbroker-verify: {e}");
            std::process::exit(1);
        }
    }
}

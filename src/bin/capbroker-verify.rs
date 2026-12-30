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

use capbroker::anchor::{compare, open_mirror_readonly, Divergence};
use capbroker::ledger::verify_chain;

#[derive(Parser)]
#[command(about = "Verify a capbroker ledger's hash chain (read-only)")]
struct Args {
    /// Path to the broker's ledger JSONL.
    ledger: PathBuf,

    /// Print a summary of the last N events on success.
    #[arg(long, default_value_t = 5)]
    tail: u64,

    /// Compare against an external mirror-log copy (P3 thread 2): divergence
    /// report; exit 1 on any divergence class. An unanchored tail is tail lag
    /// — informational, not a divergence.
    #[arg(long, value_name = "DB")]
    compare_mirror_log: Option<PathBuf>,

    /// Source tag the anchor tailer stored events under.
    #[arg(long, default_value = "capbroker-ledger")]
    anchor_source: String,
}

fn print_divergences(divergences: &[Divergence]) {
    for d in divergences {
        match d {
            Divergence::Hole { missing } => {
                println!("  DIVERGENCE hole: external copy missing seqs {missing:?}");
            }
            Divergence::HashMismatch { seq } => {
                println!("  DIVERGENCE hash mismatch at seq {seq}: external content differs from the broker line");
            }
            Divergence::RewriteDivergence { seq, variants } => {
                println!("  DIVERGENCE rewrite at seq {seq}: {variants} distinct external contents (ledger rewritten under an intact anchor?)");
            }
            Divergence::ExternalAhead { seqs } => {
                println!("  DIVERGENCE external ahead: seqs {seqs:?} exist externally but not in the broker ledger (truncation below the anchored horizon, or wrong db/source)");
            }
            Divergence::ExternalCorrupt { count } => {
                println!("  DIVERGENCE corrupt external rows: {count} row(s) under the anchor source are not valid ledger JSON");
            }
        }
    }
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

            // P3 thread 2: external comparison against the mirror-log copy.
            // Runs only after the broker chain verifies intact — a broken
            // chain is already a terminal finding, and comparing a ledger
            // whose history it no longer agrees with would muddy the report.
            if let Some(db) = &args.compare_mirror_log {
                let conn = match open_mirror_readonly(db) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("capbroker-verify: mirror-log db unavailable: {e}");
                        std::process::exit(1);
                    }
                };
                match compare(&args.ledger, &conn, &args.anchor_source) {
                    Ok(cmp) => {
                        println!(
                            "external copy: {} event(s) under source '{}' (max anchored seq {})",
                            cmp.external_events,
                            args.anchor_source,
                            match cmp.max_anchored_seq {
                                Some(s) => s.to_string(),
                                None => "none".into(),
                            },
                        );
                        if !cmp.unanchored_tail.is_empty() {
                            let tail = &cmp.unanchored_tail;
                            println!(
                                "unanchored tail: {} broker event(s) beyond the anchor horizon ({:?}{}) — tail lag, informational",
                                tail.len(),
                                tail.first().copied().unwrap_or(0),
                                if tail.len() > 1 {
                                    format!("..={}", tail.last().copied().unwrap_or(0))
                                } else {
                                    String::new()
                                },
                            );
                        }
                        if cmp.is_clean() {
                            println!(
                                "clean: external copy matches the broker ledger through the anchored horizon"
                            );
                        } else {
                            println!("DIVERGENCE ({} class(es)):", cmp.divergences.len());
                            print_divergences(&cmp.divergences);
                            std::process::exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("capbroker-verify: comparison failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("capbroker-verify: {e}");
            std::process::exit(1);
        }
    }
}

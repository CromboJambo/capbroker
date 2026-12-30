//! P3 thread 2 — mirror-log ingestion tailer and comparison.
//!
//! Design, detection semantics, and the honest residual live in
//! `specs/P3_ANCHORING_SCOPE.md`; this module is the executable form of §3.
//!
//! Posture (user rulings 2026-12-30):
//! - The tailer runs under its own uid and reads the broker ledger via ACL;
//!   it never writes the ledger (§8).
//! - Writes go through mirror-log's own CLI path (`mirror-log --db <db>
//!   append`), never direct INSERTs into mirror-log tables. The `stdin`
//!   command is disqualified: it routes through the chunking pipeline and
//!   stages events for approval — transformation + side effects, wrong tool
//!   for a verbatim audit copy.
//! - Reads (resume, comparison) are read-only SQL against the stable `events`
//!   schema; the tailer never creates the mirror-log db.
//! - Gaps are security events (§3.3): stop and report, never silently resync.
//!
//! Convention: capbroker's JSONL lines carry `seq` natively, so chain data
//! needs no stored copy — `event_hash` is a comparison-time recomputation
//! (sha256 of the stored content, which equals the broker line's canonical
//! bytes minus the trailing newline: exactly what `ledger::append` chains
//! on). Resume is a `json_extract` query over content; mirror-log's append
//! does NOT dedup (plain INSERT), so the seq-skip below is what keeps re-runs
//! idempotent — do not "simplify" it away.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

/// One broker ledger line: parsed `seq` + canonical bytes (the line minus the
/// trailing newline — exactly what capbroker chains on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerLine {
    pub seq: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    #[error("ledger read failed: {0}")]
    LedgerRead(std::io::Error),
    #[error("ledger line {line_no}: invalid JSON or missing seq: {reason}")]
    BadLine { line_no: usize, reason: String },
    #[error("mirror-log db open failed: {0}")]
    DbOpen(String),
    #[error("mirror-log db read failed: {0}")]
    MirrorDb(rusqlite::Error),
    /// §3.3: a gap means the external copy and the broker file disagreed about
    /// history — exactly what an attacker creates. Stop and report; never
    /// silently resync.
    #[error("GAP ALARM: {0}")]
    Gap(String),
    #[error("ingest failed: {0}")]
    Ingest(String),
}

/// Open the mirror-log db read-only (busy_timeout per capbroker discipline).
/// The tailer never creates the db: a missing file is an honest error with a
/// hint, not a silent side effect.
pub fn open_mirror_readonly(path: &Path) -> Result<Connection, AnchorError> {
    let conn =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| {
            // Most likely cause: the db does not exist yet. Say so plainly.
            AnchorError::DbOpen(format!(
                "{e} at {} (if this is a fresh db, initialize it first: \
             mirror-log --db {} info)",
                path.display(),
                path.display()
            ))
        })?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(AnchorError::MirrorDb)?;
    Ok(conn)
}

/// Read all ledger lines, validating JSON + `seq` presence. Honest failure on
/// open/read (§8): a blind tailer that looks alive is worse than a dead one
/// that alarms — permission errors surface here, never as zero events.
pub fn read_ledger_lines(path: &Path) -> Result<Vec<LedgerLine>, AnchorError> {
    let file = std::fs::File::open(path).map_err(AnchorError::LedgerRead)?;
    let reader = std::io::BufReader::new(file);
    let mut out = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(AnchorError::LedgerRead)?;
        if line.trim().is_empty() {
            continue; // trailing newline epilogue — not an event
        }
        let v: Value = serde_json::from_str(&line).map_err(|e| AnchorError::BadLine {
            line_no: idx + 1,
            reason: e.to_string(),
        })?;
        let seq = v
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| AnchorError::BadLine {
                line_no: idx + 1,
                reason: "no numeric 'seq' field".into(),
            })?;
        out.push(LedgerLine {
            seq,
            bytes: line.into_bytes(),
        });
    }
    Ok(out)
}

/// Max anchored `seq` for `source` in the mirror-log db. `None` = nothing
/// anchored yet. Read-only SQL against the stable schema; writes always go
/// through mirror-log's own path.
pub fn max_anchored_seq(conn: &Connection, source: &str) -> Result<Option<u64>, AnchorError> {
    let row: Option<i64> = conn
        .query_row(
            "SELECT MAX(CAST(json_extract(content, '$.seq') AS INTEGER)) \
             FROM events WHERE source = ?1",
            [source],
            |r| r.get(0),
        )
        .map_err(AnchorError::MirrorDb)?;
    Ok(row.map(|v| v as u64))
}

/// Ingest boundary (test seam — the clipboard.rs pattern). The production impl
/// spawns mirror-log's CLI per event; tests capture or redirect in memory.
pub trait Ingest {
    fn append(&self, source: &str, meta: &str, line: &[u8]) -> Result<(), AnchorError>;
}

/// Production ingest: one spawn per event — `mirror-log --db <db> append
/// --source <src> --meta <meta> '<content>'`. Audit volume (human-scale ops)
/// makes per-event spawns negligible; the batch `stdin` path is staging-flow,
/// disqualified for verbatim fidelity.
pub struct CliIngest {
    bin: PathBuf,
    db: PathBuf,
}

impl CliIngest {
    pub fn new(bin: impl Into<PathBuf>, db: impl Into<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            db: db.into(),
        }
    }
}

impl Ingest for CliIngest {
    fn append(&self, source: &str, meta: &str, line: &[u8]) -> Result<(), AnchorError> {
        let content = std::str::from_utf8(line)
            .map_err(|e| AnchorError::Ingest(format!("ledger line is not valid UTF-8: {e}")))?;
        // Global args precede the subcommand (mirror-log's Cli.db is a
        // parent-struct arg, not marked global). No shell involved — the
        // content passes as a single argv element, binary-safe.
        let out = Command::new(&self.bin)
            .arg("--db")
            .arg(&self.db)
            .arg("append")
            .arg("--source")
            .arg(source)
            .arg("--meta")
            .arg(meta)
            .arg(content)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                AnchorError::Ingest(format!("spawn {} failed: {e}", self.bin.display()))
            })?;
        if !out.status.success() {
            return Err(AnchorError::Ingest(format!(
                "mirror-log append exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        // A crash between mirror-log's tx commit and exit could duplicate one
        // event on retry (append does not dedup). compare() treats duplicate
        // identical rows for a seq as clean, so the edge is handled honestly
        // downstream rather than papered over here.
        Ok(())
    }
}

/// Stats for one anchor run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AnchorStats {
    /// Lines skipped because their seq is already anchored.
    pub already_anchored: u64,
    /// Lines ingested this run.
    pub ingested: u64,
    /// Highest seq in the ledger file (None = empty file).
    pub ledger_max_seq: Option<u64>,
    /// Resume point used (None = first run / nothing anchored).
    pub resumed_from: Option<u64>,
}

/// One anchor pass (§3.1/§3.3): rescan the whole ledger (audit volume makes
/// this cheap and rotation-robust), skip seqs ≤ the max anchored seq, enforce
/// continuity on the new range, ingest via `ingest`. Idempotent across runs:
/// resume lives in the mirror-log db itself — self-describing, no state file
/// to lose. A mid-run ingest failure is self-healing: the next run resumes
/// from the max anchored seq and re-ingests only what is missing.
pub fn anchor_once(
    ledger: &Path,
    ingest: &dyn Ingest,
    source: &str,
    meta: &str,
    conn: &Connection,
) -> Result<AnchorStats, AnchorError> {
    let lines = read_ledger_lines(ledger)?;
    let anchored = max_anchored_seq(conn, source)?;

    // Continuity enforcement (§3.3) — gaps are security events, not noise.
    if let Some(first) = lines.first() {
        match anchored {
            None => {
                if first.seq != 0 {
                    return Err(AnchorError::Gap(format!(
                        "ledger starts at seq {} with nothing anchored — expected genesis \
                         seq 0; the ledger may have been recreated",
                        first.seq
                    )));
                }
            }
            Some(a) => {
                let head = lines.last().map(|l| l.seq).unwrap_or(a);
                if head < a {
                    return Err(AnchorError::Gap(format!(
                        "ledger head seq {head} is below the anchored horizon {a} — the \
                         broker may have truncated or rotated; the external copy holds \
                         history the file no longer does"
                    )));
                }
                if let Some(next) = lines.iter().find(|l| l.seq > a) {
                    if next.seq != a + 1 {
                        return Err(AnchorError::Gap(format!(
                            "anchored through seq {a} but the next ledger line is seq {} — \
                             events are missing between the copies",
                            next.seq
                        )));
                    }
                }
            }
        }
    }

    let new_lines: Vec<&LedgerLine> = match anchored {
        Some(a) => lines.iter().filter(|l| l.seq > a).collect(),
        None => lines.iter().collect(),
    };
    // Internal continuity within the new range (the boundary check above
    // covers the resume seam; this catches holes inside the file itself —
    // including duplicate seqs, which are a rewrite signal).
    for w in new_lines.windows(2) {
        if w[1].seq != w[0].seq + 1 {
            return Err(AnchorError::Gap(format!(
                "non-contiguous seqs in ledger: {} then {}",
                w[0].seq, w[1].seq
            )));
        }
    }

    if !new_lines.is_empty() {
        for l in &new_lines {
            ingest.append(source, meta, &l.bytes)?;
        }
    }

    Ok(AnchorStats {
        already_anchored: lines.len() as u64 - new_lines.len() as u64,
        ingested: new_lines.len() as u64,
        ledger_max_seq: lines.last().map(|l| l.seq),
        resumed_from: anchored,
    })
}

/// Divergence classes (§3.4). Exit-code policy lives in the bins: only a
/// clean report (unanchored tail aside) is an exit-0 condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    /// External copy is missing mid-range seqs it has neighbors for.
    Hole { missing: Vec<u64> },
    /// One external row for a broker seq, bytes differ — tampering on one
    /// side (event_hash is recomputed here, never stored: byte comparison
    /// against the verbatim copy IS the hash check).
    HashMismatch { seq: u64 },
    /// Multiple distinct external contents for one broker seq — the ledger was
    /// rewritten under an intact anchor (or divergently double-ingested).
    RewriteDivergence { seq: u64, variants: usize },
    /// External holds seqs the broker no longer has — broker truncated below
    /// the anchored horizon, or wrong db/source. Critical.
    ExternalAhead { seqs: Vec<u64> },
    /// Rows under the anchor source that are not valid ledger JSON with a
    /// seq — corruption or foreign writes into the source tag.
    ExternalCorrupt { count: usize },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompareReport {
    pub broker_events: u64,
    pub external_events: u64,
    /// Highest seq present in the external copy (None = nothing anchored).
    pub max_anchored_seq: Option<u64>,
    /// Broker seqs beyond the anchored horizon — contiguous by construction
    /// on an append-only ledger. Tail lag is normal; informational, reported
    /// always (signal #2 — silence monitoring — lives here).
    pub unanchored_tail: Vec<u64>,
    pub divergences: Vec<Divergence>,
}

impl CompareReport {
    pub fn is_clean(&self) -> bool {
        self.divergences.is_empty()
    }
}

/// Compare the broker ledger against the external copy (§3.4). Matching is
/// byte-exact: external content must equal the broker's canonical line bytes
/// (the tailer stores verbatim; mirror-log TEXT round-trips UTF-8 exactly).
pub fn compare(
    ledger: &Path,
    conn: &Connection,
    source: &str,
) -> Result<CompareReport, AnchorError> {
    let lines = read_ledger_lines(ledger)?;

    // External events grouped by parsed seq. Unparseable rows are counted,
    // not fatal — a corrupt row IS a finding (ExternalCorrupt), and compare
    // reports rather than crashes. json_extract in SQL would fail the whole
    // query on one bad row; parsing in Rust keeps findings per-row.
    let mut external: BTreeMap<u64, Vec<Vec<u8>>> = BTreeMap::new();
    let mut corrupt = 0usize;
    {
        let mut stmt = conn
            .prepare("SELECT content FROM events WHERE source = ?1")
            .map_err(AnchorError::MirrorDb)?;
        let rows = stmt
            .query_map([source], |r| r.get::<_, String>(0))
            .map_err(AnchorError::MirrorDb)?;
        for row in rows {
            let content = row.map_err(AnchorError::MirrorDb)?;
            match serde_json::from_str::<Value>(&content).ok().and_then(|v| {
                v.get("seq")
                    .and_then(Value::as_u64)
                    .map(|s| (s, content.into_bytes()))
            }) {
                Some((seq, bytes)) => external.entry(seq).or_default().push(bytes),
                None => corrupt += 1,
            }
        }
    }

    let max_ext = external.keys().max().copied();
    let broker_seqs: std::collections::HashSet<u64> = lines.iter().map(|l| l.seq).collect();

    let mut report = CompareReport {
        broker_events: lines.len() as u64,
        external_events: external.values().map(|v| v.len() as u64).sum(),
        max_anchored_seq: max_ext,
        ..Default::default()
    };

    let mut holes = Vec::new();
    for line in &lines {
        match external.get(&line.seq) {
            None => {
                // Beyond the anchored horizon → tail lag (informational);
                // below it with neighbors present → hole (divergence).
                match max_ext {
                    Some(h) if line.seq < h => holes.push(line.seq),
                    _ => report.unanchored_tail.push(line.seq),
                }
            }
            Some(variants) => {
                let mismatches = variants
                    .iter()
                    .filter(|v| v.as_slice() != line.bytes)
                    .count();
                if mismatches > 0 {
                    if variants.len() == 1 {
                        report
                            .divergences
                            .push(Divergence::HashMismatch { seq: line.seq });
                    } else {
                        report.divergences.push(Divergence::RewriteDivergence {
                            seq: line.seq,
                            variants: variants.len(),
                        });
                    }
                }
                // mismatches == 0: clean — including duplicate identical rows
                // (double-ingest of the same bytes is not a divergence).
            }
        }
    }
    if !holes.is_empty() {
        holes.sort_unstable();
        report.divergences.push(Divergence::Hole { missing: holes });
    }

    let ahead: Vec<u64> = external
        .keys()
        .filter(|s| !broker_seqs.contains(s))
        .copied()
        .collect();
    if !ahead.is_empty() {
        report
            .divergences
            .push(Divergence::ExternalAhead { seqs: ahead });
    }
    if corrupt > 0 {
        report
            .divergences
            .push(Divergence::ExternalCorrupt { count: corrupt });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;

    // --- fixtures ---

    /// Hand-built mirror-log `events` schema (matches mirror-log's
    /// schema.sql; stable and small — no dev-dep on the full crate).
    fn test_db() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("mirror.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE events (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                source TEXT NOT NULL,
                content TEXT NOT NULL,
                meta TEXT,
                ingested_at INTEGER NOT NULL DEFAULT (unixepoch()),
                content_hash TEXT
            );",
        )
        .unwrap();
        (dir, conn)
    }

    /// Minimal capbroker-shaped ledger lines. The tailer needs valid JSON with
    /// a `seq`; chain hashes are verify_chain's job, not the tailer's.
    fn write_ledger(dir: &Path, seqs: &[u64]) -> PathBuf {
        let path = dir.join("ledger.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        for s in seqs {
            writeln!(
                f,
                r#"{{"seq":{},"prev_hash":null,"ts":"2026-12-30T00:00:00Z"}}"#,
                s
            )
            .unwrap();
        }
        path
    }

    #[derive(Default)]
    struct MockIngest {
        calls: Mutex<Vec<(String, String)>>, // (source, line)
    }

    impl Ingest for MockIngest {
        fn append(&self, source: &str, _meta: &str, line: &[u8]) -> Result<(), AnchorError> {
            self.calls
                .lock()
                .unwrap()
                .push((source.into(), String::from_utf8_lossy(line).into_owned()));
            Ok(())
        }
    }

    /// Seed the external copy verbatim from real ledger lines (what a faithful
    /// tailer produces), so byte-matching in compare() is exercised honestly.
    fn seed_external(conn: &Connection, source: &str, lines: &[LedgerLine]) {
        for (i, l) in lines.iter().enumerate() {
            conn.execute(
                "INSERT INTO events (id, timestamp, source, content, meta) \
                 VALUES (?1, 1000, ?2, ?3, NULL)",
                rusqlite::params![
                    format!("seed-{i}"),
                    source,
                    String::from_utf8_lossy(&l.bytes)
                ],
            )
            .unwrap();
        }
    }

    const SRC: &str = "capbroker-ledger";
    const META: &str = r#"{"broker":"capbroker"}"#;

    // --- anchor_once ---

    #[test]
    fn test_anchor_first_run_ingests_from_genesis() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1, 2]);
        let mock = MockIngest::default();

        let stats = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap();
        assert_eq!(stats.ingested, 3);
        assert_eq!(stats.already_anchored, 0);
        assert_eq!(stats.resumed_from, None);
        assert_eq!(stats.ledger_max_seq, Some(2));

        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].0, SRC);
        // Verbatim: the stored line is exactly the broker's canonical bytes.
        assert!(calls[0].1.starts_with(r#"{"seq":0,"#));
    }

    #[test]
    fn test_anchor_resumes_from_max_anchored() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1, 2, 3]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines[..2]); // seqs 0-1 anchored

        let mock = MockIngest::default();
        let stats = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap();
        assert_eq!(stats.resumed_from, Some(1));
        assert_eq!(stats.ingested, 2);
        assert_eq!(stats.already_anchored, 2);

        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].1.contains(r#""seq":2"#));
        assert!(calls[1].1.contains(r#""seq":3"#));
    }

    #[test]
    fn test_anchor_noop_when_fully_anchored() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);

        let mock = MockIngest::default();
        let stats = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap();
        assert_eq!(stats.ingested, 0);
        assert_eq!(stats.already_anchored, 2);
        // No ingest call at all when there is nothing new.
        assert!(mock.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_gap_alarm_on_missing_middle_event() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1, 3]); // seq 2 missing
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines[..2]); // anchored through 1

        let mock = MockIngest::default();
        let err = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap_err();
        assert!(matches!(err, AnchorError::Gap(_)), "{err}");
        assert!(mock.calls.lock().unwrap().is_empty()); // stopped, did not ingest
    }

    #[test]
    fn test_head_below_horizon_alarm() {
        let (dir, conn) = test_db();
        // The external copy was anchored from a 4-line ledger; the broker file
        // is now truncated to 2 lines — head falls below the anchored horizon.
        // Two distinct files: write_ledger's fixed name would clobber the
        // ledger under test if reused for seeding.
        fn write_lines(path: &Path, seqs: &[u64]) {
            let mut f = std::fs::File::create(path).unwrap();
            for s in seqs {
                writeln!(
                    f,
                    r#"{{"seq":{},"prev_hash":null,"ts":"2026-12-30T00:00:00Z"}}"#,
                    s
                )
                .unwrap();
            }
        }
        let seed = dir.path().join("seed.jsonl");
        write_lines(&seed, &[0, 1, 2, 3]);
        seed_external(&conn, SRC, &read_ledger_lines(&seed).unwrap());
        let ledger = dir.path().join("ledger.jsonl");
        write_lines(&ledger, &[0, 1]);

        let mock = MockIngest::default();
        let err = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap_err();
        assert!(matches!(err, AnchorError::Gap(_)), "{err}");
    }

    #[test]
    fn test_genesis_must_be_zero() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[1, 2]); // no genesis — recreated?

        let mock = MockIngest::default();
        let err = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap_err();
        assert!(matches!(err, AnchorError::Gap(_)), "{err}");
    }

    #[test]
    fn test_non_contiguous_internal_seqs_alarm() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 2]); // hole inside the file

        let mock = MockIngest::default();
        let err = anchor_once(&ledger, &mock, SRC, META, &conn).unwrap_err();
        assert!(matches!(err, AnchorError::Gap(_)), "{err}");
    }

    #[test]
    fn test_missing_ledger_fails_honestly() {
        // §8: a blind tailer that looks alive is worse than a dead one that
        // alarms — permission/missing-file errors surface, never zero events.
        let (_dir, conn) = test_db();
        let mock = MockIngest::default();
        let err = anchor_once(
            Path::new("/nonexistent/ledger.jsonl"),
            &mock,
            SRC,
            META,
            &conn,
        )
        .unwrap_err();
        assert!(matches!(err, AnchorError::LedgerRead(_)), "{err}");
    }

    #[test]
    fn test_bad_line_reports_line_number() {
        let (dir, _conn) = test_db();
        let path = dir.path().join("bad.jsonl");
        std::fs::write(&path, "{\"seq\":0}\nnot json at all\n").unwrap();
        let err = read_ledger_lines(&path).unwrap_err();
        match err {
            AnchorError::BadLine { line_no, .. } => assert_eq!(line_no, 2),
            other => panic!("expected BadLine, got {other}"),
        }
    }

    // --- compare ---

    #[test]
    fn test_compare_clean_through_horizon() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1, 2]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);

        let report = compare(&ledger, &conn, SRC).unwrap();
        assert!(report.is_clean(), "{:?}", report.divergences);
        assert_eq!(report.broker_events, 3);
        assert_eq!(report.external_events, 3);
        assert_eq!(report.max_anchored_seq, Some(2));
        assert!(report.unanchored_tail.is_empty());
    }

    #[test]
    fn test_compare_unanchored_tail_is_informational() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1, 2, 3]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines[..2]); // anchored through 1

        let report = compare(&ledger, &conn, SRC).unwrap();
        assert!(report.is_clean()); // tail lag is NOT a divergence
        assert_eq!(report.unanchored_tail, vec![2, 3]);
    }

    #[test]
    fn test_compare_hole_detected() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1, 2]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &[lines[0].clone(), lines[2].clone()]); // seq 1 missing

        let report = compare(&ledger, &conn, SRC).unwrap();
        assert!(!report.is_clean());
        assert!(
            matches!(&report.divergences[..], [Divergence::Hole { missing }] if *missing == vec![1]),
            "{:?}",
            report.divergences
        );
    }

    #[test]
    fn test_compare_hash_mismatch_detected() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);
        // Tamper with the external copy of seq 1 ONLY (target by parsed seq —
        // a blanket UPDATE would corrupt every row and change the finding).
        conn.execute(
            "UPDATE events SET content = '{\"seq\":1,\"tampered\":true}' \
             WHERE source = ?1 AND json_extract(content, '$.seq') = 1",
            [SRC],
        )
        .unwrap();

        let report = compare(&ledger, &conn, SRC).unwrap();
        let divs = &report.divergences;
        assert!(
            matches!(divs[..], [Divergence::HashMismatch { seq: 1 }]),
            "{divs:?}"
        );
    }

    #[test]
    fn test_compare_rewrite_divergence_detected() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);
        // A second, distinct content for seq 1 — rewritten under an intact anchor.
        conn.execute(
            "INSERT INTO events (id, timestamp, source, content, meta) \
             VALUES ('rewrite', 2000, ?1, '{\"seq\":1,\"rewritten\":true}', NULL)",
            [SRC],
        )
        .unwrap();

        let report = compare(&ledger, &conn, SRC).unwrap();
        let divs = &report.divergences;
        assert!(
            matches!(
                divs[..],
                [Divergence::RewriteDivergence {
                    seq: 1,
                    variants: 2
                }]
            ),
            "{divs:?}"
        );
    }

    #[test]
    fn test_compare_external_ahead_detected() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0, 1]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);
        // External holds a seq the broker no longer has.
        conn.execute(
            "INSERT INTO events (id, timestamp, source, content, meta) \
             VALUES ('ahead', 3000, ?1, '{\"seq\":7}', NULL)",
            [SRC],
        )
        .unwrap();

        let report = compare(&ledger, &conn, SRC).unwrap();
        let divs = &report.divergences;
        assert!(
            matches!(&divs[..], [Divergence::ExternalAhead { seqs }] if *seqs == vec![7]),
            "{divs:?}"
        );
    }

    #[test]
    fn test_compare_duplicate_identical_rows_are_clean() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);
        // Double-ingest of the same bytes (the crash-between-commit-and-exit
        // edge) is not a divergence.
        conn.execute(
            "INSERT INTO events (id, timestamp, source, content, meta) \
             VALUES ('dup', 2000, ?1, ?2, NULL)",
            rusqlite::params![SRC, String::from_utf8_lossy(&lines[0].bytes)],
        )
        .unwrap();

        let report = compare(&ledger, &conn, SRC).unwrap();
        assert!(report.is_clean(), "{:?}", report.divergences);
    }

    #[test]
    fn test_compare_corrupt_external_row_counted() {
        let (dir, conn) = test_db();
        let ledger = write_ledger(dir.path(), &[0]);
        let lines = read_ledger_lines(&ledger).unwrap();
        seed_external(&conn, SRC, &lines);
        conn.execute(
            "INSERT INTO events (id, timestamp, source, content, meta) \
             VALUES ('corrupt', 2000, ?1, 'not json', NULL)",
            [SRC],
        )
        .unwrap();

        let report = compare(&ledger, &conn, SRC).unwrap();
        let divs = &report.divergences;
        assert!(
            matches!(divs[..], [Divergence::ExternalCorrupt { count: 1 }]),
            "{divs:?}"
        );
    }

    #[test]
    fn test_max_anchored_seq_none_on_empty_source() {
        let (_dir, conn) = test_db();
        assert_eq!(max_anchored_seq(&conn, SRC).unwrap(), None);
    }
}

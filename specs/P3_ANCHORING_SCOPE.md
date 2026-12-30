# P3 Thread 2 Scope — Mirror-Log Ingestion & External Anchoring

**Status:** IMPLEMENTED — Inc 0–2 landed (§6); user rulings recorded in §7;
decision record D12 in CAPBROKER_SPEC.md.
**Date:** 2026-12-30. **Relates to:** CAPBROKER_SPEC.md §6 (ledger integrity),
§10 T3/T7 (threat residuals), §11 P3 ("mirror-log ingestion of both broker
ledgers for cross-system audit queries"), §13.3 (remote anchoring, deferred).

---

## 1. What the spec promises

- §6: "mirror-log consumes them as a derived audit substrate and is never the
  authority for whether an operation happened (D4)." Fabrication residual:
  "addressed only by external anchoring (mirror-log ingestion as an independent
  copy; optional remote anchor later)."
- T7 mitigation: "mirror-log holds an independent derived copy." Residual:
  "fabrication by a compromised broker is detectable only via external
  comparison/anchoring."
- §11 P3: "Plus mirror-log ingestion of both broker ledgers for cross-system
  audit queries."

This scope delivers the ingestion + comparison machinery and states precisely
what it detects, what it does not, and under which conditions.

## 2. Detection semantics — read this before designing anything

The naive claim is "external copy + diff = fabrication detection." That is
**wrong in an important way**, and the scope must not repeat it:

A live tailer faithfully copies whatever bytes are in the broker ledger —
**including fabricated events**. A compromised broker that extends its own hash
chain with internally-consistent fake events produces an external copy that
matches. Content diff alone detects nothing there.

What anchoring actually buys, ranked by signal strength:

| # | Signal | Detects | Strength | Conditions |
|---|--------|---------|----------|------------|
| 1 | **Custody separation** — attacker must compromise the tailer process *and* the mirror-log store to erase evidence | Fabrication + suppression attempted together | Strongest local property | Tailer not running under the broker's uid (deployment choice, §7.3) |
| 2 | **Silence monitoring** — broker head seq vs max anchored seq, with age | Attacker stopping ingestion to hide fabrication; dead tailer | Strong (the stoppage *is* the signal) | Comparison tool reports gap size + age always |
| 3 | **Divergence diff** — same seq, different event_hash; holes in external middle; external ahead of broker | Rewriting/truncation/reordering/tampering of *either* copy after ingestion | Strong for tamper, weak for pure fabrication | Both copies present at comparison time |
| 4 | **Independent timing anomaly** — payload `ts` much older than mirror-log `ingested_at` (mirror-log's own clock; tailer cannot backdate it) | Late-planted events claiming old timestamps | Heuristic — legitimate tail lag also triggers it | Report as anomaly, never verdict |
| 5 | **Cross-system contradiction** — mirror-log queries join broker ledger against riod ledger, guard.db outcomes, app-side evidence | Fabricated "operation completed" contradicted elsewhere | The §11 "cross-system audit queries" payoff | Requires the second ledger ingested + query discipline; future work |

Honest residual after all five: an attacker with write access to *both* the
broker ledger and the mirror-log store, running long enough to suppress
ingestion without triggering silence alarms, can still fabricate undetected.
Anchoring converts "fabrication is undetectable" (T3 as written) into
"fabrication is detectable unless the attacker defeats custody separation AND
silence monitoring simultaneously." That is the real claim; the spec's T7
residual wording should be amended to match when this thread lands (§6 note
below).

What anchoring never does: become authority (D4), feed capability rehydration
(broker ledger only), or auto-repair anything. The comparison tool reports;
humans decide.

## 3. Design

### 3.1 Architecture — pull tailer, not push

```
broker ledger (JSONL, authoritative)          mirror-log (derived copy)
        │                                            ▲
        │  read-only tail from byte offset           │ append_batch_with_receipts
        ▼                                            │
   capbroker-anchor (separate process, own lifecycle) ─┘
        │
        │  state: resume from max anchored seq queried out of mirror-log
        │         (self-describing; no separate state file to lose)
        ▼
   capbroker-verify --compare-mirror-log <db>   (divergence + anomaly report)
```

**Why pull, not push from the broker:**

1. **Availability coupling.** Push makes mirror-log outage a broker problem —
   block (violates fail-closed discipline inverted: audit substrate must never
   gate the authority) or drop (silent gaps). Pull has neither failure mode.
2. **Custody.** A compromised broker controls its own push path; silencing it
   is one syscall away from inside the compromised process. A separate tailer
   process raises the bar from "edit the broker" to "also defeat the tailer."
3. **D4 cleanliness.** The broker never depends on mirror-log at runtime — not
   even for detection bookkeeping.

**Why a tailer and not head-only checkpoints:** full event copies preserve
post-hoc reconstruction (detection *and* recovery evidence); head-only
anchoring detects divergence but cannot answer "what did the ledger say."
Head-anchor publication on an independent store remains §13.3 (remote,
deferred) — the tailer's per-event `ingested_at` already provides approximate
independent timestamping locally.

### 3.2 Ingest convention (the meta contract)

mirror-log's `events` table carries `meta TEXT` (JSON) and sets
`ingested_at = unixepoch()` itself — the tailer cannot backdate it. Convention:

- `source` = `"capbroker-ledger"` (per-broker-instance source string; riod gets
  its own when that thread lands).
- `content` = the canonical JSONL line **verbatim** (faithful copy; mirror-log's
  own `content_hash` covers integrity of the copy).
- `meta` = `{"broker": "capbroker"}` per event. Chain data needs no stored
  copy: capbroker lines carry `seq` natively, so resume and matching are
  `json_extract(content, '$.seq')` queries; `event_hash` is a
  comparison-time recomputation — byte equality against the verbatim copy IS
  the hash check (capbroker chains on sha256 of the line bytes minus the
  trailing newline).

**Ingest path (Inc 0 finding):** one spawn per event —
`mirror-log --db <db> append --source <src> --meta <meta> '<content>'`.
The `stdin` command is disqualified: it routes through the chunking pipeline
and stages events into a CWD-relative `staging/` directory for approval —
transformation + side effects, wrong tool for a verbatim audit copy. Audit
volume (human-scale ops) makes per-event spawns negligible; a mid-run failure
is self-healing because resume lives in the mirror-log db itself.

**Dedup caveat:** mirror-log's `append` is a plain INSERT — it does NOT dedup
(`is_duplicate()` exists but the append path never calls it). Re-ingestion
would duplicate rows; the tailer's seq-skip against max-anchored-seq is what
keeps re-runs idempotent. compare() treats duplicate identical rows for a seq
as clean (the crash-between-commit-and-exit edge), so the residual is handled
honestly rather than papered over.

### 3.3 Gap handling — gaps are security events, not noise

If the next line's `seq` ≠ expected (broker truncated, rotated, or rewrote
under the tailer), the tailer **stops tailing that ledger and reports** — it
never silently resyncs. A gap means the external copy and the broker file
disagreed about history; that is exactly what an attacker creates, and a
silent resync would launder it.

### 3.4 Comparison tool — `capbroker-verify --compare-mirror-log <db>`

Extends the existing read-only, D2-safe verifier (no broker restart; sessions
survive). Reads the broker ledger fully (`verify_chain` already does), queries
mirror-log for the broker's source, and reports:

- **clean** — external copy matches broker through the anchored horizon.
- **unanchored tail** — broker seqs beyond max anchored seq, contiguous:
  informational (tail lag is normal); exit code unaffected; gap size + age
  always reported (signal #2 lives here).
- **hole** — external missing mid-range seqs it has neighbors for: divergence,
  exit 1. Do not over-claim which side changed; report both readings.
- **hash mismatch** — same seq both sides, different event_hash: tampering on
  one side, exit 1.
- **external ahead** — external holds seqs the broker no longer has: broker
  truncated below the anchored horizon — critical signal, exit 1.
- **timing anomaly** — payload `ts` vs `ingested_at` delta beyond a threshold:
  heuristic flag (signal #4), reported, exit code unaffected by default.

Exit 0 clean / 1 divergence — same discipline as the existing verifier.

## 4. Options considered

| Decision | Options | Recommendation | Why |
|----------|---------|----------------|-----|
| Push vs pull | inline push from broker / separate tailer | **pull tailer** | §3.1 — coupling + custody |
| Ingest mechanism | mirror-log lib path-dep / CLI subprocess (`mirror-log append`) | **CLI subprocess, per-event `append`** | Inc 0 weight check: mirror-log's unconditional deps include tokio + async-honesty + mirror-kernel (sibling crate) — a lib path-dep drags all three into capbroker. Zero new deps via the CLI boundary; the process boundary is custody-friendly (§2 signal #1). `stdin` disqualified: staging/chunking flow, not verbatim (§3.2) |
| Tailer home | capbroker repo bin / generic connector in mirror-log / shared crate | **capbroker repo bin (`capbroker-anchor`)** for now | Format knowledge is capbroker's; two consumers don't yet justify a shared abstraction. Revisit when riod's format is checked (Inc 0) |
| Anchor granularity | full event copy / head-only checkpoints | **full copy** (+ §13.3 remote head anchor later) | Reconstruction value; `ingested_at` already gives local independent timing |
| Both broker ledgers | capbroker only / both at once | **capbroker first**, riod after format-compat check | Spec says "both"; sequencing beats premature generality |

## 5. Constraint compliance

- **D4:** mirror-log stays derived — tailer is read-only against the broker
  ledger; comparison reports, never repairs; rehydration remains
  broker-ledger-only. Loss of mirror-log is recoverable from broker ledgers
  (boundary map, spec §2) — ingestion must therefore be resumable by design
  (§3.2 resume-from-max-anchored-seq).
- **D1:** no mirror-guard schema/type extensions; this thread never touches
  the gate. The canonical guard stays untouched.
- **AGENTS.md doubt discipline:** §2 is the projection's own doubt statement —
  what anchoring might miss (custody-defeating attacker), what assumptions it
  makes (ingestion path integrity), where it breaks (both stores compromised),
  how stale it can be (tail lag, reported always).
- **§6 amendment (when this lands):** T7 residual wording should be updated to
  the §2 claim — "detectable unless the attacker defeats custody separation and
  silence monitoring simultaneously" — with a provenance entry. No silent
  overwrites.

## 6. Increments

**Inc 0 — prerequisites: DONE (2026-12-30).** Findings that shaped Inc 1:
- **Dep weight:** mirror-log's unconditional deps include tokio +
  async-honesty + mirror-kernel (sibling crate with its own persistence
  layer). Lib path-dep rejected; CLI subprocess boundary confirmed (decision
  2 fixed — §7).
- **CLI surface:** `Stdin` is the staging/chunking flow (writes CWD-relative
  `staging/`, transforms content) — disqualified for verbatim audit copies.
  `Append { content, --source, --meta }` is the direct path ("no
  staging/approval"); `Add` is ALSO staging — only `Append` appends directly.
  Global `--db` precedes the subcommand (parent-struct arg, not `global`).
- **Dedup:** `append()` is a plain INSERT; `is_duplicate()` exists but the
  append path never calls it → re-ingestion duplicates rows. Resume via
  `json_extract(content, '$.seq')` + seq-skip is the idempotency mechanism.
- **riod format check:** riod's ledger is JSONL of `{id, timestamp, event}` —
  NO hash chain at all (no seq/prev_hash anywhere), and retention prunes at
  30 days. Anchoring riod gives copy + independent timing but no chain to
  verify; gap semantics differ entirely after pruning. The riod follow-up is
  real work, not a config flag (decision 4 sequencing confirmed).
- **Stale-binary pitfall:** the `~/.cargo/bin/mirror-log` on PATH was built
  March 2026 — pre-`Append` rename; it cannot do verbatim appends at all.
  Rebuilt from workspace HEAD (`cargo install --path mirror-log --locked`).
  Deployment note: the tailer requires a mirror-log build that has the
  `Append` subcommand.

**Inc 1 — `capbroker-anchor` tailer bin: DONE.** One idempotent pass per
invocation (cron/dinit-timer friendly; watch mode deferred — every run
re-verifies continuity from the ledger head anyway). Resume from max anchored
seq queried out of mirror-log (self-describing, no state file); gap alarms on
genesis violation, head-below-horizon, and non-contiguous seqs (§3.3 — stop +
report, never resync); honest failure on unreadable ledger/missing db (§8).
Ingest via `CliIngest` (per-event spawn) behind the `Ingest` trait (test
seam — clipboard.rs pattern). 18 unit tests.

**Inc 2 — comparison + acceptance: DONE.** `capbroker-verify
--compare-mirror-log <db>` with §3.4 report classes (clean / unanchored-tail
informational / hole / hash-mismatch / rewrite-divergence / external-ahead /
external-corrupt; exit 1 on any divergence). Comparison runs only after the
broker chain verifies intact. Byte-exact matching against the verbatim copy;
duplicate identical rows clean; corrupt external rows counted per-row (a bad
row is a finding, not a query failure). E2E acceptance test through the real
rig: real daemon ledger → anchor → idempotent re-run → clean compare →
in-place tamper → precise HashMismatch. 7 comparison unit tests + 1 E2E.

**Deferred (each needs its own decision + provenance):**
- riod-side ingestion (after Inc 0 format check).
- Remote head anchoring (§13.3 — the only true independence for signal #1).
- Periodic comparison cron / daemonization of the tailer (dinit service files
  exist in the fleet; deployment shape is a user decision).
- Cross-system audit queries over ingested ledgers (signal #5 payoff).

## 7. Open questions — RESOLVED by user 2026-12-30

1. **Tailer home:** capbroker repo bin (`capbroker-anchor`) — "format knowledge
   is capbroker's." Generic connector in mirror-log rejected for now; revisit
   only if riod's format check (Inc 0) shows a shared shape worth abstracting.
2. **Ingest mechanism:** **CLI subprocess, per-event `append`** — FIXED by
   Inc 0 weight check (2026-12-30). Lib path-dep rejected: mirror-log's
   unconditional deps include tokio + async-honesty + mirror-kernel; the CLI
   boundary adds zero deps and is custody-friendly. `stdin` disqualified
   (staging/chunking flow — §3.2/§6 Inc 0 findings).
3. **Custody posture:** **separate uid + ACL on the ledger file** — the strong
   option. Signal #1 (custody separation) is real, not decorative: the tailer
   runs under its own uid and reads the broker ledger via ACL, so a compromised
   broker process cannot kill or rewrite the tailer. Deployment shape recorded
   in §8; actual fleet provisioning (user creation, setfacl, dinit unit) is
   ops work tracked separately.
4. **Both-ledger sequencing:** capbroker first, riod as follow-up increment
   after the Inc 0 format check.
5. **Timing-anomaly heuristics (signal #4):** deferred until baseline tail-lag
   data exists. Inc 2's comparison tool reports clean / unanchored-tail / hole
   / hash-mismatch / external-ahead only — no anomaly scoring yet.

*Provenance: set_at 2026-12-30, reason "user rulings on §7 open questions",
source "user message answering all five scope questions". Decisions 1, 3, 4
are fixed; decision 2 fixes when Inc 0's weight check lands (recorded above);
decision 5 is a deferral with a re-entry condition.*

## 8. Deployment shape (decision 3 — separate uid + ACL)

- **Broker uid:** the existing dedicated non-root uid capbroker already runs
  under (vault isolation, P0). Owns the ledger file; no change.
- **Tailer uid:** a new dedicated uid (e.g. `capbroker-anchor`) running only
  the tailer process. Reads the ledger via ACL — never writes it.
- **ACL:** `setfacl -m u:<tailer-uid>:r <ledger.jsonl>` plus a default ACL on
  the ledger's directory so a recreated/rotated ledger inherits read access
  (a fresh file without the ACL would silently blind the tailer — gap detection
  §3.3 catches the seq discontinuity, but inheritance removes the failure mode
  instead of detecting it after the fact).
- **Honest failure:** if the tailer cannot open/read the ledger (permission,
  missing file), it reports and exits non-zero — never silently ingests zero
  events. A blind tailer that looks alive is worse than a dead one that alarms.
- **dinit unit:** fleet deployment via dinit service files (existing pattern);
  provisioning steps are ops work, out of scope for the code increments.

---

*Provenance: set_at 2026-12-30, reason "P3 thread 2 scoping — mirror-log
ingestion / external anchoring", source "specs/CAPBROKER_SPEC.md §6/§10 T3/T7/
§11 P3; mirror-log log.rs/schema.sql/cli.rs inspected at mirror-lab @
51c28224". Scope document — decisions fix in a follow-up entry after §7 is
settled; no silent overwrites.*
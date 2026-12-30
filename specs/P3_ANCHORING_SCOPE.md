# P3 Thread 2 Scope — Mirror-Log Ingestion & External Anchoring

**Status:** SCOPE — pending user decisions (§7). No D-number assigned yet;
decisions fix after §7 is settled, per the provenance discipline.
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
- `meta` = `{"broker": "capbroker", "seq": N, "prev_hash": "<hex|null>",
  "event_hash": "<sha256 of the canonical line>"}` — chain fields in meta make
  divergence queries O(1) without re-parsing content.

Batching: `append_batch_with_receipts` (busy-retry + transaction already
built in). Atomic batches mean resume-from-max-anchored-seq is safe against
partial failures.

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
| Ingest mechanism | mirror-log lib path-dep / CLI subprocess (`mirror-log append`) | **lib path-dep, default features** | `default = []` confirmed — no tokenizers/reqwest drag; precedent: mirror-guard path dep (D1 discipline). Final check in Inc 0 (base dep weight vs capbroker's existing rusqlite/serde/sha2) |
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

**Inc 0 — prerequisites (small, no new surface):**
- Confirm mirror-log default-feature dep weight against capbroker's existing
  deps (rusqlite/serde/sha2 overlap); confirm `AppendReceipt` + batch API
  contract by compiling a probe.
- Check riod ledger format (`riod/src/ledger.rs`) for compatibility with the
  §3.2 convention — determines whether "both broker ledgers" is one tailer or
  two, and when.
- Decide ledger file access posture for the tailer (§7.3) and record it.

**Inc 1 — `capbroker-anchor` tailer bin:**
- Tail JSONL from persisted resume point (max anchored seq queried from
  mirror-log); batch append with §3.2 convention; gap → stop + report (§3.3).
- Unit tests: offset resume, gap detection, batch atomicity against a mock
  mirror-log DB (tempfile), verbatim content fidelity.

**Inc 2 — comparison + acceptance:**
- `capbroker-verify --compare-mirror-log <db>` with §3.4 report classes.
- Acceptance tests through the real rig: (a) clean run after real ops;
  (b) fabricated consistent event appended to broker ledger → compare reports
  unanchored-tail/hole per timing of ingestion (the test must pin down which
  signal fires when — this is where §2's subtlety becomes executable);
  (c) tampered external copy → hash mismatch; (d) truncated broker below
  anchored horizon → external-ahead critical.

**Deferred (each needs its own decision + provenance):**
- riod-side ingestion (after Inc 0 format check).
- Remote head anchoring (§13.3 — the only true independence for signal #1).
- Periodic comparison cron / daemonization of the tailer (dinit service files
  exist in the fleet; deployment shape is a user decision).
- Cross-system audit queries over ingested ledgers (signal #5 payoff).

## 7. Open questions — user decisions before Inc 1

1. **Tailer home:** capbroker repo bin (recommended, §4) vs generic connector
   in mirror-log?
2. **Ingest mechanism:** lib path-dep (recommended, pending Inc 0 weight
   check) vs CLI subprocess boundary?
3. **Custody posture:** tailer under the broker's uid (weak local separation,
   zero setup) vs separate uid + ACL on the ledger file (strong signal #1,
   deployment work)? The detection story in §2 leans on this choice — it is
   the one that decides whether anchoring is real or decorative locally.
4. **Both-ledger sequencing:** capbroker-only first (recommended) with riod as
   a follow-up increment, or hold until both can land together?
5. **Anomaly heuristics (signal #4):** in scope for Inc 2's comparison tool,
   or deferred until there's baseline data on legitimate tail-lag distribution?

---

*Provenance: set_at 2026-12-30, reason "P3 thread 2 scoping — mirror-log
ingestion / external anchoring", source "specs/CAPBROKER_SPEC.md §6/§10 T3/T7/
§11 P3; mirror-log log.rs/schema.sql/cli.rs inspected at mirror-lab @
51c28224". Scope document — decisions fix in a follow-up entry after §7 is
settled; no silent overwrites.*
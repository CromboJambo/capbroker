# capbroker

A fail-closed capability broker for user-session authority. Agents get scoped,
typed authority to perform protected operations — vault access, password-manager
interaction, user-side queries — without ever receiving the underlying secrets
or raw results.

The name is the thesis: the broker *caps* what an agent can do and *brokers*
the gap between "agent wants X" and "X happens". Authority flows through an
authenticated session → declared capability → gate check → typed operation →
proof. Every hop is ledgered. Nothing flows around it.

This is not a sandbox, not a seccomp wrapper, not an LLM tool-permission
layer. It is the authority layer for operations that touch real user secrets
on a real machine, where "the agent asked nicely" is not an access control
model.

## Status

**P3 (second increment) — external anchoring landed.** The P0 vertical slice
(one typed operation `VaultProve`, full session handshake, hash-chained ledger,
HMAC proofs, typed client) routes every `capability.declare` through
mirror-lab/mirror-guard — the single canonical authorization implementation
(D1). P2 added the `DbQuery` adapter (user-side DB query, `RedactedOutput`) and
the `AppFill` clipboard handoff (`NeverDisclose`, D10), both exercising the
review tier end-to-end. P3's first increment (D11) closes the history loop:
every invoke records a canonical outcome against its declare's anchor, and
subsequent declares project that history as assumptions-with-doubt —
informational only, never verdict modulation. P3's second increment (D12)
anchors broker ledgers into mirror-log: a custody-separated pull tailer
(`capbroker-anchor`) copies lines verbatim, and `capbroker-verify
--compare-mirror-log` reports divergence classes — fabrication-by-compromised-
broker moves from "undetectable" to "detectable unless custody separation AND
silence monitoring are defeated simultaneously." Riod-ledger ingestion and
Vaultwarden session holding remain future work. Design decisions D1–D12 are
locked in [`specs/CAPBROKER_SPEC.md`](specs/CAPBROKER_SPEC.md); the fork
disposition is inventoryed in [`specs/GUARD_INVENTORY.md`](specs/GUARD_INVENTORY.md).
Changes to a decision require a new provenance entry — no silent overwrites.

## What P0 does

```
agent process                    capbroker daemon (your uid, 0600 socket)
─────────────                    ────────────────────────────────────────
session.challenge(agent_id)  →   issues single-use nonce, bound to your pid
sign(nonce, ed25519_key)          (key registered out-of-band)
session.open(sig)             →   verifies, binds session to SO_PEERCRED
                                  + process start-time; ledgered
capability.declare(op)        →   canonical mirror-guard gate (D1/D7):
                                  provenance anchor → check → concierge;
                                  ledgered granted/pending_approval/denied
capability.invoke(cap_id)    →   peer re-check → adapter decrypts the age
                                  blob in-memory → zeroizes plaintext →
                                  returns HMAC proof over the receipt.
                                  The secret never leaves the process.
proof.verify(digest)          →   session-bound, constant-time, recomputed
ledger.tail()                 →   append-only hash chain, tamper-evident
```

Key properties, each with a test in `tests/p0_acceptance.rs`:

- **Fail closed.** Broker down → protected ops denied. Corrupt ledger → the
  daemon refuses to start. Vault or identity file group/world-readable →
  refuses to start (§9.1). Unknown method, unknown op, unknown agent → deny.
- **Stolen tokens don't travel.** Every authenticated request is bound to the
  connecting process (SO_PEERCRED + `/proc/<pid>/stat` starttime, so PID reuse
  doesn't help either). A token exfiltrated to another process gets `-32002`.
- **No disclosure by default.** `VaultProve` delivers a proof, not the value.
  The proof digest is an HMAC over an operation *receipt* — the plaintext
  influences no broker-held byte, so there is no offline guessing oracle
  (the failure mode of sha256-of-plaintext proofs, D5).
- **Sessions die on restart** (D2). Liveness is in-memory by design; the
  ledger survives and replays capability/audit history, consumed one-shots
  stay consumed.
- **Expiry is bounded** (D6): 15 min ≤ session TTL ≤ 24 h, enforced at
  `session.open` unconditionally. Default 1 h.

## What P1 adds

- **Canonical gate (D1).** `src/gate.rs` delegates to mirror-guard's
  `ExecutionGate` + `GateConcierge`: every declare gets a provenance anchor in
  `guard.db` (`action_requests`), passes the canonical check sequence, and
  Pending/Interrupted verdicts are durably queued — never executed. The broker
  refuses to start if guard.db cannot be opened (§5.3 fail-closed).
- **D7 separation, enforced.** The gate only ever sees operation-level facts:
  op name, scope binding, declare time, and a contract-derived trust-layer /
  confidence baseline. `pid` is always `None` — peer-credential material never
  crosses into the gate. Mapping table + hard lines:
  [`specs/GUARD_INVENTORY.md`](specs/GUARD_INVENTORY.md).
- **Review tier.** Contracts that are not (read-only ∧ non-disclosing) map to
  mirror-guard's quarantined layer → `pending_approval` on the wire, no
  capability issued. P1 registers no review-tier op yet; the path is
  unit-tested and went end-to-end at P2 with `DbQuery` (below).
- **Fork inventory (D1 obligation 1).** All 57 files of `crabjar/crates/guard`
  dispositioned: superseded by canonical mirror-guard, superseded by capbroker
  machinery, or fork-only with three registered port candidates. Neither
  implementation was extended (D1 rule 2).

## What P1 deliberately does not do

- No approval-resolution flow yet — queued entries wait in guard.db for an
  operator; issuing capabilities from resolved approvals is future work.
  *(Superseded by D9 at P2 — see below.)*
- No annealing/retrieval-derived confidence yet (P3): the trust-layer /
  confidence constants are provisional baselines with provenance comments.
- No multi-field op scopes, no `AppFill`/browser adapters — those arrive with
  P2. The `OpId` enum and contract registry are built to extend without
  breaking the wire format.
- No remote ledger anchoring. The hash chain detects modification/truncation/
  reordering of *existing* records; a compromised broker could still fabricate
  internally-consistent new ones. External anchoring (mirror-log ingestion) is
  the mitigation, and it's future work. The unanchored-tail caveat is documented
  in `src/ledger.rs`.

## What P2 adds

- **`DbQuery` — first review-tier op** (spec §11, user-side DB query with
  `RedactedOutput`). Bounded reads against operator-allowlisted SQLite
  databases: the allowlist maps database KEYS (never paths) to absolute files
  and per-table column subsets. The adapter opens `SQLITE_OPEN_READ_ONLY`
  (a missing file is an error, never a creation), selects only allowlisted
  columns — never `SELECT *` — and binds the limit as a SQL parameter
  (hard cap 100). Identifiers are charset-validated at the op layer, matched
  by exact equality against the allowlist, and quoted into SQL: three layers.
- **Allowlist discipline = §9.1.** The allowlist reveals database paths and
  schema layout, so it must be owner-only (0600) or the broker refuses to
  start — before the ledger is touched. No allowlist configured → every
  `db_query` denied fail-closed at execution.
- **Review tier, end-to-end.** `DbQuery` declares pend at the canonical gate
  (quarantined layer → `Pending` → concierge queue). Acceptance test
  `p2_db_query_declare_pends_end_to_end` asserts the durable records in
  guard.db (`pending_queue` + `action_requests` anchor) and the ledger
  cross-reference. This is the first non-auto-eligible op exercised through
  the real daemon.
- **Approval resolution (D9, re-declare model).** The human half of the loop
  is `capbroker-resolve`: it transitions the canonical `action_requests`
  anchor to `trust-approved` (joined on `source_event_id`, not the row id),
  writes a pre-grant to capbroker-owned `grants.db`, and drains the queue
  entry. The agent then **re-declares**: the declare path consults the grant
  store first, and a hit elevates through the canonical gate at the annealed
  layer with the grant reference in the provenance payload — D1 intact (the
  gate always runs; the human decision is its trust-layer input, not a
  bypass). Pending entries expire after **28 days** (lazy, no cron); resolve
  refuses expired entries and a re-declare supersedes them. Repeated declares
  against a live pending entry are **deduped** — same queue entry, incremented
  cycle count on the wire (`[cycle N; ...]`) — recursion is marked and counted
  rather than reproduced as review effort. Grants carry `cycles_at_grant` as
  the reviewer signal. Pre-grants live in capbroker's own store, never in
  mirror-guard's guard.db: detection ≠ authorization taken literally.
- **Delivery.** Resolved `db_query` invokes return `RedactedOutput`:
  `{columns, rows}` over the allowlisted column subset — schema filtering is
  structural (explicit column list), never post-hoc redaction. The proof still
  rides along (four facts, D5). Acceptance test
  `p2_approval_loop_redeclare_and_delivery_end_to_end` drives the full loop:
  declare → pend → dedup → resolve (real binary) → re-declare → invoke →
  filtered rows, with a non-allowlisted column's value asserted absent.

- **`AppFill` — clipboard handoff (D10).** The second review-tier op: a vault
  secret goes to the user's session clipboard (`wl-copy` / `xclip`) for pasting
  into an app field, with a bounded auto-clear
  (`--clipboard-clear-after-secs`, default 30s). The value never returns to
  the agent — invoke delivers only the proof receipt (`NeverDisclose`). The
  broker decrypts in-process (the one path where plaintext leaves an adapter),
  zeroizes immediately after handoff, and uses generation-counter clears so an
  overlapping fill never gets its fresh secret cleared early. Honest residual
  (recorded in D10): until cleared, the clipboard is readable by other apps in
  the session — the auto-clear window is the bound, which is why every fill
  grant is a human decision on the exact (app, field, secret) triple. The
  daemon starts without a graphical session; AppFill then fails honestly at
  handoff time rather than refusing startup.
- **Operator tools.** `capbroker-resolve --list` shows live pending entries
  with cycle counts, age, and expiry horizon — the triage view for D9 review
  (read-only; resolution stays an explicit id-targeted act). `capbroker-verify`
  checks the ledger hash chain without restarting the broker: detection that
  doesn't kill sessions (D2), safe against a live daemon. Honest residual
  (T3/T7): rewriting, truncation, and reordering are detectable; fabrication
  by a compromised broker is not — that needs external anchoring (P3).

## What P3 adds (first increment, D11)

- **Outcome recording — the history loop closes.** Every invoke that reaches an
  adapter records a terminal outcome through mirror-guard's canonical path
  (`AnnealingPipeline::record_outcome`) against the declare's `action_requests`
  anchor: success **and** failure (history without failures would be
  survivorship-biased). The anchor transitions to `executed` — mirror-guard's
  canonical lifecycle. First-outcome-per-declare wins (the schema's
  `UNIQUE(action_id)` is canonical, not extended); retries surface as cycles
  (D9), never rewriting history. Recording is best-effort: delivery never
  fails because detection bookkeeping did.
- **Projection as assumptions-with-doubt.** Subsequent declares for the same
  op+scope project that history read-only (`json_extract` over the anchor
  payload, scope-exact): counts and age ride the provenance payload's durable
  `history` block and the reviewer-facing wire reason — with explicit limits
  ("first outcome per declare only, decays without reinforcement, may be
  stale"). **The boundary is the decision:** projection never modulates
  trust_layer or confidence. Detection ≠ authorization; D9's human re-declare
  stays the only elevation path. A declare with rich history gets the same
  verdict — what changes is what reviewers (and future readers of guard.db)
  can see.
- **Honest trust state.** Declares carry no source memory node yet, so
  `record_outcome`'s reinforce/decay path has nothing to update
  (`ExecutedTrustUpdateFailed` — expected, logged at debug, not an error).
  Memory-node projection (giving outcomes a real decay target) is recorded as
  open question §13.5: it places capbroker conventions inside the canonical
  graph, which needs its own D1 rule-2 provenance conversation.

## What P3 adds (second increment, D12)

External anchoring — the machinery that turns T3's fabrication residual from
"undetectable" into a bounded detection claim. Full design, detection
semantics, and the honest residual: [`specs/P3_ANCHORING_SCOPE.md`](specs/P3_ANCHORING_SCOPE.md).

- **`capbroker-anchor` — pull tailer, own lifecycle.** One idempotent pass per
  invocation (cron/dinit-timer friendly): reads the broker ledger read-only,
  resumes from max anchored seq queried out of mirror-log itself (no state
  file to lose), and appends verbatim JSONL lines through mirror-log's CLI
  `append` path — zero new capbroker deps, and the process boundary is itself
  custody-friendly. Deployment posture (user ruling): the tailer runs under
  its own uid and reads the ledger via ACL, so a compromised broker cannot
  kill or rewrite it. Gaps are security events: genesis violation, head below
  the anchored horizon, or non-contiguous seqs → stop + alarm (exit 1), never
  silently resync. A blind tailer that looks alive is worse than a dead one
  that alarms — unreadable ledger or missing db fails honestly with a hint.
- **`capbroker-verify --compare-mirror-log <db>` — divergence reporting.**
  Extends the read-only, D2-safe verifier (no broker restart; sessions
  survive). Byte-exact matching against the verbatim copy: clean / unanchored
  tail (tail lag — informational, always reported) / hole / hash mismatch /
  rewrite divergence / external ahead / corrupt external rows. Exit 1 on any
  divergence class. Comparison runs only after the broker chain verifies
  intact.
- **What anchoring does and does not buy.** A live tailer faithfully copies
  whatever bytes are in the broker ledger — including fabricated events; a
  compromised broker that extends its own chain consistently produces a
  matching copy. What anchoring adds, ranked: custody separation (strongest
  local property), silence monitoring (the stoppage *is* the signal),
  divergence diff (tampering/rewriting/truncation of either copy), and the
  §11 cross-system audit payoff (future). Honest residual: an attacker with
  write access to both stores who suppresses ingestion within alarm bounds
  still fabricates undetected. Remote head anchoring (§13.3) remains the only
  true independence for custody separation — deferred.

## What P3 deliberately does not do (yet)

- No verdict modulation from machine history — that would make repetition a
  bypass of human review (D9/D11 boundary).
- No riod-ledger ingestion yet — riod's ledger has no hash chain and prunes
  at 30 days, so anchoring it is real work with different gap semantics
  (follow-up increment, user-sequenced after capbroker).
- No timing-anomaly heuristics (signal #4) — deferred until baseline tail-lag
  data exists; the comparison tool reports classes, not anomaly scores.
- No daemonization of the tailer — oneshot passes under cron/dinit are the
  deployment shape until fleet provisioning decides otherwise (§8 of the
  scope doc: uid + ACL + dinit unit is ops work).

## What P2 deliberately does not do

- No Vaultwarden session holding — the remaining P2 adapter from the spec's
  phase plan. (`AppFill`'s clipboard handoff covers the fill path without
  holding a password-manager session.)

## Build & test

```sh
cargo build --workspace
cargo test --workspace        # 107 unit + 23 acceptance + 4 client tests
cargo clippy --workspace --all-targets -- -D warnings
```

The acceptance suite spawns the real daemon binary per test (fresh vault,
ledger, socket in a tempdir) and drives it through `capbroker-client` — the
typed client is not a test convenience, it's the supported integration surface.

## Run

```sh
capbroker \
  --vault-dir ~/.config/secrets-bridge/vault \
  --identity-file ~/.config/secrets-bridge/keypairs/session-X.priv \
  --agents-file /path/to/agents.json \
  --db-allowlist /path/to/db-allowlist.json   # optional; P2 db_query
# --grants-db defaults to next to the ledger (D9 pre-grant store)
# --clipboard-clear-after-secs defaults to 30 (D10 AppFill auto-clear window)
```

`agents.json` maps agent ids to Ed25519 public keys (hex), registered
out-of-band: `{"agents": {"my-agent": "<64-hex>"}}`.

Resolving a pending review-tier declare (operator side, D9):

```sh
capbroker-resolve \
  --guard-db /path/to/guard.db \
  --grants-db /path/to/grants.db \
  <queue-entry-id>            # from the agent's pending_approval reason
```

It refuses expired entries (>28 days) and entries without a canonical
provenance anchor; on success it prints the grant id, scope, expiry, and
cycle count. The agent re-declares to proceed — no session binding involved.

Triage the queue (what's waiting, how many cycles, time to expiry):

```sh
capbroker-resolve --guard-db /path/to/guard.db --grants-db /path/to/grants.db --list
```

Verify ledger integrity without touching the broker (read-only, exit 0/1):

```sh
capbroker-verify /path/to/ledger.jsonl [--tail N]
```

Anchor the broker ledger into mirror-log (D12; one idempotent pass, cron/dinit
friendly — run under the tailer's own uid with ACL read on the ledger):

```sh
# One-time: initialize the mirror-log db if it does not exist.
mirror-log --db /path/to/mirror.db info

capbroker-anchor \
  --ledger /path/to/ledger.jsonl \
  --mirror-log-db /path/to/mirror.db \
  [--source capbroker-ledger] [--meta '{"broker":"capbroker"}']
```

Gaps are security events: the pass stops and alarms (exit 1) rather than
silently resyncing. Compare the two copies afterwards (read-only, exit 0/1;
an unanchored tail is reported as tail lag, not a divergence):

```sh
capbroker-verify /path/to/ledger.jsonl --compare-mirror-log /path/to/mirror.db
```

`db-allowlist.json` (owner-only, 0600) maps database keys to absolute SQLite
files and per-table column subsets — only listed columns are ever selectable:

```json
{
  "databases": {
    "groceries": {
      "path": "/home/you/.local/share/groceries/db.sqlite",
      "tables": { "items": ["name", "quantity"] }
    }
  }
}
```

Live smoke against a running daemon:

```sh
cargo run -p capbroker-client --example live_smoke -- \
  "$XDG_RUNTIME_DIR/capbroker.sock" my-agent
```

## Layout

| Path | What |
|---|---|
| `specs/CAPBROKER_SPEC.md` | The spec. D1–D12 locked with provenance UUIDs. |
| `specs/GUARD_INVENTORY.md` | Fork disposition (D1 obligation 1) + D7 mapping table. |
| `specs/P3_ANCHORING_SCOPE.md` | D12 design: detection semantics, honest residual, Inc 0 findings |
| `src/session.rs` | Handshake, peer binding, D6 bounds |
| `src/gate.rs` | Canonical mirror-guard seam (D1/D7: operation facts only) |
| `src/grants.rs` | D9 grant store: pre-grants + cycle counts (capbroker-owned) |
| `src/projection.rs` | D11 outcome-history projection: assumptions-with-doubt, read-only |
| `src/anchor.rs` | D12 anchoring: tailer pass, resume, gap alarms, divergence comparison |
| `src/operation.rs` | Closed `OpId` enum + contract registry |
| `src/capability.rs` | Per-session namespace, one-shot consumption |
| `src/ledger.rs` | Append-only hash-chained JSONL |
| `src/proof.rs` | HMAC receipt digests (D5) |
| `src/adapters/vault.rs` | secrets-bridge layout, in-memory decrypt |
| `src/adapters/db.rs` | P2 DB-query adapter: allowlist, read-only, column-filtered |
| `src/adapters/clipboard.rs` | D10 clipboard handoff: session mechanism + bounded auto-clear |
| `src/bin/capbroker-resolve.rs` | D9 operator tool: resolve → pre-grant → re-declare (+ `--list` triage view) |
| `src/bin/capbroker-verify.rs` | Standalone ledger chain verifier (T7 detection, read-only; `--compare-mirror-log` for D12) |
| `src/bin/capbroker-anchor.rs` | D12 tailer bin: one idempotent anchoring pass per invocation |
| `src/server.rs` | Socket server + dispatch |
| `capbroker-client/` | Typed client (D8), mock-daemon tests, smoke example |

## License

AGPL-3.0-or-later, matching the riod sibling project.

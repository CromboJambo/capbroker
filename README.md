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

**P2 (partial) — first review-tier op landed.** The P0 vertical slice (one
typed operation `VaultProve`, full session handshake, hash-chained ledger,
HMAC proofs, typed client) routes every `capability.declare` through
mirror-lab/mirror-guard — the single canonical authorization implementation
(D1). P2 adds the `DbQuery` adapter (user-side DB query, `RedactedOutput`)
and exercises the review tier end-to-end; password-manager fill and
Vaultwarden session holding remain future work. Design decisions D1–D8 are
locked in [`specs/CAPBROKER_SPEC.md`](specs/CAPBROKER_SPEC.md); the fork
disposition is inventoryed in
[`specs/GUARD_INVENTORY.md`](specs/GUARD_INVENTORY.md). Changes to a decision
require a new provenance entry — no silent overwrites.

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

## What P2 deliberately does not do

- **No delivery of query results yet.** The `RedactedOutput` data field lands
  with the approval-resolution flow (spec §13 open question 4): how a queued
  entry gets resolved, and whether resolution issues a session-bound
  capability or requires re-declare, spans capbroker's ephemeral sessions (D2)
  and the concierge's durable queue. Until then, declares pend and no
  db_query capability can exist — the invoke path denies honestly.
- No password-manager fill (`NeverDisclose`) or Vaultwarden session holding —
  the other two P2 adapters from the spec's phase plan.

## Build & test

```sh
cargo build --workspace
cargo test --workspace        # 61 unit + 16 acceptance + 4 client tests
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
```

`agents.json` maps agent ids to Ed25519 public keys (hex), registered
out-of-band: `{"agents": {"my-agent": "<64-hex>"}}`.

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
| `specs/CAPBROKER_SPEC.md` | The spec. D1–D8 locked with provenance UUIDs. |
| `specs/GUARD_INVENTORY.md` | Fork disposition (D1 obligation 1) + D7 mapping table. |
| `src/session.rs` | Handshake, peer binding, D6 bounds |
| `src/gate.rs` | Canonical mirror-guard seam (D1/D7: operation facts only) |
| `src/operation.rs` | Closed `OpId` enum + contract registry |
| `src/capability.rs` | Per-session namespace, one-shot consumption |
| `src/ledger.rs` | Append-only hash-chained JSONL |
| `src/proof.rs` | HMAC receipt digests (D5) |
| `src/adapters/vault.rs` | secrets-bridge layout, in-memory decrypt |
| `src/adapters/db.rs` | P2 DB-query adapter: allowlist, read-only, column-filtered |
| `src/server.rs` | Socket server + dispatch |
| `capbroker-client/` | Typed client (D8), mock-daemon tests, smoke example |

## License

AGPL-3.0-or-later, matching the riod sibling project.

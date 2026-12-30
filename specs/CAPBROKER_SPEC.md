# capbroker — Capability Broker Specification

**Status:** Implemented — P0–P3 landed (76893e8, e4b2f56, 41b25cb, 6ee2f5d, e690f9e, 2d0a147; anchoring scope 82e0bfc); verified 2026-12-30 via repo-consolidation digest
**Repo:** standalone (`/home/crombo/projects/active/capbroker`), independently buildable and testable
**Sibling to:** riod (resource supervision) — *not* a module of it

---

## 1. Purpose

capbroker is a user-session **capability broker**: a fail-closed daemon that grants
agents scoped, typed authority to perform protected operations (vault access,
password-manager interaction, user-side database queries) **without ever disclosing
the underlying secrets or raw results**.

It answers the question riod deliberately does not: *may this agent act as me?*
riod answers *may this process hold these resources?* The two authorities are
independent by design.

### Core invariant

> **No agent receives authority merely because another component possesses it.**

Authority flows only through an authenticated session → declared capability →
gate check → typed operation invocation → proof. Every hop is ledgered.

## 2. Boundary map

```
                 ┌──────────────────────────────────────────────┐
 agent session ──►  capbroker (fail-CLOSED, user-level)         │
 (Ed25519 +        │  session → capability → invoke → proof     │
  peer-cred)       └──────┬──────────────────────┬──────────────┘
                          │                      │
               trust/risk  │                      │  resource needs
                          ▼                      ▼
                   mirror-guard              riod (fail-OPEN, system-level)
                   ExecutionGate             intent → allocate → heartbeat
                   TrustResolver             GPU/RAM/CPU, advisory cgroups
                   PendingQueue              ledger: /var/log/riod/events.jsonl
                          │
                          ▼   both ledgers append-only, hash-chained
                    mirror-log (DERIVED audit substrate — never authority)
```

| Project | Responsibility | Failure posture |
|---|---|---|
| riod | System resource supervision | fail-open (resources degrade, services run untracked) |
| capbroker | User-session authority | **fail-closed** (protected ops denied when broker is down) |
| mirror-guard | Trust and policy evaluation | library, in-process |
| mirror-log | Audit substrate | derived copy; loss is recoverable from broker ledgers |
| conductor | Coordinates intent across brokers | holds no authority of its own; handles partial completion explicitly |

No shared sockets, no shared state between capbroker and riod. A task needing both
declares intent to each independently (§8).

## 3. Decision record

Provenance entries fixed at decision time (2026-12-29). Changes require new
entries — no silent overwrites.

| # | Decision | Selection | Provenance UUID |
|---|----------|-----------|-----------------|
| D1 | Canonical policy implementation | `mirror-lab/mirror-guard` | `b50a46b4-75e1-431e-a470-61cf98745bb7` |
| D2 | Session identity | Per-agent-session (not per-machine) | `c69fbcbd-6b81-4c4d-957a-524b4e06abc4` |
| D3 | Repository placement | Standalone repo, narrow dep on canonical guard | `79a0dfe8-1f84-47fe-b2a5-bf0a390d3577` |
| D4 | Ledger integrity | Broker-authoritative hash-chained ledger; mirror-log derived | `1ed55c06-23e5-4f3d-8e6a-77985539c512` |
| D5 | Proof format | Keyed digest (HMAC), never plain SHA-256 of secrets/low-entropy results | `cc721682-ea61-40f2-b1d2-e2b7ac47a949` |
| D6 | Session expiry bounds | 15 min ≤ expiry ≤ 24 h; concrete default chosen at P0 within bounds | `d68a86e6-ce82-4cba-9f41-4ccb68a5a0c5` |
| D7 | Authn/authz mapping separation | No shared mapping between session authentication and gate context; GateContext carries operation-level policy facts only, never session/auth material | `466dea14-5423-4b6c-a4c9-7b34fa59af5c` |
| D8 | Typed client timing | `capbroker-client` (typed Rust client, riod-client pattern) ships in P0 | `66391132-d73f-4ad2-aa90-3b5ed6023a01` |
| D9 | Approval resolution for review-tier ops | Re-declare model; 28-day pending horizon; cycle-aware dedup over effort reproduction | `05637f5b-eadb-49a3-a24a-f101464bb207` |
| D10 | AppFill credential handoff | Clipboard handoff with bounded auto-clear; agent never receives the value | `2a153aa8-ba7c-46a1-9fc1-880425a33f0c` |
| D11 | Preference projection | Outcomes recorded canonically, projected as assumptions-with-doubt; never modulates the verdict | `a98ca378-2576-4fc2-a952-c1a727433a55` |
| D12 | External anchoring | Pull tailer under separate uid + ACL; verbatim copy via mirror-log CLI; divergence reporting, gaps are security events | `b6852f6a-bd87-4abc-b9b9-7b0a9ab2de5a` |

### D1 — Canonical guard: mirror-lab/mirror-guard, with a recorded fork obligation

**Selection:** `mirror-lab/mirror-guard` is the single canonical authorization
implementation for capbroker. Dependency via git+path, the pattern riod already
uses for external crates:

```toml
mirror-guard = { git = "https://github.com/CromboJambo/mirror-lab", branch = "main", path = "mirror-guard" }
```

**Rationale:** mirror-guard is the origin implementation (2026-04-30) and carries
the annealing/retrieval preference machinery central to the individual-alignment
requirement. Choosing it is an architectural statement, not path-dependence on
whatever riod happens to consume today.

**Recorded finding (2026-12-29):** `crabjar/crates/guard` is a diverged fork of
mirror-lab/mirror-guard (forked 2026-05-09; its `lib.rs` header still identifies it
as "mirror-guard … for the mirror-lab workspace"). It has grown to ~3× the size
(10,644 vs 3,731 LoC) with capability-oriented modules capbroker would otherwise
rebuild: `arbiter/`, `capabilities/` (enforcer, grants, scope, patterns),
`policy.rs`, `verdict.rs`, `trust_resolution.rs`, `pid_trust_impl.rs`,
`domain_allowlist.rs`. Conversely it lacks mirror-lab's dedicated `annealing.rs`
and `retrieval.rs`. **Neither is a strict superset.** riod currently depends on
the crabjar fork.

**Rule (non-negotiable):** there must never be two independently authoritative
implementations of the same authorization policy. No silent merges.

**Obligations:**
1. Before capbroker P1, inventory `crabjar/crates/guard` module-by-module: each
   module is either ported into mirror-guard (with provenance entry) or explicitly
   superseded by capbroker's own machinery (OperationContract, §5). The inventory
   result is a spec addendum.
2. riod's dual-consumer state on the crabjar fork is documented here as a known
   divergence with an end-condition: riod migrates to the canonical guard or the
   fork is formally archived. Until then, neither implementation may be extended
   with capbroker-required features without a corresponding provenance entry in
   mirror-guard.

### D2 — Session identity: per-agent-session

A machine-level identity lets one agent inherit another's authority (Agent A with
DB read access must not acquire Agent B's password-manager interaction). Instead:

- Each agent session gets its own identity, keypair, and capability namespace.
- Each capability is scoped to one typed operation (§5), one-shot by default.
- **capbroker restart invalidates all outstanding sessions.** Sessions are never
  rehydrated from the ledger; agents must re-authenticate after broker recovery.
  The ledger retains history for audit; session liveness is in-memory only.
- Session authentication is **distinct from process identification**, and both are
  required (§4).

### D3 — Standalone repository

Different trust posture (fail-closed vs fail-open), different deployment lifecycle
(upgrade/replace without a riod release), different attack surface (a compromise
in resource scheduling must not grant access to user credentials). The repo is
independently buildable and testable with a narrow dependency on the canonical
guard library (§3 D1) and nothing else from mirror-lab.

### D4/D5 — Ledger integrity and proof format

See §6 and §7.

### D9 — Approval resolution: re-declare model with cycle-aware dedup

**Selection (fixed 2026-12-30, user decision):** review-tier declares resolve
through the **re-declare model**, pending entries expire after **28 days**, and
repeated requests **mark recursion and count cycles rather than reproduce
effort**.

**Mechanism:**

1. **Resolution** (`capbroker-resolve`, operator-run): transitions the canonical
   `action_requests` anchor to `trust-approved` (mirror-guard's state machine,
   joined on `source_event_id` — the provenance UUID, not the row id), writes a
   **pre-grant** to capbroker-owned `grants.db`, and removes the queue entry
   (queue management; the durable record is the anchor + capbroker's ledger).
2. **Re-declare**: the declare path consults the grant store first. A hit runs
   the canonical gate at the annealed layer with the grant reference in the
   provenance payload — D1 intact (the gate always runs; the human decision
   becomes its trust-layer input, not a bypass), D7 intact (operation-level
   facts only). Auto-proceeds within `GRANT_WINDOW_SECS` (28 days from grant).
3. **Expiry**: pending entries older than `PENDING_TTL_SECS` (28 days) are
   dead — lazily enforced at declare/resolve time, no cron. Resolve refuses
   them; a re-declare supersedes (removes) them and starts a fresh cycle.
4. **Recursion marking**: every un-granted declare increments an
   `(op_name, scope_binding) → cycle_count` record. A duplicate against a live
   pending entry references the existing queue entry — no new anchor, no new
   review work. The cycle count rides the wire reason and the grant
   (`cycles_at_grant`) as the review signal: repeated cycles without resolution
   are either a stuck agent or a persistent need, and reviewers see the count,
   not N copies of the same request.

**Boundary rationale:** pre-grants live in capbroker-owned `grants.db`, never
in mirror-guard's guard.db — detection ≠ authorization taken literally (two
stores), and D1 rule 2 forbids extending the canonical guard with
capbroker-required features without provenance. The separate file keeps the
boundary structural instead of contractual.

**Delivery:** `RedactedOutput` invoke responses carry `{columns, rows}` over
the allowlisted column subset — schema filtering is structural (explicit column
list), never post-hoc redaction. The proof still rides along (four facts, D5).

### D10 — AppFill: clipboard handoff with bounded auto-clear

**Selection (fixed 2026-12-30):** `AppFill` hands a vault secret to the user's
session clipboard for pasting into an app field; the value **never returns to
the agent** (`NeverDisclose`), and the broker schedules a **bounded auto-clear**
(`--clipboard-clear-after-secs`, default 30s). Contract: `NeverDisclose` +
`Idempotent` → review tier per the D7 mapping — every fill grant is a human
decision with a bounded window, and the D9 resolution flow is op-agnostic
(pend → resolve → re-declare under grant).

**Mechanism:**

1. **In-broker decrypt**: `VaultAdapter::reveal_bytes` is the only capbroker
   path where plaintext leaves an adapter (AEAD tag still gates it; proof
   issuance binds to receipt bytes, never the value — D5 intact). The server
   zeroizes the buffer immediately after handoff returns.
2. **Session clipboard**: `wl-copy` on Wayland, `xclip -selection clipboard`
   on X11, detected per-operation from the session environment. The daemon
   starts without a graphical session — AppFill then fails honestly at handoff
   time ("no clipboard session available") rather than refusing startup; other
   ops don't need it.
3. **Generation-counter clears**: each fill increments a counter; the clearer
   thread fires only if its generation is still current, so an overlapping fill
   never gets its fresh secret cleared early by a stale timer. A failed `set`
   spawns no clearer (nothing is on the clipboard). Non-UTF-8 secrets are
   rejected — the text clipboard carries text.

**Honest residual (recorded, not hidden):** until cleared, the clipboard content
is readable by other apps in the session. `NeverDisclose` holds for the
broker's return path — not for the clipboard itself. The auto-clear window is
the bound on that exposure; a failed clear is logged (`tracing::warn`, never
silent) and bounded further by the next fill or session end. This residual is
why AppFill is review-tier: a human decides each (app, field, secret) triple,
and the scope binding carries the exact triple into the grant.

**Test isolation:** acceptance rigs strip `WAYLAND_DISPLAY`/`DISPLAY`, so
handoff fails honestly under test and no test ever touches a real clipboard;
the mechanism logic (set/clear ordering, generation semantics, UTF-8 gate) is
covered by unit tests against an in-memory recorder.

### D11 — Preference projection: outcomes recorded canonically, projected as assumptions-with-doubt

**Selection (fixed 2026-12-30):** P3's first increment closes the history loop
D9 opened and projects it read-only. Every invoke that reaches an adapter
records a terminal outcome through mirror-guard's canonical path
(`AnnealingPipeline::record_outcome`) against the declare's `action_requests`
anchor — success **and** failure (history without failures would be
survivorship-biased). Subsequent declares for the same op+scope project that
history as **assumptions-with-doubt**: counts, age, and explicit limits ride
the provenance payload and the reviewer-facing wire reason.

**The boundary (the decision proper):** projection is **informational only —
it never modulates trust_layer or confidence**. Detection ≠ authorization:
machine-observed success history is detection, and D9's human re-declare
remains the only elevation path for review-tier ops. The gate verdict for a
declare with rich history is identical to one without; what changes is what
the reviewer (and any future reader of guard.db) can see.

**Mechanism:**

1. **Anchor threading**: `GateDecision::Granted` carries the `action_requests`
   row id (not the provenance UUID — `record_outcome` keys on the row id, the
   D9 join discipline). The capability carries it; the `CapabilityAuthorized`
   ledger event carries it (`serde(default)` for pre-P3 events); rehydration
   preserves it. Legacy capabilities without an anchor skip outcome recording
   honestly rather than guessing.
2. **First-outcome-per-declare wins**: mirror-guard's `UNIQUE(action_id)` is
   canonical and not extended. A retry after a recorded result hits the
   pre-check and skips — retries surface as cycles (D9), never rewriting
   history.
3. **Projection query**: read-only `json_extract` over the payload capbroker
   writes at anchor time (`{"op", "scope"}`), scope-exact. The doubt note
   states what the projection might miss and how stale it can be (AGENTS.md:
   every abstraction carries its own doubt) — not just the counts.
4. **Honest trust state**: declares carry `source_node_id: None`, so
   `record_outcome` returns `ExecutedTrustUpdateFailed` — expected, not an
   error: there is no memory-graph node to reinforce/decay yet. The outcome
   row + anchor transition (`executed`) are the durable facts;
   `confidence_delta: 0.0` claims no trust adjustment.

**Deferred (open question §13.5):** memory-node projection — writing op+scope
patterns as mirror-guard memory nodes (`NodeKind::Pattern`) would give
`record_outcome` a real reinforce/decay target and let `doubt_fallback`
surface stale patterns. That places capbroker-specific conventions inside the
canonical graph: a D1 rule-2 conversation requiring its own provenance entry,
not a unilateral implementation.

UUID `a98ca378-2576-4fc2-a952-c1a727433a55`.

### D12 — External anchoring: mirror-log ingestion as a derived audit copy

**Selection:** a pull tailer (`capbroker-anchor`) runs under its own uid, reads
the broker ledger via ACL, and appends verbatim JSONL lines to mirror-log
through mirror-log's own CLI `append` path (per-event spawn; zero new capbroker
deps). Resume is self-describing: max anchored seq is queried out of mirror-log
itself — no state file to lose. Comparison extends the read-only verifier
(`capbroker-verify --compare-mirror-log`); divergence classes are reported,
gaps are security events — stop and report, never silently resync.

**Rationale:** custody separation is the strongest local detection property —
a compromised broker process cannot kill or rewrite a tailer running under a
different uid (§2 signal #1 of the scope doc). Pull over push: no availability
coupling (mirror-log outage is not a broker problem) and the broker keeps zero
runtime dependency on mirror-log (D4 cleanliness). CLI boundary over lib dep:
mirror-log's unconditional deps (tokio, async-honesty, mirror-kernel) would
otherwise drag into capbroker; the process boundary is itself custody-friendly.
Format knowledge stays in capbroker (user ruling): the tailer lives in this
repo; a generic connector is rejected until a second consumer justifies one.

**Boundary:** mirror-log stays derived (D4) — the tailer never writes the
broker ledger, comparison reports and never repairs, rehydration remains
broker-ledger-only. The tailer never creates the mirror-log db (a missing db
is an honest error with a hint). `Stdin`/`Add` are staging flows and are
disqualified for verbatim audit copies; only `append` appends directly.

**Honest residual:** an attacker with write access to *both* the broker ledger
and the mirror-log store, running long enough to suppress ingestion without
triggering silence alarms, can still fabricate undetected. Anchoring converts
T3's "fabrication is undetectable" into "detectable unless custody separation
AND silence monitoring are defeated simultaneously." That refinement is
recorded as an amendment to T3 — a new provenance entry, not a silent
overwrite. Remote head anchoring (§13.3) remains the only true independence
for signal #1 and stays deferred.

*Provenance: set_at 2026-12-30, reason "P3 thread 2 — mirror-log ingestion &
external anchoring", source "user rulings on specs/P3_ANCHORING_SCOPE.md §7;
Inc 0 findings (dep weight, CLI surface, dedup behavior, riod format, stale
binary)". UUID `b6852f6a-bd87-4abc-b9b9-7b0a9ab2de5a`.*

## 4. Session model

### 4.1 Handshake

X25519 is a key-agreement scheme, **not** a signature scheme — secrets-bridge's
existing X25519 keypair pattern is insufficient for session authentication.
capbroker uses:

1. **Ed25519 signing keypair per agent session.** Public key registered out-of-band
   (secrets-bridge vault pattern: `.pub` tracked, private key never leaves the
   vault/agent boundary). Handshake is a challenge-response: broker sends nonce,
   agent signs, broker verifies against the registered public key.
2. **OS peer-credential binding.** Every request after handshake is bound to
   `SO_PEERCRED` (pid, uid, gid) from the Unix socket, plus **process start-time
   identity** (`/proc/<pid>/stat` field 22, or pidfd where available) to defeat
   PID reuse. A stolen session token presented from a different process is
   rejected: the peer-credential binding fails.
3. The public-key fingerprint alone is never proof of who is calling; it is one
   factor bound to the other two.

### 4.2 Lifecycle

```
session.open(challenge-response) → Session { id, pubkey_fp, peer_bind, expires }
session.revoke(id)               → immediate invalidation + ledger event
broker restart                   → all sessions dead; agents re-authenticate
```

Sessions carry an expiry bounded to **15 min ≤ expiry ≤ 24 h** (D6, 2026-12-30);
the concrete default is chosen at P0 within those bounds and enforced by the
broker — `session.open` rejects out-of-bounds expiries. Secrets-bridge's ≤7-day
rotation convention does not apply here. Revocation is ledgered and takes effect
on the next request.

## 5. Operation model

### 5.1 Typed OpId

The broker exposes **operations**, never a generic string interface or oracle.
`OpId` is a closed enum registered at build time:

```rust
enum OpId {
    VaultProve(SecretName),        // proof-of-access, value never leaves broker
    AppFill(AppTarget, FieldId),   // fill a designated field; result NOT returned
    DbQuery(UserSideClass, ...),   // query executes user-side; schema-filtered output
    // ... each adapter registers its own variants
}
```

### 5.2 OperationContract — necessary but not sufficient

Typed ops prevent arbitrary command execution; they do **not** by themselves
prevent information extraction through legitimate operations (repeated queries
reconstructing sensitive data, fill operations leaking credentials through return
values, hash of a low-entropy secret becoming an offline guessing oracle, benign
app responses containing more than intended). Therefore **every OpId defines a
full contract**:

```rust
struct OperationContract {
    input_schema: InputSchema,          // validated before execution
    output_schema: OutputSchema,        // validated before delivery
    disclosure_policy: DisclosurePolicy,
    side_effect_policy: SideEffectPolicy,
}

enum DisclosurePolicy {
    NeverDisclose,   // e.g. AppFill: credential goes to the app field, never to agent
    ProofOnly,       // e.g. VaultProve: keyed digest + metadata only
    RedactedOutput,  // schema-filtered fields only
    FullResult,      // explicit per-op opt-in; requires gate justification
}

enum SideEffectPolicy {
    ReadOnly,
    Idempotent,
    Destructive,     // requires PendingApproval via mirror-guard concierge
}
```

The agent never automatically receives the raw result of an operation. The
password-manager adapter fills a designated application field **without returning
the password to the agent** — that is the baseline guarantee, not an option.

### 5.3 Capability

```rust
struct Capability {
    session_id: SessionId,
    op: OpId,
    scope: Scope,          // narrowest binding: one secret name, one app+field, ...
    ttl: Duration,
    one_shot: bool,        // default true; consumed on successful invoke
}
```

`capability.declare` → mirror-guard `ExecutionGate::check` → `Granted |
PendingApproval | Denied`. One-shot consumption semantics follow riod's
`IntentStatus::Consumed` pattern (riod `src/policy.rs`).

**Integration note (D7, 2026-12-30):** mirror-guard's `GateContext` requires
`has_raw_data`, `has_uncertainty`, a `source_event_id` verifiable in GuardDb,
confidence above floor, and `can_interrupt` (mirror-lab
`mirror-guard/src/gate.rs:56-118`).

**Authn/authz mapping separation (non-negotiable):** no mapping may be shared
between session authentication and gate context. The gate is consulted only
*after* the session has authenticated (§4.1). GateContext carries operation-level
policy facts — what is being declared, its provenance, uncertainty, confidence —
and never session identity material: no keys, fingerprints, peer-credential data,
or token state crosses into mirror-guard. Conversely, capbroker never treats a
gate verdict as proof of caller authentication. Authentication answers "who is
calling"; the gate answers "may this operation proceed"; the two share no fields,
no mapping table, and no trust derivation. A declare that cannot satisfy the
gate's provenance check on operation-level facts alone is denied, not waived.

## 6. Ledger integrity

Both brokers keep **their own authoritative event records**. mirror-log consumes
them as a derived audit substrate and is never the authority for whether an
operation happened (D4).

Ledger discipline replicates riod's proven patterns (riod `src/ledger.rs`,
`src/projection.rs`) with two additions:

```rust
struct LedgerEvent {
    seq: u64,                 // monotonic per-ledger sequence number
    prev_hash: [u8; 32],      // SHA-256 of the previous event's canonical bytes
    ts: SystemTime,
    correlation_id: Option<Uuid>,   // audit metadata only (§8)
    payload: EventPayload,    // self-contained for rehydration (riod lesson)
}
```

- **Append-only JSONL**, events self-contained (every field needed to reconstruct
  state without access to in-memory broker — riod's rehydration pitfall, avoided
  by construction).
- **Hash chain** detects modification, truncation, and reordering of existing
  records. It does **not** prevent a compromised broker from fabricating new
  internally-consistent events; that residual risk is stated honestly here and
  addressed only by external anchoring (mirror-log ingestion as an independent
  copy; optional remote anchor later).
- **Recovery semantics:** on restart, replay the ledger to rebuild capability and
  audit history. Sessions are NOT restored (D2). One-shot capabilities already
  consumed stay consumed. State is derived from events, never stored as an
  independent mutable field (riod constraint #6).
- **Four distinct facts** are four distinct event types — never conflated:

| Event | Meaning |
|---|---|
| `CapabilityAuthorized` | gate granted the capability |
| `OperationExecuted` | adapter ran the operation |
| `OperationCompleted` | operation finished successfully (vs failed — separate variant) |
| `ResultDelivered` | result/proof was delivered to the agent, per disclosure policy |

"Granted but execution failed" and "completed but not delivered" are auditable
distinctions, not log-line ambiguities.

## 7. Proof format

A plain SHA-256 of a secret or low-entropy result is an offline guessing oracle —
the audit record itself becomes a leakage source (D5). Therefore:

```rust
struct Proof {
    op: OpId,
    used_at: SystemTime,
    digest: Mac,              // HMAC-SHA256 under a broker-held key over canonical result bytes
    session_id: SessionId,
    seq: u64,                 // ledger position of the ResultDelivered event
}
```

- Keyed digest (HMAC) by default; the verification key never leaves the broker.
- Agents can verify "this operation occurred with this result" against a broker
  endpoint without the broker re-disclosing anything.
- For high-entropy results, plain SHA-256 is permitted only where the contract's
  `DisclosurePolicy` explicitly allows it; default remains keyed.

## 8. Cross-system coordination: no implicit transaction

riod and capbroker are independent authorities. If a task needs GPU allocation
(riod) and a vault operation (capbroker), and riod grants while capbroker denies,
**the conductor handles partial completion explicitly**. Neither broker assumes
the other has approved anything; neither broker calls the other.

A **task correlation ID** (UUID) is shared as audit metadata on both brokers'
declare/invoke calls — traceability across systems without authority across
systems. It is logged (§6) and never used in an authorization decision.

## 9. Fail-closed, enforced below the protocol

A Unix socket alone does not establish fail-closed behavior. If an agent can
reach the credential store directly, the broker is advisory. The protected
resource must be **inaccessible through the agent's ordinary permissions**, which
means designing adapters, filesystem permissions, process boundaries, and
credential ownership together:

1. **Vault/credential-store ownership:** age-encrypted vault (secrets-bridge
   layout) owned by capbroker's dedicated uid, mode `0700`. Agent uids have no
   read path to vault files or decryption keys.
2. **Broker process:** dedicated non-root uid (`capbroker`), minimal privileges.
   Decryption happens in-memory only; plaintext never touches disk.
3. **Adapters:** run inside the broker process or as narrowly-privileged helpers.
   The agent process never links adapter code and never holds vault keys.
4. **Socket:** `/run/capbroker/` with group restriction; `SO_PEERCRED` + start-time
   binding on every request (§4.1).
5. **Deny-by-default:** if peer-credential binding fails, the gate is unreachable,
   or a contract is missing/unregistered → deny. There is no fail-open path for
   protected operations. (Contrast: riod wrappers fail open for *resources*;
   capbroker has no equivalent.)

## 10. Threat model

Written before P0 per build-order requirement. Each entry: vector → mitigation →
residual risk (stated, not hidden).

### T1. Compromised agent (holds a valid session)
- **Mitigation:** per-op capability scoping; one-shot consumption; disclosure
  policies mean a stolen session yields proofs and redacted outputs, never
  secrets; rate limits; revocation on next request.
- **Residual:** the agent can still invoke whatever it was legitimately granted —
  that is the grant's purpose. Detection via ledger audit; response via revocation.

### T2. Compromised adapter
- **Mitigation:** adapters are typed `OpId` implementations reviewed at build time;
  output validated against `output_schema` inside the broker before delivery;
  side-effect policy enforced by the gate; adapters run with minimal privileges.
- **Residual:** a malicious adapter could exfiltrate through channels its contract
  permits → conservative contracts, adapter review is a security boundary.

### T3. Compromised capbroker (worst case)
- **Mitigation:** dedicated non-root uid; in-memory-only decryption; hash-chained
  ledger for post-hoc detection; external anchoring via mirror-log ingestion.
- **Residual:** full compromise exposes secrets during the window and can fabricate
  consistent ledger events (hash chain detects rewriting, not fabrication). This
  is the crown-jewel risk; honest statement: capbroker's compromise is catastrophic
  but bounded in time and detectable after the fact.
- **Amendment (D12, 2026-12-30):** external anchoring is now implemented
  (`capbroker-anchor` tailer + `capbroker-verify --compare-mirror-log`; see
  specs/P3_ANCHORING_SCOPE.md). The residual above is refined, not removed: with
  a custody-separated tailer (own uid, ACL read) and silence monitoring,
  fabrication becomes detectable unless the attacker defeats custody separation
  AND silence monitoring simultaneously. What remains undetectable — an attacker
  with write access to both stores who suppresses ingestion within alarm bounds —
  is stated honestly in D12. New provenance entry; no silent overwrite.

### T4. Malicious application response
- **Mitigation:** app responses are untrusted input; `output_schema` +
  `DisclosurePolicy` filter or withhold before delivery; adapters never pass raw
  responses through.
- **Residual:** data within schema-permitted fields can still leak → schemas are
  written conservatively and reviewed like code.

### T5. Replay and session impersonation
- **Mitigation:** Ed25519 challenge-response handshake; session bound to
  `SO_PEERCRED` (pid/uid/gid) + process start-time identity (defeats PID reuse);
  one-shot capabilities cannot be replayed after consumption; request nonces.
- **Residual:** an attacker with same-uid ptrace capability within the window
  could impersonate a live process — bounded by OS isolation, noted not solved.

### T6. Local privilege escalation
- **Mitigation:** broker runs as dedicated non-root uid; no setuid helpers; socket
  group-restricted; adapters drop privileges where possible; vault keys unreadable
  by agent uids (§9).
- **Residual:** kernel-level exploits are out of scope for this design.

### T7. Audit tampering
- **Mitigation:** append-only hash-chained ledgers (seq + prev_hash); mirror-log
  holds an independent derived copy; broker ledger is authoritative and replayable.
- **Residual:** see T3 — fabrication by a compromised broker is detectable only
  via external comparison/anchoring.

## 11. Build order

**Pre-P0 (this document):** threat model §10 reviewed and accepted.

**P0 — smallest meaningful security property (first vertical slice):**

> An authenticated agent can request a vault operation, obtain evidence that it
> occurred, and never obtain the underlying secret.

Concretely: `session.open` (Ed25519 challenge + peer-cred binding) →
`capability.declare(VaultProve)` → invoke → adapter decrypts in-memory → HMAC
proof returned → four-fact hash-chained ledger events. Ships together with the
typed **`capbroker-client`** library (D8): riod-client pattern — newline-framed
JSON-RPC over Unix socket, wire types matching daemon envelopes exactly,
threaded mock-daemon integration tests plus a live smoke example. Acceptance
tests run through the client and assert:
(a) agent uid cannot read the vault directory; (b) proof verifies against broker
without re-disclosure; (c) ledger replay reconstructs all four facts; (d) stolen
token from a different process/start-time is rejected; (e) broker restart kills
the session; (f) out-of-bounds expiry (D6) is rejected at `session.open`.

**P1 — gate integration:** wire mirror-guard `ExecutionGate` + `PendingQueue`
(concierge) into `capability.declare`; define the per-OpId GateContext mapping
under the D7 separation principle (§5.3); complete the crabjar-fork inventory
obligation (D1) as a spec addendum.

**P2 — app adapters:** password-manager fill (`NeverDisclose`), Vaultwarden
session holding, user-side DB query (`RedactedOutput`). Each adapter = new OpId
variant + OperationContract + handler; nothing else changes.

**P3 — preference projection:** feed mirror-guard annealing/retrieval bands into
gate context as assumptions-with-doubt (provenance-anchored entries, confidence
decay, contradiction history). Plus mirror-log ingestion of both broker ledgers
for cross-system audit queries.

## 12. Repo layout (target)

```
capbroker/
├── Cargo.toml              # workspace: capbroker (bin+lib), capbroker-client; dep: mirror-guard (git+path)
├── capbroker-client/       # typed Rust client (D8): sync + async, riod-client pattern
├── specs/
│   ├── CAPBROKER_SPEC.md   # this document
│   └── GUARD_INVENTORY.md  # P1 addendum: crabjar/crates/guard module-by-module disposition
├── src/
│   ├── main.rs             # daemon entry; fail-closed socket server
│   ├── session.rs          # Ed25519 handshake, SO_PEERCRED + start-time binding, invalidation
│   ├── capability.rs       # Capability, one-shot consumption, namespace per session
│   ├── operation.rs        # OperationContract, OpId registry, disclosure/side-effect policies
│   ├── proof.rs            # HMAC keyed digest; four-fact event model
│   ├── ledger.rs           # append-only JSONL; seq + prev_hash; rehydration (sessions excluded)
│   ├── gate.rs             # mirror-guard ExecutionGate/PendingQueue integration
│   └── adapters/           # vault (secrets-bridge), password-manager fill, db query
└── tests/                  # P0 acceptance tests (a)–(e) above; mock-daemon pattern from riod-client
```

## 13. Open questions

Resolved 2026-12-30: expiry bounds (D6), authn/authz mapping separation (D7),
typed-client timing (D8). Remaining:

1. Concrete session-expiry default within [15 min, 24 h] — P0 implementation
   choice inside the D6 bounds. *(Resolved at P0: `DEFAULT_SESSION_TTL_SECS` =
   3600, src/session.rs.)*
2. Per-OpId GateContext field mapping under D7 — operation-level facts only;
   P1 design work constrained by the separation principle (§5.3). *(Resolved at
   P1 2026-12-30: mapping table + hard lines in specs/GUARD_INVENTORY.md;
   enforced in src/gate.rs via `policy_for` / `mirror_context`.)*
3. Remote ledger anchoring: out of scope for v1; revisit if T3 residual risk is
   deemed unacceptable.
4. ~~Approval-resolution semantics for review-tier ops (surfaced by P2)~~
   *(Resolved 2026-12-30 by **D9**: re-declare model, 28-day pending horizon,
   cycle-aware dedup — see §3 D9. Implemented at `41b25cb`+; delivery of
   `RedactedOutput` rows ships with the resolution flow.)*
5. **Memory-node projection (P3 follow-up)**: write op+scope patterns as
   mirror-guard memory nodes (`NodeKind::Pattern`) so `record_outcome` has a
   real reinforce/decay target and `doubt_fallback` surfaces stale patterns.
   Blocked on the D1 rule-2 conversation: capbroker-specific node conventions
   inside the canonical graph need their own provenance entry + user decision.
   *(Surfaced by D11; outcome recording + informational projection shipped
   without it — `ExecutedTrustUpdateFailed` is the expected honest state
   until then.)*

---

*Provenance: decisions D1–D5 fixed 2026-12-29, D6–D12 fixed 2026-12-30 (UUIDs
in §3; D9 `05637f5b-eadb-49a3-a24a-f101464bb207`, D10
`2a153aa8-ba7c-46a1-9fc1-880425a33f0c`, D11
`a98ca378-2576-4fc2-a952-c1a727433a55`, D12
`b6852f6a-bd87-4abc-b9b9-7b0a9ab2de5a`). T3 residual amended 2026-12-30 under
D12 (new entry appended — no silent overwrite). Fork finding recorded
2026-12-29 against `crabjar/crates/guard` @ bfc1bd9 and
`mirror-lab/mirror-guard` @ 148ba3ad. Any change to a decision requires a new
provenance entry appended here — no silent overwrites.*
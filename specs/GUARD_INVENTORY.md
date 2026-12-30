# Guard Inventory — crabjar/crates/guard fork disposition (D1 obligation 1)

Provenance: set_at 2026-12-30, reason "capbroker P1 gate integration", source
"specs/CAPBROKER_SPEC.md D1 obligation 1". Fork measured @ crabjar `41c562b`
(14,630 LoC, 57 files). Canonical measured @ mirror-lab `51c28224`
(mirror-guard 3,731 LoC: annealing, concierge, gate, guard_db, lib, memory,
retrieval, schema.sql, trust, types).

## Method + honest deviation

D1 obligation 1 states two dispositions: *ported into mirror-guard (with
provenance entry)* or *explicitly superseded by capbroker's own machinery*.
This inventory uses three, because forcing a disposition onto modules with no
capbroker consumer in any planned phase would be a lie of omission:

- **SUPERSEDED** — canonical mirror-guard already provides the equivalent;
  the fork copy is dead weight for capbroker.
- **SUPERSEDED-BY-CAPBROKER** — capbroker's own machinery (OperationContract,
  ledger, proof receipts) covers the need; the fork module remains relevant
  only to riod/crabjar.
- **FORK-ONLY** — no capbroker consumer in P1–P3 scope; stays in the fork
  until the D1 end-condition. Port candidates are registered below with the
  provenance-entry rule restated.

What this inventory might have missed: dispositions are judgments, not proofs.
A future phase could resurrect a FORK-ONLY module (that is what the port-candidate
register is for), and a "superseded" claim could hide a semantic gap that only
shows up under load or attack. The commits cited above make every count
re-measurable; re-audit rather than trust.

## Disposition table

### Superseded by canonical mirror-guard

| Fork module | Canonical equivalent | Notes |
|---|---|---|
| `action.rs`, `action_tests.rs` | `types.rs` (ActionStatus, OutcomeStatus, ActionRequest) | Same vocabulary; capbroker consumes canonical types. |
| `command_risk.rs`, `gate/command_risk.rs` | `gate.rs` (`assess_command_risk`, `CommandRisk`) | Canonical version is arg-aware; capbroker's op names flow through it (see Known gaps). |
| `concierge.rs`, `concierge_types.rs` | `concierge.rs` (GateConcierge, PendingQueueEntry, InterruptedLogEntry) | Fork-only extras: `ApprovalStore`, `ConciergeOutcome` — see port-candidate register. P1 wires canonical concierge with `with_db` persistence. |
| `db_error.rs` | `guard_db.rs` (GuardDbError) | — |
| `gate/mod.rs`, `gate/pid_trust.rs`, `gate/provenance.rs` | `gate.rs` (`check_pid_trust`, `verify_provenance` inline) | Canonical keeps these inside the single check sequence. |
| `gate_context.rs`, `gate_result.rs` | `gate.rs` (GateContext, GateResult) | — |
| `guard_db.rs`, `guard_db_impl.rs`, `guard_db_queries.rs` | `guard_db.rs` (open, conn, persist_pending_queue_entry, persist_interrupted_log_entry, read_pending_queue) | Capbroker P1 uses exactly this surface. |
| `memory.rs`, `memory_types.rs` | `memory.rs` (MemoryGraph) + `types.rs` | Consumed by canonical AnnealingPipeline. |
| `risk_config.rs` | `gate.rs` (RiskConfig, confidence_floor 0.6 default) | — |
| `trust.rs`, `trust_types.rs` | `trust.rs` (TrustManager) + `types.rs` (TrustScore, TrustLayer, ReviewRecord, AnnealConfig) | — |

### Superseded by capbroker machinery

| Fork module | Capbroker equivalent | Notes |
|---|---|---|
| `capabilities/` (enforcer, grants, identifiers, models, patterns, mod, tests — 7 files) | OperationContract + Capability (§5): session-scoped, one-shot, TTL-bounded, closed-enum ops | The fork's Positive Boundary Model is a *tool-grant* model for crabjar workers (WorkerId/ToolId/DataSourceId, rate limits, parameter constraints). Capbroker's authority unit is a typed operation binding, not a tool grant. Different axis; both can coexist, but capbroker needs neither the fork's model nor its enforcer. |
| `policy.rs`, `policy_types.rs` (StaticPolicyEngine, PolicyConfig) | Closed-enum contract registry (`operation.rs`) | Capbroker's policy is deliberately *build-time reviewed code*, not a scriptable/static policy language (§5: typed operations prevent arbitrary command execution). Adopting a policy engine would introduce a second authority model and violate D1's single-canonical rule. Fork copy stays riod-consumed. |
| `gate/policy.rs` (to_policy_context, run_policy_check) | — (follows `policy.rs`) | Policy-engine bridge; no capbroker consumer. |
| `authorization_order.rs` | `tests/p0_acceptance.rs` + canonical gate check ordering | Fork invariant tests for authorization order; capbroker's acceptance suite covers the equivalent property end-to-end through the wire. |
| `gate_tests/` (basic, budget, provenance, risk + mod) | P1 gate unit/integration tests in `src/gate.rs` | Fork tests exercise fork-internal splits; capbroker tests exercise the canonical seam it actually consumes. |
| `mirror.rs` (SessionMirror, MirroredAction) | Ledger (§6) + D2 | Direct design conflict: SessionMirror persists durable session state behind a replaceable contract; capbroker D2 says sessions are NEVER persisted or restored. Fork-only by design conflict, not oversight. |
| `scope.rs` (identity/project/tenant/thread isolation) | Per-agent-session namespace (D2, §5 Capability.session_id) | Multi-tenant scope isolation is a crabjar fleet concern; capbroker is a single-user-session broker. No P1–P3 consumer. |

### Fork-only (no capbroker consumer in P1–P3)

| Fork module | Why it stays |
|---|---|
| `arbiter/` (JevArbiter, EvaluationPass, Evidence — 4 files) | Belief-revision decision engine for the crabjar JEV loop. Capbroker's declare path is deterministic (gate check → concierge persistence); introducing multi-pass arbitration into authorization would contradict fail-closed determinism (§9.5). |
| `context_budget.rs` | Agent context-window budgeting — hermes/conductor territory per AGENTS.md scope table. |
| `email_risk.rs` | Email action risk assessment; no capbroker op family touches email. |
| `handoff.rs`, `guard_db_handoffs.rs` | Cross-agent handoff protocol (context-preserving state transitions). Capbroker §8 explicitly forbids broker-to-broker calls: correlation IDs are audit metadata, never authority. Out of scope by design. |
| `inference.rs` | Model inference types — pesti/llm-workspace per AGENTS.md. |
| `pid_trust_impl.rs` | Canonical covers pid trust; capbroker passes `pid: None` (D7 hard line) so the dimension never fires for capbroker declares regardless. |
| `trust_resolution.rs` | Requested-vs-effective trust resolution over a PolicyChain; tied to StaticPolicyEngine, which capbroker does not adopt. |
| `guard_db_queries_extra.rs`, `guard_db_types.rs` | Extended queries + TrustResolutionEntry/ActionTransition persistence; needed only by trust_resolution/handoff consumers. |
| `verdict.rs` | **Port candidate #1** — see register. |
| `fingerprint.rs`, `fingerprint_types.rs` (InvocationFingerprint, ApprovalScope, ApprovalLease) | **Port candidate #2** — see register. |
| `domain_allowlist.rs`, `tests/domain_allowlist.rs` | **Port candidate #3** — see register. |
| `tests/mutation_gate.rs` | Fork test for fork-internal mutation gating; no capbroker consumer yet. |

All 57 fork files are accounted for above (10 canonical-equivalent groups,
7 capbroker-superseded groups, 14 fork-only/port-candidate entries).

## Port-candidate register

D1 rule 2 restated: **neither implementation may be extended with
capbroker-required features without a corresponding provenance entry in
mirror-guard.** A port below therefore requires a provenance entry appended to
mirror-guard *before* the code lands there. None of these are needed for P1;
they are registered so the eventual trigger is explicit, not accidental.

1. **`verdict.rs`** (GateVerdict, Coverage, SkippedCheck, SkipReason,
   ViolationKind, DeferralReason) — epistemically honest verdicts: *which*
   checks ran, which were skipped and why. Aligns directly with AGENTS.md
   "Every Abstraction Carries Its Own Doubt." Trigger: when capbroker denial /
   pending reasons must be structured (per-check coverage) instead of stringly
   (concierge entry `reason` fields). P1 uses canonical GateResult + concierge
   entries, which carry flat reasons — sufficient, and honest about the gap.
2. **`fingerprint_types.rs`** (ApprovalLease, ApprovalScope,
   InvocationFingerprint, InMemoryApprovalStore) — binds a human approval to an
   *exact* invocation, preventing approval smuggling (approve op X with args
   A, replay with args B). **Trigger fired at D9 (P2), resolved in capbroker's
   own idiom:** pre-grants bind `(op_name, scope_binding)` exactly — a grant
   for scope A does not elevate a re-declare with scope B (that pends again,
   new cycle) — and one-shot consumption + capability scoping cover replay at
   the invocation layer (T5). The lease/fingerprint machinery remains unported;
   residual risk is approval-layer smuggling *within* one exact scope, which
   D9's grant window bounds to 28 days per `(op, scope)` pair.
3. **`domain_allowlist.rs`** (DomainAllowlist, DomainTrustLevel) — egress
   domain restriction. Trigger: P2 Vaultwarden session holding / any
   network-touching adapter. Until then capbroker adapters are
   filesystem-only and the allowlist has nothing to gate.

## D7 mapping summary (P1, enforced in `src/gate.rs`)

| Contract class | trust_layer | confidence | Expected verdict |
|---|---|---|---|
| ReadOnly + NeverDisclose/ProofOnly | 4 (annealed) | 0.9 | Proceed → Granted |
| ReadOnly + RedactedOutput | 2 (quarantined) | 0.65 | Pending → PendingApproval (conservative until P3 annealing history exists; resolution via D9 re-declare) |
| Idempotent (any disclosure) | 2 (quarantined) | 0.65 | Pending → PendingApproval |
| Destructive (any disclosure) | 2 (quarantined) | 0.65 | Pending → PendingApproval (§5.2: requires PendingApproval via concierge) |
| Any + FullResult | 2 (quarantined) | 0.65 | Pending → PendingApproval (the "gate justification" §5.2 demands) |

Hard lines (enforced by construction, covered by tests):

- `GateContext.pid` is **always None**. SO_PEERCRED data is peer-credential
  material; it never crosses into the gate (D7). The pid_trust dimension is
  intentionally unused by capbroker.
- The `action_requests` payload carries op name, scope binding, and declare
  time only — no session id, agent id, correlation id, or token state.
- `policy_for` takes `&OperationContract`; there is no session parameter to
  leak through (type-level separation).
- Correlation IDs (§8) never enter guard.db; they live in capbroker's ledger
  as audit metadata only.

## Known gaps / honest statements

- **pid_trust unused by capbroker.** D7 forbids peer-credential data in the
  gate context, so the mirror-guard pid_trust dimension never fires for
  capbroker declares. Compensation lives at the authentication layer (D2
  session liveness, T5 SO_PEERCRED + start-time binding), not the gate. This
  is a deliberate separation, not an oversight — but it does mean a compromised
  *gate database* cannot independently corroborate caller process identity.
- **action_requests.status is mirror-guard bookkeeping, not capbroker's
  verdict.** `request_action` computes status from trust layer + source node;
  with `source_node_id: None` (honest absence — no memory-graph node backs a
  declare) it records Pending regardless of the eventual gate verdict. The
  authoritative verdict lives in capbroker's ledger (§6 four-facts discipline).
  Two stores, two authorities — by design (detection ≠ authorization).
- **RedactedOutput is conservatively tiered to review.** A read-only op whose
  results are schema-filtered before delivery still requires human review at
  P1, because filtered content reaching the agent is an information-flow
  decision worth eyes until P3 annealing history exists. Revisit in P3.
- **Op names participate in command-risk assessment.** `command` carries the
  op registry name; registry reviewers must check new op names against
  HIGH_RISK_COMMANDS / MEDIUM_RISK_COMMANDS. A collision is intentional
  fail-safe escalation (an op named `curl` → High risk → Interrupted), not a
  bug to route around.
- **Wire-level Pending path exercised end-to-end (P2).** `DbQuery`
  (`RedactedOutput` → quarantined layer) is the first review-tier op;
  `p2_db_query_declare_pends_end_to_end` drives a declare through the real
  daemon and asserts the durable concierge records in guard.db
  (`pending_queue` entry + `action_requests` provenance anchor). The annealed
  Granted path remains tested end-to-end against a real GuardDb.
- **Resolution path exercised end-to-end (D9, P2).** Open question §13.4 is
  resolved: re-declare model with 28-day pending horizon and cycle-aware
  dedup. `capbroker-resolve` transitions the canonical anchor (joined on
  `source_event_id` — *not* the row id; `request_action` generates its own id)
  and writes a pre-grant to capbroker-owned `grants.db`; the agent re-declares
  and the grant elevates through the canonical gate at GRANT_CONFIDENCE (0.95,
  annealed band). `p2_approval_loop_redeclare_and_delivery_end_to_end` drives
  the full loop — declare → pend → dedup (cycle 2, same queue entry) → resolve
  (real binary) → re-declare → invoke → `{columns, rows}` delivery with a
  non-allowlisted column's value asserted absent. Pre-grants never touch
  guard.db: detection ≠ authorization taken literally (two stores).
- **Two SQLite connections to one guard.db file.** Gate/pipeline reads and
  concierge writes use separate handles (GateConcierge::with_db consumes its
  own). busy_timeout(5s) on both keeps concurrent declares queueing briefly
  instead of failing on lock contention. Default journal mode (no WAL); at P1
  declare volume this is sufficient.

## End condition (D1 rule 2 restatement)

riod's dual-consumer state on the crabjar fork remains a known divergence with
an end-condition: **riod migrates to canonical mirror-guard OR the fork is
formally archived.** Until then, neither implementation may be extended with
capbroker-required features without a corresponding provenance entry in
mirror-guard.

P1 extends *neither*: capbroker consumes canonical mirror-guard as-is (path
dependency `../mirror-lab/mirror-guard`, recorded in Cargo.toml pending the
fleet Gitea migration from git+path), and no fork module was modified. The
three port candidates above are registered, not actioned.
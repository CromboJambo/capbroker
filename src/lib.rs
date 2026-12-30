//! capbroker — fail-closed capability broker for user-session authority.
//!
//! Grants agents scoped, typed authority to perform protected operations
//! (vault access, password-manager interaction, user-side database queries)
//! **without ever disclosing the underlying secrets or raw results**.
//!
//! Core invariant (spec §1): no agent receives authority merely because
//! another component possesses it. Authority flows only through an
//! authenticated session → declared capability → gate check → typed operation
//! invocation → proof. Every hop is ledgered.
//!
//! P0 vertical slice (spec §11): `session.open` (Ed25519 challenge + peer-cred
//! binding) → `capability.declare(VaultProve)` → invoke → adapter decrypts
//! in-memory → HMAC proof returned → four-fact hash-chained ledger events.
//!
//! Decisions D1–D8 are locked in `specs/CAPBROKER_SPEC.md` §3; this crate
//! implements them as written. Changes to a decision require a new provenance
//! entry — no silent overwrites.

pub mod adapters;
pub mod anchor;
pub mod capability;
pub mod error;
pub mod gate;
pub mod grants;
pub mod ledger;
pub mod operation;
pub mod projection;
pub mod proof;
pub mod server;
pub mod session;
pub mod types;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

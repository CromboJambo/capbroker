//! Capabilities (spec §5.3): per-session namespace, one-shot consumption
//! following riod's `IntentStatus::Consumed` pattern, TTL bounded by session
//! life. Rehydration derives state from ledger events only (§6).

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::error::CapbrokerError;
use crate::ledger::{EventPayload, LedgerEvent};
use crate::operation::OpId;
use crate::session::Session;

pub const MIN_CAP_TTL_SECS: u64 = 1;
pub const MAX_CAP_TTL_SECS: u64 = 3_600;
/// P0 default capability TTL (bounded by session expiry regardless).
pub const DEFAULT_CAP_TTL_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct Capability {
    pub id: Uuid,
    pub session_id: String,
    pub op: OpId,
    pub ttl_secs: u64,
    /// Default true (§5.3); consumed on successful invoke.
    pub one_shot: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed: bool,
    /// P3/D11: the declare's `action_requests` anchor row id — invoke records
    /// the canonical outcome (`record_outcome`) against it. `None` for legacy
    /// capabilities rehydrated from pre-P3 ledger events; outcome recording
    /// skips those honestly rather than guessing an anchor.
    pub anchor_row_id: Option<String>,
}

#[derive(Debug, Default)]
pub struct CapabilityStore {
    caps: HashMap<Uuid, Capability>,
}

impl CapabilityStore {
    /// Declare a capability for an authenticated session. TTL is bounded by
    /// the session's remaining life — a capability never outlives its session.
    /// `anchor_row_id` (P3/D11) is the declare's `action_requests` anchor row
    /// id: live declares always carry `Some` (the gate anchors before any
    /// verdict); `None` exists for unit tests and legacy rehydration only.
    pub fn declare(
        &mut self,
        session: &Session,
        op: OpId,
        ttl_secs: Option<u64>,
        one_shot: Option<bool>,
        anchor_row_id: Option<String>,
    ) -> Result<Capability, CapbrokerError> {
        let ttl = ttl_secs.unwrap_or(DEFAULT_CAP_TTL_SECS);
        if !(MIN_CAP_TTL_SECS..=MAX_CAP_TTL_SECS).contains(&ttl) {
            return Err(CapbrokerError::InvalidParams(format!(
                "capability ttl_secs must be in [{MIN_CAP_TTL_SECS}, {MAX_CAP_TTL_SECS}], got {ttl}"
            )));
        }
        let now = Utc::now();
        let expires_at = (now + Duration::seconds(ttl as i64)).min(session.expires_at);
        let cap = Capability {
            id: Uuid::new_v4(),
            session_id: session.id.to_string(),
            op,
            ttl_secs: ttl,
            one_shot: one_shot.unwrap_or(true),
            created_at: now,
            expires_at,
            consumed: false,
            anchor_row_id,
        };
        self.caps.insert(cap.id, cap.clone());
        Ok(cap)
    }

    /// Namespace isolation (§5.3): a capability is visible only to the session
    /// that declared it. Cross-session lookups get NotFound — no existence
    /// oracle across sessions.
    pub fn get_for_invoke(&self, session_id: &str, id: Uuid) -> Result<Capability, CapbrokerError> {
        let cap = self
            .caps
            .get(&id)
            .ok_or_else(|| CapbrokerError::NotFound("capability not found".into()))?;
        if cap.session_id != session_id {
            // Same message as "not found": no cross-session existence oracle.
            return Err(CapbrokerError::NotFound("capability not found".into()));
        }
        if cap.consumed {
            return Err(CapbrokerError::Denied(
                "one-shot capability already consumed".into(),
            ));
        }
        if cap.expires_at <= Utc::now() {
            return Err(CapbrokerError::Denied("capability expired".into()));
        }
        Ok(cap.clone())
    }

    /// Mark a one-shot capability consumed after successful invoke.
    pub fn mark_consumed(&mut self, id: &Uuid) {
        if let Some(cap) = self.caps.get_mut(id) {
            cap.consumed = true;
        }
    }

    /// Rebuild state from ledger events on restart (§6 recovery semantics).
    /// Sessions are NOT restored (D2); consumed one-shots stay consumed.
    pub fn rehydrate(&mut self, events: &[LedgerEvent]) {
        self.caps.clear();
        for event in events {
            match &event.payload {
                EventPayload::CapabilityAuthorized {
                    capability_id,
                    session_id,
                    op,
                    ttl_secs,
                    one_shot,
                    anchor_row_id,
                } => {
                    let Ok(id) = Uuid::parse_str(capability_id) else {
                        continue;
                    };
                    let Ok(created) = DateTime::parse_from_rfc3339(&event.ts) else {
                        continue;
                    };
                    let created = created.with_timezone(&Utc);
                    self.caps.insert(
                        id,
                        Capability {
                            id,
                            session_id: session_id.clone(),
                            op: op.clone(),
                            ttl_secs: *ttl_secs,
                            one_shot: *one_shot,
                            created_at: created,
                            // The declaring session is dead after restart
                            // anyway (D2); creation+ttl is the honest
                            // reconstruction of the expiry.
                            expires_at: created + Duration::seconds(*ttl_secs as i64),
                            consumed: false,
                            anchor_row_id: anchor_row_id.clone(),
                        },
                    );
                }
                EventPayload::OperationCompleted { capability_id, .. } => {
                    let Ok(id) = Uuid::parse_str(capability_id) else {
                        continue;
                    };
                    if let Some(cap) = self.caps.get_mut(&id) {
                        if cap.one_shot {
                            cap.consumed = true;
                        }
                    }
                }
                // Session events are never rehydrated (D2); everything else
                // is audit history, not capability state.
                _ => {}
            }
        }
    }

    pub fn get(&self, id: Uuid) -> Option<&Capability> {
        self.caps.get(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::PeerBind;

    fn test_session() -> Session {
        let now = Utc::now();
        Session {
            token: "tok".into(),
            id: Uuid::new_v4(),
            agent_id: "agent-1".into(),
            pubkey_fp: "abcd1234".into(),
            peer_bind: PeerBind {
                pid: 1,
                uid: 1000,
                gid: 1000,
                start_time: 1,
            },
            created_at: now,
            expires_at: now + Duration::hours(1),
        }
    }

    fn prove(name: &str) -> OpId {
        OpId::VaultProve {
            secret_name: name.into(),
        }
    }

    #[test]
    fn test_declare_defaults_one_shot_and_bounded_ttl() {
        let mut store = CapabilityStore::default();
        let session = test_session();
        let cap = store
            .declare(&session, prove("fixture"), None, None, None)
            .unwrap();
        assert!(cap.one_shot);
        assert_eq!(cap.ttl_secs, DEFAULT_CAP_TTL_SECS);
        // Expiry bounded by session life (1h) — declare with huge ttl.
        let cap2 = store
            .declare(
                &session,
                prove("fixture"),
                Some(MAX_CAP_TTL_SECS),
                None,
                None,
            )
            .unwrap();
        assert!(cap2.expires_at <= session.expires_at);
    }

    #[test]
    fn test_out_of_bounds_cap_ttl_rejected() {
        let mut store = CapabilityStore::default();
        let session = test_session();
        assert!(store
            .declare(&session, prove("f"), Some(0), None, None)
            .is_err());
        assert!(store
            .declare(&session, prove("f"), Some(MAX_CAP_TTL_SECS + 1), None, None)
            .is_err());
    }

    #[test]
    fn test_cross_session_lookup_is_not_found() {
        let mut store = CapabilityStore::default();
        let session_a = test_session();
        let session_b = test_session();
        let cap = store
            .declare(&session_a, prove("fixture"), None, None, None)
            .unwrap();
        // Own session: found.
        assert!(store
            .get_for_invoke(&session_a.id.to_string(), cap.id)
            .is_ok());
        // Other session: NotFound (no existence oracle).
        let err = store
            .get_for_invoke(&session_b.id.to_string(), cap.id)
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::NotFound(_)));
    }

    #[test]
    fn test_consumed_one_shot_denied() {
        let mut store = CapabilityStore::default();
        let session = test_session();
        let cap = store
            .declare(&session, prove("fixture"), None, None, None)
            .unwrap();
        store.mark_consumed(&cap.id);
        let err = store
            .get_for_invoke(&session.id.to_string(), cap.id)
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::Denied(_)));
    }

    #[test]
    fn test_rehydrate_restores_consumed_state() {
        let mut store = CapabilityStore::default();
        let session = test_session();
        let cap = store
            .declare(&session, prove("fixture"), None, None, None)
            .unwrap();

        // Synthesize the ledger event stream a real invoke would produce.
        let events = vec![
            crate::ledger::LedgerEvent {
                seq: 0,
                prev_hash: None,
                ts: cap.created_at.to_rfc3339(),
                correlation_id: None,
                payload: EventPayload::CapabilityAuthorized {
                    capability_id: cap.id.to_string(),
                    session_id: session.id.to_string(),
                    op: cap.op.clone(),
                    ttl_secs: cap.ttl_secs,
                    one_shot: cap.one_shot,
                    anchor_row_id: cap.anchor_row_id.clone(),
                },
            },
            crate::ledger::LedgerEvent {
                seq: 1,
                prev_hash: Some("x".into()),
                ts: Utc::now().to_rfc3339(),
                correlation_id: None,
                payload: EventPayload::OperationCompleted {
                    capability_id: cap.id.to_string(),
                    op: cap.op.clone(),
                },
            },
        ];

        let mut rehydrated = CapabilityStore::default();
        rehydrated.rehydrate(&events);
        let restored = rehydrated.get(cap.id).expect("rehydrated");
        assert!(
            restored.consumed,
            "consumed one-shot must stay consumed (§6)"
        );
        assert_eq!(restored.session_id, session.id.to_string());
    }
}

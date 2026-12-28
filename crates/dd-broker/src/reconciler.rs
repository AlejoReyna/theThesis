use chrono::{DateTime, Utc};
use dd_domain::ports::{Actuator, AuditEntry, StateStore};
use dd_domain::IncidentState;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;
use uuid::Uuid;

pub struct MitigationReconciler {
    store: Arc<dyn StateStore>,
    actuators: HashMap<String, Arc<dyn Actuator>>,
}

impl MitigationReconciler {
    pub fn new(
        store: Arc<dyn StateStore>,
        actuators: HashMap<String, Arc<dyn Actuator>>,
    ) -> Self {
        Self { store, actuators }
    }

    pub async fn reconcile_once(&self, now: DateTime<Utc>) -> Result<usize, String> {
        let expired = self.store.list_expired_mitigations(now).await?;
        let mut count = 0usize;

        for mit in expired {
            let Some(actuator) = self.actuators.get(&mit.actuator) else {
                warn!(
                    mitigation_id = %mit.id,
                    actuator = %mit.actuator,
                    "cannot revert expired mitigation: actuator not registered"
                );
                continue;
            };

            if let Err(e) = actuator
                .revert(&mit.target, mit.external_ref.as_deref())
                .await
            {
                warn!(
                    mitigation_id = %mit.id,
                    actuator = %mit.actuator,
                    error = %e,
                    "failed to revert expired mitigation"
                );
                continue;
            }

            self.store.mark_mitigation_status(mit.id, "expired").await?;

            if let Err(e) = self
                .store
                .transition_incident(mit.incident_id, IncidentState::Expired)
                .await
            {
                warn!(incident_id = %mit.incident_id, error = %e, "failed to update incident state");
            }

            self.store
                .record_audit(&AuditEntry {
                    id: Uuid::new_v4(),
                    timestamp: now,
                    incident_id: Some(mit.incident_id),
                    actor: "reconciler".to_string(),
                    event: "mitigation_expired".to_string(),
                    details_json: json!({
                        "mitigation_id": mit.id,
                        "actuator": mit.actuator,
                        "target": mit.target,
                        "external_ref": mit.external_ref,
                    })
                    .to_string(),
                })
                .await?;

            count += 1;
        }

        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::MockActuator;
    use chrono::Duration;
    use dd_domain::ports::MitigationRecord;
    use dd_domain::{ActionCommand, Incident, SecurityEvent, Severity, Surface};
    use dd_storage::SqliteStore;
    use std::net::IpAddr;

    #[tokio::test]
    async fn reconciler_reverts_expired_mitigation_and_updates_status() {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let mock = Arc::new(MockActuator::new());

        let ip: IpAddr = "203.0.113.77".parse().unwrap();
        let mut ev = SecurityEvent::new(Surface::Http, "honeypot", Severity::High, "canary_hit", "hit");
        ev.client_ip = Some(ip);
        let mut inc = Incident::from_event("canary_hit", Severity::High, "hit", &ev);
        inc.transition(IncidentState::Mitigated).unwrap();
        store.insert_incident(&inc).await.unwrap();

        let now = Utc::now();
        let mit = MitigationRecord {
            id: Uuid::new_v4(),
            incident_id: inc.id,
            actuator: "mock".into(),
            action: ActionCommand::TempBanIp {
                ip,
                ttl_secs: 60,
                reason: "canary".into(),
            },
            target: ip.to_string(),
            created_at: now - Duration::seconds(120),
            expires_at: now - Duration::seconds(5),
            status: "active".into(),
            external_ref: Some("mock-ref-42".into()),
        };
        store.record_mitigation(&mit).await.unwrap();

        let mut actuators: HashMap<String, Arc<dyn Actuator>> = HashMap::new();
        actuators.insert("mock".into(), mock.clone());

        let reconciler = MitigationReconciler::new(store.clone(), actuators);
        let reverted_count = reconciler.reconcile_once(now).await.unwrap();
        assert_eq!(reverted_count, 1);

        assert_eq!(
            *mock.reverted.lock().unwrap(),
            vec![("203.0.113.77".to_string(), Some("mock-ref-42".to_string()))]
        );
        assert!(store.list_active_mitigations(10).await.unwrap().is_empty());

        let updated_inc = store.get_incident(inc.id).await.unwrap().unwrap();
        assert_eq!(updated_inc.state, IncidentState::Expired);
    }
}

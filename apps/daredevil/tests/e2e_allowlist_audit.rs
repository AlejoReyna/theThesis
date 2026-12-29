//! Events dropped by the immutable allowlist leave a grouped trace in `audit_log`.

use daredevil::config::{CompiledRule, DetectorRule, MatchRule};
use daredevil::correlator::CorrelatorActor;
use dd_domain::ports::StateStore;
use dd_domain::{PolicyConfig, PolicyEngine, SecurityEvent, Severity, Surface};
use dd_notifiers::ConsoleNotifier;
use dd_storage::SqliteStore;
use serde_json::Value;
use std::sync::Arc;

fn correlator(store: Arc<SqliteStore>) -> CorrelatorActor {
    let canary = CompiledRule {
        rule: DetectorRule {
            id: "canary_hit".into(),
            name: "Canary Route Touched".into(),
            enabled: true,
            surface: Surface::Http,
            severity: Severity::High,
            cooldown_secs: 300,
            dispatch_agent: None,
            match_rule: MatchRule::CanaryHit,
        },
        compiled_patterns: Vec::new(),
    };
    let policy = PolicyEngine::new(PolicyConfig::default());
    CorrelatorActor::new(store, Arc::new(ConsoleNotifier), policy, vec![canary])
}

fn event(ip: &str, event_type: &str) -> SecurityEvent {
    let mut ev =
        SecurityEvent::new(Surface::Http, "honeypot", Severity::High, event_type, "synthetic");
    ev.client_ip = Some(ip.parse().unwrap());
    ev
}

/// Details of every `event_allowlisted` row, after checking that nothing else was stored.
async fn allowlisted_rows(store: &SqliteStore) -> Vec<Value> {
    assert!(store.list_recent_incidents(10).await.unwrap().is_empty());
    let audits = store.list_audit_entries(100).await.unwrap();
    assert!(audits.iter().all(|a| a.event == "event_allowlisted" && a.incident_id.is_none()));
    audits.iter().map(|a| serde_json::from_str(&a.details_json).unwrap()).collect()
}

#[tokio::test]
async fn allowlisted_event_is_audited_without_incident() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mut correlator = correlator(store.clone());
    correlator.process_event(&event("172.31.46.45", "canary_hit")).await.unwrap();

    let rows = allowlisted_rows(&store).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["ip"], "172.31.46.45");
    assert_eq!(rows[0]["rule_id"], "canary_hit");
    assert_eq!(rows[0]["allowlist"], "172.16.0.0/12");
}

#[tokio::test]
async fn burst_of_50_allowlisted_events_leaves_one_audit_row() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mut correlator = correlator(store.clone());
    for _ in 0..50 {
        correlator.process_event(&event("172.31.46.45", "canary_hit")).await.unwrap();
    }
    assert_eq!(allowlisted_rows(&store).await.len(), 1);
}

#[tokio::test]
async fn allowlisted_audit_rows_are_grouped_by_ip_and_rule() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mut correlator = correlator(store.clone());
    for _ in 0..5 {
        for ip in ["127.0.0.1", "172.31.46.45"] {
            for event_type in ["honeypot_probe", "canary_hit"] {
                correlator.process_event(&event(ip, event_type)).await.unwrap();
            }
        }
    }
    let mut groups: Vec<_> = allowlisted_rows(&store)
        .await
        .iter()
        .map(|r| (r["ip"].as_str().unwrap().to_string(), r["rule_id"].as_str().map(String::from)))
        .collect();
    groups.sort();
    let canary = Some("canary_hit".to_string());
    assert_eq!(
        groups,
        [
            ("127.0.0.1".into(), None),
            ("127.0.0.1".into(), canary.clone()),
            ("172.31.46.45".into(), None),
            ("172.31.46.45".into(), canary),
        ]
    );
}

#[tokio::test]
async fn allowlisted_event_is_audited_again_after_the_window() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mut correlator = correlator(store.clone());
    let first = event("172.31.46.45", "canary_hit");
    let mut later = first.clone();
    later.timestamp += chrono::Duration::seconds(300);
    correlator.process_event(&first).await.unwrap();
    correlator.process_event(&later).await.unwrap();
    assert_eq!(allowlisted_rows(&store).await.len(), 2);
}

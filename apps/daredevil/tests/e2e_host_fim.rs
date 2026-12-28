use async_trait::async_trait;
use daredevil::config::{CompiledRule, DetectorRule, MatchRule};
use daredevil::correlator::CorrelatorActor;
use dd_collectors::{FimCollector, FimConfig};
use dd_domain::ports::{NotificationMessage, Notifier, PortResult, StateStore};
use dd_domain::{AutonomyMode, PolicyConfig, PolicyEngine, Severity, Surface};
use dd_storage::SqliteStore;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

#[derive(Default)]
struct CaptureNotifier {
    messages: Mutex<Vec<NotificationMessage>>,
}

#[async_trait]
impl Notifier for CaptureNotifier {
    fn name(&self) -> &str {
        "capture"
    }

    async fn notify(&self, message: &NotificationMessage) -> PortResult<()> {
        self.messages.lock().unwrap().push(message.clone());
        Ok(())
    }
}

#[tokio::test]
async fn e2e_fim_change_creates_incident_notifies_and_enqueues_dispatch_without_ip() {
    let tmp = tempfile::tempdir().unwrap();
    let watched = tmp.path().join("authorized_keys");
    std::fs::write(&watched, b"ssh-ed25519 AAAAowner\n").unwrap();

    let mut fim = FimCollector::new(FimConfig {
        watch_paths: vec![watched.clone()],
        poll_interval_secs: 1,
    });

    // Modify file to trigger critical FIM event (no client_ip)
    std::fs::write(&watched, b"ssh-ed25519 AAAAattacker\n").unwrap();
    let events = fim.scan_once();
    assert_eq!(events.len(), 1);
    assert!(events[0].client_ip.is_none());

    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let notifier = Arc::new(CaptureNotifier::default());
    let policy = PolicyEngine::new(PolicyConfig {
        mode: AutonomyMode::Observe,
        ..Default::default()
    });

    let rules = vec![CompiledRule {
        rule: DetectorRule {
            id: "fim_critical_change".into(),
            name: "Critical File Integrity Change".into(),
            enabled: true,
            surface: Surface::Fim,
            severity: Severity::Critical,
            cooldown_secs: 60,
            dispatch_agent: Some("deep-investigator".into()),
            match_rule: MatchRule::FimChange,
        },
        compiled_patterns: Vec::new(),
    }];

    let (disp_tx, mut disp_rx) = mpsc::channel(8);
    let mut correlator = CorrelatorActor::new(store.clone(), notifier.clone(), policy, rules)
        .with_dispatcher_tx(disp_tx);

    correlator.process_event(&events[0]).await.unwrap();

    let incidents = store.list_recent_incidents(5).await.unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].surface, Surface::Fim);
    assert!(incidents[0].client_ip.is_none());

    assert_eq!(notifier.messages.lock().unwrap().len(), 1);
    let (dispatched_id, agent_id) = disp_rx.try_recv().expect("expected dispatch trigger");
    assert_eq!(dispatched_id, incidents[0].id);
    assert_eq!(agent_id, "deep-investigator");
}

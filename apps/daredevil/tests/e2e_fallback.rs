use daredevil::config::load_bundle;
use daredevil::correlator::CorrelatorActor;
use daredevil::init::{init_project, InitMode};
use dd_broker::{BrokerEngine, KnowledgeBase, MockActuator, TokenStore};
use dd_collectors::SshLogCollector;
use dd_dispatcher::{load_manifests_dir, AgentDispatcher};
use dd_domain::ports::{Actuator, StateStore};
use dd_domain::{IncidentState, PolicyConfig, PolicyEngine};
use dd_notifiers::ConsoleNotifier;
use dd_storage::SqliteStore;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

/// SSH brute force with the scaffolded configuration and no LLM budget: the rule reaches an existing
/// agent and, since it cannot run, the attacker is still contained.
#[tokio::test]
async fn e2e_ssh_brute_force_is_contained_without_an_llm() {
    let dir = tempfile::tempdir().unwrap();
    init_project(dir.path(), InitMode::Guarded, None).unwrap();
    let bundle = load_bundle(&dir.path().join("daredevil.yaml")).unwrap();
    // Zero budget also guarantees that the test never calls a real provider.
    let policy = PolicyEngine::new(PolicyConfig {
        hourly_budget_usd: 0.0,
        ..bundle.policy
    });

    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mock = Arc::new(MockActuator::new());
    let actuators: HashMap<String, Arc<dyn Actuator>> =
        HashMap::from([("mock".to_string(), mock.clone() as Arc<dyn Actuator>)]);
    let broker = Arc::new(BrokerEngine::new(
        store.clone(),
        policy.clone(),
        Arc::new(KnowledgeBase::default()),
        Arc::new(TokenStore::new()),
        actuators,
        "mock",
    ));
    let dispatcher = AgentDispatcher::new(
        broker,
        Arc::new(ConsoleNotifier),
        load_manifests_dir(&bundle.config.agents_dir).unwrap(),
        "http://127.0.0.1:1/mcp",
    )
    .unwrap();

    let (tx, mut rx) = mpsc::channel(8);
    let mut correlator =
        CorrelatorActor::new(store.clone(), Arc::new(ConsoleNotifier), policy, bundle.rules)
            .with_dispatcher_tx(tx);
    for port in 0..6 {
        let line = format!(
            "Dec 25 10:00:00 host sshd[1]: Failed password for root from 203.0.113.42 port {} ssh2",
            40000 + port
        );
        let ev = SshLogCollector::parse_line(&line).unwrap();
        correlator.process_event(&ev).await.unwrap();
    }

    let (incident_id, agent_id) = rx.try_recv().expect("SSH brute force must be dispatched");
    assert_eq!(agent_id, "host-responder");
    let report = dispatcher.dispatch(incident_id, &agent_id).await.unwrap();
    assert!(report.degraded);
    assert_eq!(report.executed_mitigations.len(), 1);

    let executed = mock.executed.lock().unwrap().clone();
    assert_eq!(executed.len(), 1);
    assert_eq!(executed[0].0.tool_name(), "temp_ban_ip");
    assert_eq!(executed[0].0.target_ip(), Some("203.0.113.42".parse().unwrap()));
    assert_eq!(
        store.get_incident(incident_id).await.unwrap().unwrap().state,
        IncidentState::Mitigated
    );
}

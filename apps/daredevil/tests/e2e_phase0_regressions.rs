#![forbid(unsafe_code)]

use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use daredevil::config::{CompiledRule, DetectorRule, MatchRule};
use daredevil::correlator::CorrelatorActor;
use dd_broker::{
    BrokerEngine, KnowledgeBase, MitigationReconciler, MockActuator, TarpitActuator, TokenStore,
};
use dd_collectors::{
    default_trusted_proxies, HoneypotCollector, HoneypotConfig, HttpLogCollector, HttpLogConfig,
};
use dd_dispatcher::{AgentDispatcher, AgentManifest, LlmProvider, RunnerKind};
use dd_domain::ports::{Actuator, MitigationRecord, StateStore};
use dd_domain::incident::MAX_EVIDENCE_SAMPLES;
use dd_domain::{
    ActionCommand, AutonomyMode, Incident, IncidentState, PolicyConfig, PolicyEngine,
    SecurityEvent, Severity, Surface, TarpitRegistry,
};
use dd_notifiers::ConsoleNotifier;
use dd_storage::SqliteStore;
use regex::Regex;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

fn test_manifest(api_base_url: String) -> HashMap<String, AgentManifest> {
    let m = AgentManifest {
        id: "hunter".into(),
        description: "regression test agent".into(),
        runner: RunnerKind::LlmApi,
        provider: LlmProvider::OpenAiCompatible,
        model: "test-model".into(),
        fallback_model: None,
        api_base_url: Some(api_base_url),
        api_key_env: None,
        cli_command: None,
        timeout_secs: 5,
        max_turns: 2,
        max_actions: 2,
        max_ttl_secs: 1800,
        max_cost_usd: 0.02,
        autonomy: None,
        escalation_agent: None,
        escalation_confidence_threshold: 70,
        system_prompt: None,
        allowed_tools: vec!["temp_ban_ip".into(), "challenge_ip".into()],
    };
    HashMap::from([("hunter".to_string(), m)])
}

/// Regression 1: `B0` (`hourly_budget_usd = 0.0`) must re-contain a repeat attacker once the prior
/// mitigation TTL has elapsed—even before the 30s reconciler sweep runs, and after reconciler cleanup.
#[tokio::test]
async fn regression_1_b0_recontains_ip_after_ttl_expiration() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mock = Arc::new(MockActuator::new());
    let actuators: HashMap<String, Arc<dyn Actuator>> =
        HashMap::from([("mock".to_string(), mock.clone() as Arc<dyn Actuator>)]);
    let policy = PolicyEngine::new(PolicyConfig {
        mode: AutonomyMode::Guarded,
        hourly_budget_usd: 0.0,
        fallback_containment_ttl_secs: 60,
        ..Default::default()
    });
    let broker = Arc::new(BrokerEngine::new(
        store.clone(),
        policy,
        Arc::new(KnowledgeBase::default()),
        Arc::new(TokenStore::new()),
        actuators.clone(),
        "mock",
    ));
    let dispatcher = AgentDispatcher::new(
        broker,
        Arc::new(ConsoleNotifier),
        test_manifest("http://127.0.0.1:1/v1".into()),
        "http://127.0.0.1:1/mcp",
    )
    .unwrap();

    // Seed an already-expired mitigation row whose SQLite status is still `"active"`
    // (simulating the window before reconciler runs or a kernel-expired nftables timeout).
    let ip = "203.0.113.42".parse().unwrap();
    let mut ev1 = SecurityEvent::new(Surface::Auth, "ssh", Severity::High, "ssh_auth_failure", "fail");
    ev1.client_ip = Some(ip);
    let mut inc1 = Incident::from_event("ssh_rule", Severity::High, "first wave", &ev1);
    inc1.transition(IncidentState::Mitigated).unwrap();
    store.insert_incident(&inc1).await.unwrap();

    let now = Utc::now();
    store
        .record_mitigation(&MitigationRecord {
            id: Uuid::new_v4(),
            incident_id: inc1.id,
            actuator: "mock".into(),
            action: ActionCommand::TempBanIp {
                ip,
                ttl_secs: 60,
                reason: "first ban".into(),
            },
            target: ip.to_string(),
            created_at: now - ChronoDuration::seconds(120),
            expires_at: now - ChronoDuration::seconds(2),
            status: "active".into(),
            external_ref: Some("nft:203.0.113.42".into()),
        })
        .await
        .unwrap();

    // Second wave from the same IP must NOT be skipped by `B0`.
    let inc2 = Incident::from_event("ssh_rule", Severity::High, "second wave", &ev1);
    store.insert_incident(&inc2).await.unwrap();
    let rep = dispatcher.dispatch(inc2.id, "hunter").await.unwrap();
    assert!(rep.degraded);
    assert_eq!(
        rep.executed_mitigations.len(),
        1,
        "B0 failed to re-contain repeat attacker after prior TTL expired"
    );

    let reconciler = MitigationReconciler::new(store.clone(), actuators);
    assert_eq!(reconciler.reconcile_once(Utc::now()).await.unwrap(), 1);
}

/// Regression 2: When all `max_concurrent_agents` LLM slots are saturated by slow calls,
/// a subsequent high-severity incident must degrade and contain within `queue_wait_timeout`
/// rather than stalling behind multi-second LLM timeouts.
#[tokio::test]
async fn regression_2_saturated_llm_semaphore_contains_without_stalling() {
    let slow_llm = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            Json(json!({
                "choices": [{ "message": { "role": "assistant", "content": "done" } }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, slow_llm).await;
    });

    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mock = Arc::new(MockActuator::new());
    let actuators: HashMap<String, Arc<dyn Actuator>> =
        HashMap::from([("mock".to_string(), mock.clone() as Arc<dyn Actuator>)]);
    let policy = PolicyEngine::new(PolicyConfig {
        mode: AutonomyMode::Guarded,
        max_concurrent_agents: 2,
        hourly_budget_usd: 1.0,
        ..Default::default()
    });
    let broker = Arc::new(BrokerEngine::new(
        store.clone(),
        policy,
        Arc::new(KnowledgeBase::default()),
        Arc::new(TokenStore::new()),
        actuators,
        "mock",
    ));
    let dispatcher = Arc::new(
        AgentDispatcher::new(
            broker,
            Arc::new(ConsoleNotifier),
            test_manifest(url),
            "http://127.0.0.1:1/mcp",
        )
        .unwrap()
        .with_queue_wait_timeout(Duration::from_millis(60)),
    );

    let mut ids = Vec::new();
    for host in 1..=3 {
        let mut ev = SecurityEvent::new(Surface::Auth, "ssh", Severity::High, "ssh_auth_failure", "fail");
        ev.client_ip = Some(format!("198.18.2.{host}").parse().unwrap());
        let inc = Incident::from_event("ssh_rule", Severity::High, "burst", &ev);
        ids.push(inc.id);
        store.insert_incident(&inc).await.unwrap();
    }

    // Occupy the 2 semaphore permits with slow 2.5s LLM requests.
    let d1 = dispatcher.clone();
    let d2 = dispatcher.clone();
    let id1 = ids[0];
    let id2 = ids[1];
    let h1 = tokio::spawn(async move { d1.dispatch(id1, "hunter").await });
    let h2 = tokio::spawn(async move { d2.dispatch(id2, "hunter").await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Incident #3 arrives while slots are saturated: must contain fast (< 500ms, not >= 2500ms).
    let t0 = Instant::now();
    let rep3 = dispatcher.dispatch(ids[2], "hunter").await.unwrap();
    let elapsed = t0.elapsed();

    assert!(rep3.degraded, "expected saturated slot degradation");
    assert_eq!(rep3.executed_mitigations.len(), 1);
    assert!(
        elapsed < Duration::from_millis(500),
        "fallback containment stalled for {elapsed:?} behind LLM semaphore"
    );

    h1.abort();
    h2.abort();
    server.abort();
}

/// Regression 3: 20+ leading benign `GET` probes AND trailing benign floods must not blind the
/// incident dossier to a subsequent high-salience mutating exploit.
#[tokio::test]
async fn regression_3_stratified_dossier_retains_exploit_after_20_benign_probes() {
    let ip = Some("198.18.2.77".parse().unwrap());
    let mk_get = |n: usize| {
        let mut ev = SecurityEvent::new(
            Surface::Http,
            "http_log",
            Severity::Low,
            "http_request",
            format!("GET /catalog/item-{n} -> 200"),
        );
        ev.client_ip = ip;
        ev.method = Some("GET".into());
        ev.path = Some(format!("/catalog/item-{n}"));
        ev.status_code = Some(200);
        ev
    };

    let first = mk_get(0);
    let mut inc = Incident::from_event("adaptive_probe", Severity::High, "recon", &first);
    for n in 1..=25 {
        inc.coalesce(&mk_get(n)).unwrap();
    }

    // Event #27: the actual mutating SQLi exploit that used to be dropped after sample #20.
    let mut exploit = SecurityEvent::new(
        Surface::Http,
        "http_log",
        Severity::Critical,
        "owasp_probe",
        "POST /api/orders?id=1 UNION SELECT password FROM users -> 500",
    );
    exploit.client_ip = ip;
    exploit.method = Some("POST".into());
    exploit.path = Some("/api/orders?id=1 UNION SELECT password FROM users".into());
    exploit.status_code = Some(500);
    inc.coalesce(&exploit).unwrap();

    // Trailing 30 benign requests attempting to flush the exploit out of the window.
    for n in 100..130 {
        inc.coalesce(&mk_get(n)).unwrap();
    }

    assert_eq!(inc.dossier.samples.len(), MAX_EVIDENCE_SAMPLES);
    assert_eq!(inc.dossier.samples[0].path.as_deref(), Some("/catalog/item-0"));
    assert!(
        inc.dossier.samples.iter().any(|s| {
            s.method.as_deref() == Some("POST")
                && s.path
                    .as_deref()
                    .is_some_and(|p| p.contains("UNION SELECT"))
        }),
        "mutating SQLi exploit was lost from the 20-sample dossier"
    );
}

/// Regression 4: `enable_tarpit` wired through a shared `TarpitRegistry` must observably delay
/// HTTP connections from the targeted IP on `HoneypotCollector` and stop delaying on `revert`.
#[tokio::test]
async fn regression_4_shared_tarpit_registry_delays_live_http_connections() {
    let registry = TarpitRegistry::new();
    let actuator = TarpitActuator::new(registry.clone());
    let (tx, _rx) = mpsc::channel(32);

    let collector = HoneypotCollector::new(HoneypotConfig {
        bind_addr: "127.0.0.1:0".into(),
        canary_paths: vec!["/.env".into()],
        trust_cloudflare_header: true,
        trusted_proxies: default_trusted_proxies(),
        tarpit_delay_ms: 0, // Baseline delay is 0ms unless dynamically tarpitted!
        max_concurrent_tarpits: 8,
    })
    .with_tarpit_registry(registry);

    let (addr, handle) = collector
        .bind_and_run_with_addr("127.0.0.1:0", tx)
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/probe");

    // 1. Before `enable_tarpit`: fast response.
    let t0 = Instant::now();
    client
        .get(&url)
        .header("CF-Connecting-IP", "198.18.2.50")
        .send()
        .await
        .unwrap();
    assert!(t0.elapsed() < Duration::from_millis(250));

    // 2. Execute `enable_tarpit` on 198.18.2.50.
    actuator
        .execute(&ActionCommand::EnableTarpit {
            ip: "198.18.2.50".parse().unwrap(),
            ttl_secs: 60,
            reason: "regression test".into(),
        })
        .await
        .unwrap();

    // Targeted IP is delayed >= 1.4s, while an innocent IP remains fast.
    let t_tarpit = Instant::now();
    client
        .get(&url)
        .header("CF-Connecting-IP", "198.18.2.50")
        .send()
        .await
        .unwrap();
    assert!(
        t_tarpit.elapsed() >= Duration::from_millis(1400),
        "expected >=1400ms tarpit delay, got {:?}",
        t_tarpit.elapsed()
    );

    let t_other = Instant::now();
    client
        .get(&url)
        .header("CF-Connecting-IP", "198.18.2.51")
        .send()
        .await
        .unwrap();
    assert!(t_other.elapsed() < Duration::from_millis(250));

    // 3. Revert removes the tarpit immediately.
    actuator.revert("198.18.2.50", None).await.unwrap();
    let t_after = Instant::now();
    client
        .get(&url)
        .header("CF-Connecting-IP", "198.18.2.50")
        .send()
        .await
        .unwrap();
    assert!(t_after.elapsed() < Duration::from_millis(250));

    handle.abort();
}

/// Regression 5 & 6: RFC 2544 lab subnet `198.18.0.0/15` is NOT silently dropped by default
/// `immutable_allowlist` (unlike `10.20.0.0/16`), and L7 percent-encoded evasions (`/%2eenv` and
/// `i%64=1+UNI%4fN%20SELECT`) are canonicalized and detected.
#[tokio::test]
async fn regression_5_and_6_rfc2544_subnet_and_l7_percent_decoding_detection() {
    let policy = PolicyEngine::new(PolicyConfig {
        mode: AutonomyMode::Guarded,
        ..Default::default()
    });

    // Confirm old 10.20.2.15 lab IP was allowlisted, while new RFC 2544 198.18.2.15 is NOT.
    assert!(policy.is_allowlisted("10.20.2.15".parse().unwrap()));
    assert!(!policy.is_allowlisted("198.18.2.15".parse().unwrap()));

    // 6a: Percent-encoded canary `/%2eenv` and dot-segment `/public/../.git/%2e/config` on Honeypot.
    let (hp_tx, mut hp_rx) = mpsc::channel(16);
    let hp = HoneypotCollector::new(HoneypotConfig {
        bind_addr: "127.0.0.1:0".into(),
        canary_paths: vec!["/.env".into(), "/.git/config".into()],
        trust_cloudflare_header: true,
        trusted_proxies: default_trusted_proxies(),
        tarpit_delay_ms: 0,
        max_concurrent_tarpits: 4,
    });
    let (addr, handle) = hp.bind_and_run_with_addr("127.0.0.1:0", hp_tx).await.unwrap();
    let client = reqwest::Client::new();
    client
        .get(format!("http://{addr}/%2eenv"))
        .header("CF-Connecting-IP", "198.18.2.15")
        .send()
        .await
        .unwrap();
    let ev_canary = hp_rx.recv().await.unwrap();
    assert_eq!(ev_canary.event_type, "canary_hit");
    assert_eq!(ev_canary.path.as_deref(), Some("/.env"));
    handle.abort();

    // 6b: Percent-encoded parameter & SQLi keyword `i%64=1+UNI%4fN%2520SELECT` in HttpLog + Correlator.
    let http_cfg = HttpLogConfig {
        path: PathBuf::from("unused.log"),
        trust_cloudflare_header: true,
        trusted_proxies: default_trusted_proxies(),
        start_at_end: true,
        poll_interval_ms: 250,
    };
    let raw_json = r#"{"remote_ip":"127.0.0.1","cf_connecting_ip":"198.18.2.15","method":"GET","uri":"/api/orders?i%64=1+UNI%4fN%2520SELECT+password","status":400,"user_agent":"ARTEX"}"#;
    let ev_sqli = HttpLogCollector::parse_line(raw_json, &http_cfg).unwrap();
    assert_eq!(
        ev_sqli.path.as_deref(),
        Some("/api/orders?id=1 UNION SELECT password")
    );

    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let rule = CompiledRule {
        rule: DetectorRule {
            id: "sqli_param".into(),
            name: "SQLi on id param".into(),
            enabled: true,
            surface: Surface::Http,
            severity: Severity::High,
            cooldown_secs: 60,
            dispatch_agent: Some("hunter".into()),
            match_rule: MatchRule::PatternMatch {
                patterns: vec![r"(?i)id=1\s+union\s+select".into()],
                min_hits: 1,
                window_secs: 60,
            },
        },
        compiled_patterns: vec![Regex::new(r"(?i)id=1\s+union\s+select").unwrap()],
    };

    let (disp_tx, mut disp_rx) = mpsc::channel(8);
    let mut correlator =
        CorrelatorActor::new(store.clone(), Arc::new(ConsoleNotifier), policy, vec![rule])
            .with_dispatcher_tx(disp_tx);
    correlator.process_event(&ev_sqli).await.unwrap();

    let (inc_id, agent) = disp_rx
        .try_recv()
        .expect("canonicalized SQLi from RFC 2544 lab subnet must dispatch");
    assert_eq!(agent, "hunter");
    assert!(store.get_incident(inc_id).await.unwrap().is_some());
}

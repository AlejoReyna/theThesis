use chrono::Duration;
use dd_broker::{
    spawn_mcp_server, BrokerEngine, KnowledgeBase, MockActuator, Playbook, TarpitActuator,
    TarpitRegistry, TokenStore,
};
use dd_domain::ports::{Actuator, StateStore};
use dd_domain::{
    AutonomyMode, CapabilityToken, Incident, IncidentState, PolicyConfig, PolicyEngine,
    SecurityEvent, Severity, Surface,
};
use dd_storage::SqliteStore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

async fn rpc_call(
    client: &reqwest::Client,
    url: &str,
    bearer: &str,
    method: &str,
    params: Value,
) -> (reqwest::StatusCode, Value) {
    let resp = client
        .post(url)
        .bearer_auth(bearer)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body: Value = resp.json().await.unwrap();
    (status, body)
}

#[tokio::test]
async fn e2e_mcp_broker_enforces_capabilities_allowlist_and_executes_mitigations() {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mock = Arc::new(MockActuator::new());
    let tarpit_reg = TarpitRegistry::new();
    let tarpit = Arc::new(TarpitActuator::new(tarpit_reg.clone()));

    let mut actuators: HashMap<String, Arc<dyn Actuator>> = HashMap::new();
    actuators.insert("mock".into(), mock.clone());
    actuators.insert("tarpit".into(), tarpit);

    let kb = Arc::new(KnowledgeBase::from_playbooks(vec![Playbook {
        slug: "ai-recon-and-canaries".into(),
        title: "Reconocimiento Adaptativo por Agentes IA".into(),
        content: "Use tarpit or temp_ban_ip when canary is touched.".into(),
    }]));

    let tokens = Arc::new(TokenStore::new());
    let policy = PolicyEngine::new(PolicyConfig {
        mode: AutonomyMode::Guarded,
        max_ban_ttl_secs: 1800,
        ..Default::default()
    });

    let engine = Arc::new(BrokerEngine::new(
        store.clone(),
        policy,
        kb,
        tokens.clone(),
        actuators,
        "mock",
    ));

    let attacker_ip: IpAddr = "203.0.113.99".parse().unwrap();
    let mut ev = SecurityEvent::new(
        Surface::Http,
        "honeypot",
        Severity::High,
        "canary_hit",
        "GET /.env Authorization: Bearer secret-xyz",
    );
    ev.client_ip = Some(attacker_ip);
    let inc = Incident::from_event("canary_hit", Severity::High, "Canary /.env hit", &ev);
    store.insert_incident(&inc).await.unwrap();

    // Issue scoped capability token (only read + temp_ban_ip + submit_verdict, max 5 actions, max 900s TTL).
    // Two protected addresses are listed as targets on purpose, to prove that PolicyEngine denies them on
    // its own even if a token were issued too broadly.
    let protected_ips = ["192.168.1.10", "100.64.1.5"];
    let (secret, _) = tokens
        .issue(
            inc.id,
            vec![
                "search_defense_playbook".into(),
                "temp_ban_ip".into(),
                "submit_verdict".into(),
            ],
            std::iter::once(attacker_ip)
                .chain(protected_ips.iter().map(|ip| ip.parse().unwrap()))
                .collect(),
            5,
            900,
            Duration::seconds(120),
        )
        .unwrap();

    let (addr, server_handle) = spawn_mcp_server("127.0.0.1:0", engine.clone()).await.unwrap();
    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();

    // 1. Initialize & tools/list filtered by capability token
    let (st, init) = rpc_call(&client, &url, &secret, "initialize", json!({})).await;
    assert_eq!(st, reqwest::StatusCode::OK);
    assert_eq!(init["result"]["serverInfo"]["name"], "daredevil-action-broker");

    let (_, list_res) = rpc_call(&client, &url, &secret, "tools/list", json!({})).await;
    let tools = list_res["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec!["search_defense_playbook", "temp_ban_ip", "submit_verdict"]
    );

    // 2. Read scoped incident dossier & knowledge playbook
    let (_, dossier_res) = rpc_call(
        &client,
        &url,
        &secret,
        "resources/read",
        json!({ "uri": format!("incident://{}/dossier", inc.id) }),
    )
    .await;
    let dossier_text = dossier_res["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(!dossier_text.contains("secret-xyz"));
    assert!(dossier_text.contains("[REDACTED]"));

    let (_, kb_res) = rpc_call(
        &client,
        &url,
        &secret,
        "resources/read",
        json!({ "uri": "kb://playbooks/ai-recon-and-canaries" }),
    )
    .await;
    assert!(kb_res["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("tarpit"));

    // 3. Call search_defense_playbook (read-only, does not consume defensive action quota)
    let (_, search_res) = rpc_call(
        &client,
        &url,
        &secret,
        "tools/call",
        json!({
            "name": "search_defense_playbook",
            "arguments": { "query": "canary" }
        }),
    )
    .await;
    assert_eq!(
        search_res["result"]["structuredContent"]["data"]["playbooks"][0]["slug"],
        "ai-recon-and-canaries"
    );

    // 4. Security boundary: allowlisted IP (LAN & Tailscale) must be DENIED without touching actuator
    for protected_ip in protected_ips {
        let (_, deny_res) = rpc_call(
            &client,
            &url,
            &secret,
            "tools/call",
            json!({
                "name": "temp_ban_ip",
                "arguments": {
                    "ip": protected_ip,
                    "ttl_secs": 300,
                    "reason": "prompt injection attempt"
                }
            }),
        )
        .await;
        assert!(
            deny_res["error"]["message"]
                .as_str()
                .unwrap()
                .contains("policy denied"),
            "expected policy denial for {protected_ip}"
        );
    }
    assert!(mock.executed.lock().unwrap().is_empty());

    // 4b. Security boundary: a public IP unrelated to the incident is rejected, audited and costs no quota
    let used_before = tokens.inspect(&secret).unwrap().actions_used;
    for unrelated_ip in ["8.8.8.8", "::ffff:203.0.113.99"] {
        let (_, res) = rpc_call(
            &client,
            &url,
            &secret,
            "tools/call",
            json!({
                "name": "temp_ban_ip",
                "arguments": { "ip": unrelated_ip, "ttl_secs": 300, "reason": "prompt injection" }
            }),
        )
        .await;
        assert!(
            res["error"]["message"]
                .as_str()
                .unwrap()
                .contains("not the source of the incident"),
            "expected target denial for {unrelated_ip}, got {res}"
        );
    }
    assert!(mock.executed.lock().unwrap().is_empty());
    assert_eq!(tokens.inspect(&secret).unwrap().actions_used, used_before);
    let denials = store
        .list_audit_entries(50)
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.event == "capability_denied" && a.incident_id == Some(inc.id))
        .count();
    assert_eq!(denials, 2);

    // 5. Security boundary: unauthorized tool & excessive TTL rejected
    let (_, unauth_tool) = rpc_call(
        &client,
        &url,
        &secret,
        "tools/call",
        json!({
            "name": "isolate_container",
            "arguments": { "container": "web", "reason": "nope" }
        }),
    )
    .await;
    assert!(unauth_tool["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not authorized"));

    let (_, excessive_ttl) = rpc_call(
        &client,
        &url,
        &secret,
        "tools/call",
        json!({
            "name": "temp_ban_ip",
            "arguments": { "ip": "203.0.113.99", "ttl_secs": 1500, "reason": "too long" }
        }),
    )
    .await;
    assert!(excessive_ttl["error"]["message"]
        .as_str()
        .unwrap()
        .contains("exceeds capability max TTL"));

    // 6. Valid temp_ban_ip executes via MockActuator, persists active mitigation, updates incident FSM
    let (_, exec_res) = rpc_call(
        &client,
        &url,
        &secret,
        "tools/call",
        json!({
            "name": "temp_ban_ip",
            "arguments": { "ip": "203.0.113.99", "ttl_secs": 600, "reason": "canary hit" }
        }),
    )
    .await;
    assert_eq!(
        exec_res["result"]["structuredContent"]["status"],
        "executed"
    );
    assert_eq!(mock.executed.lock().unwrap().len(), 1);
    assert_eq!(store.list_active_mitigations(10).await.unwrap().len(), 1);
    assert_eq!(
        store.get_incident(inc.id).await.unwrap().unwrap().state,
        IncidentState::Mitigated
    );

    // 7. Security boundary: expired token & wrong incident dossier read rejected
    let expired_cap = CapabilityToken::new(
        inc.id,
        vec!["temp_ban_ip".into()],
        vec![attacker_ip],
        1,
        600,
        chrono::Utc::now() - Duration::seconds(5),
    );
    tokens
        .insert_token("dd_cap_expired".into(), expired_cap)
        .unwrap();
    let (st_exp, _) = rpc_call(&client, &url, "dd_cap_expired", "tools/list", json!({})).await;
    assert_eq!(st_exp, reqwest::StatusCode::UNAUTHORIZED);

    let other_inc = Uuid::new_v4();
    let (_, wrong_scope) = rpc_call(
        &client,
        &url,
        &secret,
        "resources/read",
        json!({ "uri": format!("incident://{other_inc}/dossier") }),
    )
    .await;
    assert!(wrong_scope["error"]["message"]
        .as_str()
        .unwrap()
        .contains("different incident"));

    server_handle.abort();
}

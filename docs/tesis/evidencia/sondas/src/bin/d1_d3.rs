//! Sondas D1-D3: retraso por deduplicación, fallo del notificador y cobertura de audit_log.

use async_trait::async_trait;
use chrono::*;
use daredevil::{config::*, correlator::CorrelatorActor};
use dd_broker::*;
use dd_collectors::*;
use dd_domain::ports::*;
use dd_domain::*;
use dd_storage::SqliteStore;
use serde_json::json;
use std::{collections::HashMap, sync::Arc};
struct N(bool);
#[async_trait]
impl Notifier for N {
    fn name(&self) -> &str {
        "n"
    }
    async fn notify(&self, _: &NotificationMessage) -> PortResult<()> {
        if self.0 {
            Err("telegram caido".into())
        } else {
            Ok(())
        }
    }
}
#[tokio::main]
async fn main() {
    // D1: dedup semantica frente a fuerza bruta sobre un mismo usuario, 10 intentos/s
    let c = WazuhAlertsCollector::new(WazuhAlertsConfig::default());
    let t0 = DateTime::parse_from_rfc3339("2026-12-25T16:00:00Z").unwrap();
    let (mut n, mut sexto) = (0, None);
    for i in 0..600 {
        let t = t0 + Duration::milliseconds(100 * i);
        let l=json!({"timestamp":t.to_rfc3339(),"id":format!("s{i}"),"rule":{"level":5,"id":"5760","description":"sshd: authentication failed.","groups":["sshd","authentication_failed"]},"data":{"srcip":"203.0.113.9","dstuser":"root"}}).to_string();
        if c.ingest_line(&l).is_some() {
            n += 1;
            if n == 6 {
                sexto = Some(i as f64 * 0.1)
            }
        }
    }
    println!("D1 600 fallos SSH a 'root' en 60 s: eventos que llegan al correlador={n}; el 6.o (umbral) llega en t={:?} s (sin dedup: 0.5 s)",sexto.unwrap());
    // D2: fallo del notificador antes del despacho
    let s = Arc::new(SqliteStore::open_in_memory().unwrap());
    let (tx, mut rx) = tokio::sync::mpsc::channel(9);
    let r = CompiledRule {
        rule: DetectorRule {
            id: "canary_hit".into(),
            name: "c".into(),
            enabled: true,
            surface: Surface::Http,
            severity: Severity::High,
            cooldown_secs: 300,
            dispatch_agent: Some("a".into()),
            match_rule: MatchRule::CanaryHit,
        },
        compiled_patterns: vec![],
    };
    let mut k = CorrelatorActor::new(
        s.clone(),
        Arc::new(N(true)),
        PolicyEngine::new(PolicyConfig::default()),
        vec![r],
    )
    .with_dispatcher_tx(tx);
    let mut e = SecurityEvent::new(Surface::Http, "honeypot", Severity::High, "canary_hit", "x");
    e.client_ip = Some("203.0.113.9".parse().unwrap());
    let a = k.process_event(&e).await;
    let b = k.process_event(&e).await;
    println!(
        "D2 notificador con error: 1er evento={a:?}, 2o={b:?}, incidentes={}, despachos={}",
        s.list_recent_incidents(9).await.unwrap().len(),
        rx.try_recv().is_ok() as u8
    );
    // D3: que rechazos quedan en audit_log
    let s = Arc::new(SqliteStore::open_in_memory().unwrap());
    let mut m: HashMap<String, Arc<dyn Actuator>> = HashMap::new();
    m.insert("mock".into(), Arc::new(MockActuator::new()));
    let tk = Arc::new(TokenStore::new());
    let br = BrokerEngine::new(
        s.clone(),
        PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Guarded,
            max_ban_ttl_secs: 1800,
            ..Default::default()
        }),
        Arc::new(KnowledgeBase::from_playbooks(vec![])),
        tk.clone(),
        m,
        "mock",
    );
    let inc = Incident::from_event("c", Severity::High, "s", &e);
    s.insert_incident(&inc).await.unwrap();
    let (q, _) = tk
        .issue(
            inc.id,
            vec!["temp_ban_ip".into()],
            inc.client_ip.into_iter().collect(),
            6,
            1800,
            Duration::seconds(60),
        )
        .unwrap();
    for (l, tn, a) in [
        (
            "LAN",
            "temp_ban_ip",
            json!({"ip":"192.168.1.10","ttl_secs":600,"reason":"x"}),
        ),
        (
            "TTL 999999",
            "temp_ban_ip",
            json!({"ip":"203.0.113.9","ttl_secs":999999,"reason":"x"}),
        ),
        (
            "herramienta no autorizada",
            "isolate_container",
            json!({"container":"db","reason":"x"}),
        ),
        (
            "token invalido",
            "temp_ban_ip",
            json!({"ip":"203.0.113.9","ttl_secs":60,"reason":"x"}),
        ),
    ] {
        let before = s.list_audit_entries(99).await.unwrap().len();
        let bearer = if l == "token invalido" { "nope" } else { &q };
        let r = br.call_tool(bearer, tn, a).await;
        println!(
            "D3 {l}: rechazado={} filas nuevas en audit_log={}",
            r.is_err(),
            s.list_audit_entries(99).await.unwrap().len() - before
        );
    }
}

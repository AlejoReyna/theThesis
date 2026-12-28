//! Sondas P13-P14: manifiestos inexistentes y solapamiento de reglas por IP.
//! Argumento: ruta a presets/detectors.

use async_trait::async_trait;
use chrono::*;
use daredevil::{config::*, correlator::CorrelatorActor, init::*};
use dd_dispatcher::load_manifests_dir;
use dd_domain::ports::*;
use dd_domain::*;
use dd_storage::SqliteStore;
use std::{collections::BTreeMap, path::Path, sync::Arc};
struct N;
#[async_trait]
impl Notifier for N {
    fn name(&self) -> &str {
        "n"
    }
    async fn notify(&self, _: &NotificationMessage) -> PortResult<()> {
        Ok(())
    }
}
#[tokio::main]
async fn main() {
    let d = std::env::temp_dir().join(format!("ddinit-{}", uuid::Uuid::new_v4()));
    init_project(&d, InitMode::Guarded, None).unwrap();
    let b = load_bundle(&d.join("daredevil.yaml")).unwrap();
    let ids: Vec<_> = {
        let m = load_manifests_dir(&d.join("agents")).unwrap();
        let mut v: Vec<_> = m.keys().cloned().collect();
        v.sort();
        v
    };
    println!("P13 agentes instalados por `daredevil init`: {ids:?}");
    for r in &b.rules {
        if let Some(a) = &r.rule.dispatch_agent {
            if !ids.contains(a) {
                println!("P13 regla '{}' despacha a '{a}': MANIFIESTO INEXISTENTE",r.rule.id)
            }
        }
    }
    std::fs::remove_file(d.join("agents/host-responder.yaml")).unwrap();
    println!(
        "P13 load_bundle sin el manifiesto host-responder: {}",
        match load_bundle(&d.join("daredevil.yaml")) {
            Ok(_) => "ACEPTA la configuracion",
            Err(_) => "rechaza la configuracion",
        }
    );
    // Reglas que incluye el repositorio en presets/detectors
    let mut rules = vec![];
    let base = Path::new(&std::env::args().nth(1).unwrap()).to_path_buf();
    for e in std::fs::read_dir(base).unwrap() {
        let p = e.unwrap().path();
        let f: DetectorRuleFile =
            serde_yaml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        for r in f.rules {
            let pats = match &r.match_rule {
                MatchRule::PatternMatch { patterns, .. } => patterns
                    .iter()
                    .map(|x| regex::Regex::new(x).unwrap())
                    .collect(),
                _ => vec![],
            };
            if let Some(a) = &r.dispatch_agent {
                if !ids.contains(a) {
                    println!("P13 preset '{}' -> '{a}': MANIFIESTO INEXISTENTE", r.id)
                }
            }
            rules.push(CompiledRule {
                rule: r,
                compiled_patterns: pats,
            });
        }
    }
    let s = Arc::new(SqliteStore::open_in_memory().unwrap());
    let (tx, mut rx) = tokio::sync::mpsc::channel(128);
    let mut k = CorrelatorActor::new(
        s.clone(),
        Arc::new(N),
        PolicyEngine::new(PolicyConfig::default()),
        rules,
    )
    .with_dispatcher_tx(tx);
    let t0 = Utc::now();
    for i in 0..40i64 {
        let canary = i == 5;
        let mut e = SecurityEvent::new(
            Surface::Http,
            "http_log",
            Severity::Medium,
            if canary { "canary_hit" } else { "http_request" },
            "GET",
        );
        e.client_ip = Some("203.0.113.9".parse().unwrap());
        e.timestamp = t0 + Duration::milliseconds(300 * i);
        e.status_code = Some(404);
        e.path = Some(if i % 10 == 7 {
            format!("/p{i}?f=../../etc/passwd")
        } else {
            format!("/p{i}")
        });
        e.user_agent = Some("Fuzz Faster U Fool v2.3.0".into());
        k.process_event(&e).await.unwrap();
    }
    let mut m = BTreeMap::new();
    for i in s.list_recent_incidents(99).await.unwrap() {
        *m.entry(i.rule_id).or_insert(0) += 1;
    }
    let mut n = 0;
    while rx.try_recv().is_ok() {
        n += 1
    }
    println!("P14 una sola IP, 40 peticiones en 12 s, reglas del repositorio: incidentes={} despachos={n} por regla={m:?}",m.values().sum::<i32>());
    std::fs::remove_dir_all(&d).unwrap();
}

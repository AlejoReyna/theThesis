#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use daredevil::bench::{run_benchmark, BenchConfig};
use daredevil::config::{load_bundle, LoadedBundle};
use daredevil::correlator::CorrelatorActor;
use daredevil::init::{init_project, InitMode};
use daredevil::simulate::{run_simulation, SimulationScenario};
use dd_broker::{
    spawn_mcp_server, BrokerEngine, CloudflareActuator, CloudflareConfig, KnowledgeBase,
    MitigationReconciler, MockActuator, TarpitActuator, TarpitRegistry, TokenStore,
    UnixSocketActuator,
};
use dd_collectors::{
    DockerEventsCollector, FimCollector, HoneypotCollector, HttpLogCollector, SshLogCollector,
    WazuhAlertsCollector,
};
use dd_dispatcher::{load_manifests_dir, AgentDispatcher};
use dd_domain::ports::{Actuator, Collector, Notifier, StateStore};
use dd_domain::{IncidentState, PolicyEngine};
use dd_notifiers::{
    CompositeNotifier, ConsoleNotifier, TelegramCallbackAction, TelegramConfig, TelegramNotifier,
};
use dd_storage::SqliteStore;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "daredevil", version, about = "24/7 AI-aware security sentinel & agent dispatcher")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the 24/7 sentinel daemon
    Run {
        #[arg(short, long, default_value = "presets/daredevil.example.yaml")]
        config: PathBuf,
    },
    /// Validate daredevil, policy, detector, knowledge, and agent manifests
    Validate {
        #[arg(short, long, default_value = "presets/daredevil.example.yaml")]
        config: PathBuf,
    },
    /// Show recent incidents, active mitigations, IP reputation, and audit trail
    Status {
        #[arg(short, long, default_value = "presets/daredevil.example.yaml")]
        config: PathBuf,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Run adversarial simulation suite (canary-recon, prompt-injection, agent-storm)
    Simulate {
        #[arg(short, long, value_enum, default_value_t = SimulationScenario::All)]
        scenario: SimulationScenario,
    },
    /// Scaffold a standalone Daredevil configuration directory
    Init {
        #[arg(short, long, default_value = "./daredevil-config")]
        output_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = InitMode::Observe)]
        mode: InitMode,
        #[arg(long)]
        cloudflare_zone: Option<String>,
    },
    /// Run 2-arm N-repetition benchmark (Wazuh-solo vs Daredevil+Wazuh) and export CSV
    Bench {
        #[arg(short = 'n', long, default_value_t = 30)]
        repetitions: usize,
        #[arg(short, long, default_value = "benchmark_results.csv")]
        output_csv: PathBuf,
        #[arg(long)]
        summary_json: Option<PathBuf>,
        #[arg(long)]
        llm_base_url: Option<String>,
        #[arg(long, default_value = "qwen2.5:7b-instruct")]
        llm_model: String,
        #[arg(long)]
        llm_api_key_env: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Validate { config } => cmd_validate(&config),
        Commands::Status { config, limit } => cmd_status(&config, limit).await,
        Commands::Run { config } => cmd_run(&config).await,
        Commands::Simulate { scenario } => run_simulation(scenario)
            .await
            .map_err(anyhow::Error::msg),
        Commands::Init {
            output_dir,
            mode,
            cloudflare_zone,
        } => {
            init_project(&output_dir, mode, cloudflare_zone.as_deref())?;
            println!(
                "Initialized Daredevil workspace at '{}'. Next: daredevil validate --config {}/daredevil.yaml",
                output_dir.display(),
                output_dir.display()
            );
            Ok(())
        }
        Commands::Bench {
            repetitions,
            output_csv,
            summary_json,
            llm_base_url,
            llm_model,
            llm_api_key_env,
        } => {
            run_benchmark(BenchConfig {
                repetitions,
                output_csv,
                summary_json,
                llm_base_url,
                llm_model,
                llm_api_key_env,
            })
            .await
            .map_err(anyhow::Error::msg)?;
            Ok(())
        }
    }
}

fn cmd_validate(config_path: &Path) -> Result<()> {
    let bundle = load_bundle(config_path)?;
    println!(
        "OK: config='{}', mode={:?}, allowlist_entries={}, enabled_rules={}, knowledge_playbooks={}, agents={}",
        config_path.display(),
        bundle.policy.mode,
        bundle.policy.immutable_allowlist.len(),
        bundle.rules.len(),
        bundle.knowledge_count,
        bundle.agents_count
    );
    Ok(())
}

async fn cmd_status(config_path: &Path, limit: usize) -> Result<()> {
    let bundle = load_bundle(config_path)?;
    let store = SqliteStore::open(&bundle.config.storage.sqlite_path)
        .map_err(anyhow::Error::msg)
        .context("open sqlite store")?;

    let incidents = store
        .list_recent_incidents(limit)
        .await
        .map_err(anyhow::Error::msg)?;
    let mitigations = store
        .list_active_mitigations(limit)
        .await
        .map_err(anyhow::Error::msg)?;
    let top_ips = store
        .list_top_ips(limit)
        .await
        .map_err(anyhow::Error::msg)?;
    let audits = store
        .list_audit_entries(limit)
        .await
        .map_err(anyhow::Error::msg)?;

    println!("=== Daredevil Status ({:?} mode) ===", bundle.policy.mode);
    println!("Recent incidents ({}):", incidents.len());
    for inc in incidents {
        println!(
            "  - [{}] {} | rule={} ip={} events={} state={}",
            inc.severity,
            inc.id,
            inc.rule_id,
            inc.client_ip
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".into()),
            inc.event_count,
            inc.state
        );
    }

    println!("\nActive mitigations ({}):", mitigations.len());
    for m in mitigations {
        println!(
            "  - {} | actuator={} target={} expires_at={} ref={:?}",
            m.id, m.actuator, m.target, m.expires_at.to_rfc3339(), m.external_ref
        );
    }

    println!("\nTop flagged IPs ({}):", top_ips.len());
    for rep in top_ips {
        println!(
            "  - {} | score={} incidents={} canary_hits={} note={}",
            rep.ip, rep.score, rep.incident_count, rep.canary_hits, rep.notes
        );
    }

    println!("\nRecent audit entries ({}):", audits.len());
    for a in audits {
        println!(
            "  - {} | actor={} event={} incident={:?}",
            a.timestamp.to_rfc3339(),
            a.actor,
            a.event,
            a.incident_id
        );
    }
    Ok(())
}

async fn cmd_run(config_path: &Path) -> Result<()> {
    let bundle = load_bundle(config_path)?;
    let store = Arc::new(
        SqliteStore::open(&bundle.config.storage.sqlite_path)
            .map_err(anyhow::Error::msg)
            .context("open sqlite store")?,
    );
    let (notifier, telegram_poller) = build_notifier(&bundle);
    let policy = PolicyEngine::new(bundle.policy.clone());

    let (tx, rx) = mpsc::channel(1024);
    let mut correlator =
        CorrelatorActor::new(store.clone(), notifier.clone(), policy.clone(), bundle.rules.clone());
    let tarpit_registry = TarpitRegistry::new();

    let mut background_handles = Vec::new();

    if bundle.config.broker.enabled {
        let kb = Arc::new(
            KnowledgeBase::load_dir(&bundle.config.knowledge_dir)
                .map_err(anyhow::Error::msg)
                .context("load knowledge base")?,
        );
        let manifests = load_manifests_dir(&bundle.config.agents_dir)
            .map_err(anyhow::Error::msg)
            .context("load agent manifests")?;
        let tokens = Arc::new(TokenStore::new());
        let actuators = build_actuators(&bundle, tarpit_registry.clone());
        let default_edge = if actuators.contains_key(&bundle.config.actuators.default_edge) {
            bundle.config.actuators.default_edge.clone()
        } else {
            warn!(
                requested = %bundle.config.actuators.default_edge,
                "requested edge actuator unavailable, falling back to 'mock'"
            );
            "mock".to_string()
        };

        let engine = Arc::new(BrokerEngine::new(
            store.clone(),
            policy,
            kb,
            tokens,
            actuators.clone(),
            default_edge,
        ));

        let (mcp_addr, mcp_handle) =
            spawn_mcp_server(&bundle.config.broker.bind_addr, engine.clone())
                .await
                .map_err(anyhow::Error::msg)?;
        info!(bind_addr = %mcp_addr, "MCP Action Broker listening");
        background_handles.push(mcp_handle);

        let mcp_url = format!("http://{mcp_addr}/mcp");
        let dispatcher = Arc::new(
            AgentDispatcher::new(engine.clone(), notifier.clone(), manifests, mcp_url)
                .map_err(anyhow::Error::msg)?,
        );
        let (disp_tx, disp_rx) = mpsc::channel(128);
        correlator = correlator.with_dispatcher_tx(disp_tx);
        background_handles.push(tokio::spawn(dispatcher.run_loop(disp_rx)));

        let reconciler = MitigationReconciler::new(store.clone(), actuators);
        background_handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            loop {
                ticker.tick().await;
                if let Err(e) = reconciler.reconcile_once(Utc::now()).await {
                    warn!(error = %e, "mitigation reconciler iteration failed");
                }
            }
        }));

        if let Some(tg) = telegram_poller {
            let eng = engine.clone();
            let st = store.clone();
            background_handles.push(tokio::spawn(async move {
                let mut offset = None;
                loop {
                    match tg.poll_callbacks_once(offset).await {
                        Ok((next_off, actions)) => {
                            offset = next_off;
                            for (cq_id, action) in actions {
                                let reply = match action {
                                    TelegramCallbackAction::RevertMitigation(mit_id) => {
                                        match eng.revert_mitigation(mit_id, "telegram_owner").await {
                                            Ok(_) => format!("Mitigación {mit_id} revertida."),
                                            Err(e) => format!("Error al revertir: {e}"),
                                        }
                                    }
                                    TelegramCallbackAction::ApproveIncident(inc_id) => {
                                        match st
                                            .transition_incident(inc_id, IncidentState::Closed)
                                            .await
                                        {
                                            Ok(Some(inc)) if inc.state == IncidentState::Closed => {
                                                format!("Incidente {inc_id} aprobado/cerrado.")
                                            }
                                            Ok(Some(inc)) => format!(
                                                "Incidente {inc_id} sin cambios: ya estaba en estado {}.",
                                                inc.state
                                            ),
                                            Ok(None) => "Incidente no encontrado.".into(),
                                            Err(e) => format!("Error al cerrar el incidente: {e}"),
                                        }
                                    }
                                    TelegramCallbackAction::ShowDossier(inc_id) => {
                                        match st.get_incident(inc_id).await {
                                            Ok(Some(inc)) => format!(
                                                "Incidente {}: {} eventos, estado {}",
                                                inc.id, inc.event_count, inc.state
                                            ),
                                            _ => "Incidente no encontrado.".into(),
                                        }
                                    }
                                };
                                let _ = tg.answer_callback_query(&cq_id, &reply).await;
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "telegram callback poll error");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }));
        }
    }

    let correlator_handle = tokio::spawn(correlator.run(rx));

    if let Some(hp) = bundle.config.collectors.honeypot {
        if hp.enabled {
            let collector = HoneypotCollector::new(hp.config).with_tarpit_registry(tarpit_registry);
            let tx_c = tx.clone();
            background_handles.push(tokio::spawn(async move {
                if let Err(e) = collector.run(tx_c).await {
                    error!(collector = collector.name(), error = %e, "collector stopped");
                }
            }));
        }
    }

    if let Some(http) = bundle.config.collectors.http_log {
        if http.enabled {
            let collector = HttpLogCollector::new(http.config);
            let tx_c = tx.clone();
            background_handles.push(tokio::spawn(async move {
                if let Err(e) = collector.run(tx_c).await {
                    error!(collector = collector.name(), error = %e, "collector stopped");
                }
            }));
        }
    }

    if let Some(ssh) = bundle.config.collectors.ssh_log {
        if ssh.enabled {
            let collector = SshLogCollector::new(ssh.config);
            let tx_c = tx.clone();
            background_handles.push(tokio::spawn(async move {
                if let Err(e) = collector.run(tx_c).await {
                    error!(collector = collector.name(), error = %e, "collector stopped");
                }
            }));
        }
    }

    if let Some(fim) = bundle.config.collectors.fim {
        if fim.enabled {
            let collector = FimCollector::new(fim.config);
            let tx_c = tx.clone();
            background_handles.push(tokio::spawn(async move {
                if let Err(e) = collector.run(tx_c).await {
                    error!(collector = collector.name(), error = %e, "collector stopped");
                }
            }));
        }
    }

    if let Some(docker_ev) = bundle.config.collectors.docker_events {
        if docker_ev.enabled {
            let collector = DockerEventsCollector::new(docker_ev.config);
            let tx_c = tx.clone();
            background_handles.push(tokio::spawn(async move {
                if let Err(e) = collector.run(tx_c).await {
                    error!(collector = collector.name(), error = %e, "collector stopped");
                }
            }));
        }
    }

    if let Some(wazuh) = bundle.config.collectors.wazuh_alerts {
        if wazuh.enabled {
            let collector = WazuhAlertsCollector::new(wazuh.config);
            let tx_c = tx.clone();
            background_handles.push(tokio::spawn(async move {
                if let Err(e) = collector.run(tx_c).await {
                    error!(collector = collector.name(), error = %e, "collector stopped");
                }
            }));
        }
    }

    drop(tx);
    info!(
        mode = ?bundle.policy.mode,
        rules = bundle.rules.len(),
        knowledge_playbooks = bundle.knowledge_count,
        agents = bundle.agents_count,
        broker_enabled = bundle.config.broker.enabled,
        "Daredevil sentinel running. Press Ctrl+C to stop."
    );

    tokio::signal::ctrl_c()
        .await
        .context("listen for ctrl_c")?;
    info!("shutdown signal received, stopping collectors, dispatcher and broker");

    for handle in background_handles {
        handle.abort();
    }
    let _ = correlator_handle.await;
    Ok(())
}

fn build_actuators(
    bundle: &LoadedBundle,
    tarpit_registry: TarpitRegistry,
) -> HashMap<String, Arc<dyn Actuator>> {
    let mut map: HashMap<String, Arc<dyn Actuator>> = HashMap::new();
    map.insert("mock".to_string(), Arc::new(MockActuator::new()));
    map.insert(
        "tarpit".to_string(),
        Arc::new(TarpitActuator::new(tarpit_registry)),
    );

    if let Some(cf) = &bundle.config.actuators.cloudflare {
        if cf.enabled {
            match CloudflareConfig::from_env(&cf.api_token_env, &cf.zone_id)
                .and_then(CloudflareActuator::new)
            {
                Ok(act) => {
                    map.insert("cloudflare".to_string(), Arc::new(act));
                }
                Err(e) => {
                    warn!(error = %e, "cloudflare actuator disabled because config failed");
                }
            }
        }
    }

    if let Some(ad) = &bundle.config.actuators.actuatord {
        if ad.enabled {
            match std::env::var(&ad.secret_env) {
                Ok(secret) => {
                    map.insert(
                        "nftables".to_string(),
                        Arc::new(UnixSocketActuator::new("nftables", &ad.socket_path, secret.clone())),
                    );
                    map.insert(
                        "docker".to_string(),
                        Arc::new(UnixSocketActuator::new("docker", &ad.socket_path, secret)),
                    );
                }
                Err(_) => {
                    warn!(
                        env = %ad.secret_env,
                        "actuatord client disabled because IPC secret env var is missing"
                    );
                }
            }
        }
    }
    map
}

fn build_notifier(bundle: &LoadedBundle) -> (Arc<dyn Notifier>, Option<Arc<TelegramNotifier>>) {
    let mut list: Vec<Arc<dyn Notifier>> = Vec::new();
    let mut tg_poller = None;
    if bundle.config.notifiers.console {
        list.push(Arc::new(ConsoleNotifier));
    }
    if let Some(tg) = &bundle.config.notifiers.telegram {
        if tg.enabled {
            match TelegramConfig::from_env(&tg.bot_token_env, &tg.chat_id_env)
                .and_then(TelegramNotifier::new)
            {
                Ok(n) => {
                    let arc = Arc::new(n);
                    list.push(arc.clone());
                    tg_poller = Some(arc);
                }
                Err(e) => warn!(error = %e, "telegram notifier disabled because config failed"),
            }
        }
    }
    (Arc::new(CompositeNotifier::new(list)), tg_poller)
}

#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use clap::Parser;
use dd_broker::{
    serve_actuatord_unix, DockerActuator, DockerActuatorConfig, NftablesActuator, NftablesConfig,
};
use dd_domain::ports::Actuator;
use dd_domain::{PolicyConfig, PolicyEngine};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "daredevil-actuatord",
    version,
    about = "Minimal privileged execution plane for Daredevil over Unix socket"
)]
struct Cli {
    #[arg(long, default_value = "/run/daredevil-actuatord.sock")]
    socket: PathBuf,
    #[arg(long, default_value = "presets/policies.example.yaml")]
    policies: PathBuf,
    #[arg(long, default_value = "DAREDEVIL_IPC_SECRET")]
    secret_env: String,
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    #[arg(long, default_value = "sentinel_defense")]
    nft_table: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let secret = std::env::var(&cli.secret_env)
        .with_context(|| format!("missing IPC secret env var '{}'", cli.secret_env))?;

    let raw_policy = std::fs::read_to_string(&cli.policies)
        .with_context(|| format!("read policy file {}", cli.policies.display()))?;
    let policy_cfg: PolicyConfig = serde_yaml::from_str(&raw_policy)
        .with_context(|| format!("parse policy file {}", cli.policies.display()))?;
    let policy = PolicyEngine::new(policy_cfg);

    let nft = NftablesActuator::new(NftablesConfig {
        table_name: cli.nft_table.clone(),
        dry_run: cli.dry_run,
    })
    .map_err(anyhow::Error::msg)?;

    let docker = DockerActuator::new(DockerActuatorConfig {
        dry_run: cli.dry_run,
        ..Default::default()
    })
    .map_err(anyhow::Error::msg)?;

    let mut actuators: HashMap<String, Arc<dyn Actuator>> = HashMap::new();
    actuators.insert("nftables".into(), Arc::new(nft));
    actuators.insert("docker".into(), Arc::new(docker));

    let handle = serve_actuatord_unix(&cli.socket, secret, policy, actuators)
        .await
        .map_err(anyhow::Error::msg)?;

    info!(
        socket = %cli.socket.display(),
        dry_run = cli.dry_run,
        nft_table = %cli.nft_table,
        "daredevil-actuatord listening (0600)"
    );

    tokio::signal::ctrl_c()
        .await
        .context("listen for ctrl_c")?;
    handle.abort();
    if cli.socket.exists() {
        let _ = std::fs::remove_file(&cli.socket);
    }
    info!("daredevil-actuatord stopped cleanly");
    Ok(())
}

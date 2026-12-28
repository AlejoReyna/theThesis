use anyhow::{bail, Context, Result};
use dd_collectors::{
    DockerEventsConfig, FimConfig, HoneypotConfig, HttpLogConfig, SshLogConfig, WazuhAlertsConfig,
};
use dd_domain::{PolicyConfig, Severity, Surface};
use regex::Regex;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct DaredevilConfig {
    pub storage: StorageConfig,
    pub policies_file: PathBuf,
    pub detectors_dir: PathBuf,
    #[serde(default = "default_knowledge_dir")]
    pub knowledge_dir: PathBuf,
    #[serde(default = "default_agents_dir")]
    pub agents_dir: PathBuf,
    #[serde(default)]
    pub broker: BrokerSection,
    #[serde(default)]
    pub actuators: ActuatorsSection,
    #[serde(default)]
    pub collectors: CollectorsConfig,
    #[serde(default)]
    pub notifiers: NotifiersConfig,
}

fn default_knowledge_dir() -> PathBuf {
    PathBuf::from("./knowledge")
}

fn default_agents_dir() -> PathBuf {
    PathBuf::from("./agents")
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrokerSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_broker_bind")]
    pub bind_addr: String,
}

impl Default for BrokerSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: default_broker_bind(),
        }
    }
}

fn default_broker_bind() -> String {
    "127.0.0.1:8788".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActuatorsSection {
    #[serde(default = "default_edge_actuator")]
    pub default_edge: String,
    pub cloudflare: Option<CloudflareSection>,
    pub actuatord: Option<ActuatordClientSection>,
}

impl Default for ActuatorsSection {
    fn default() -> Self {
        Self {
            default_edge: default_edge_actuator(),
            cloudflare: None,
            actuatord: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActuatordClientSection {
    #[serde(default)]
    pub enabled: bool,
    pub socket_path: PathBuf,
    pub secret_env: String,
}

fn default_edge_actuator() -> String {
    "mock".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct CloudflareSection {
    #[serde(default)]
    pub enabled: bool,
    pub api_token_env: String,
    pub zone_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CollectorsConfig {
    pub honeypot: Option<HoneypotSection>,
    pub http_log: Option<HttpLogSection>,
    pub ssh_log: Option<SshLogSection>,
    pub fim: Option<FimSection>,
    pub docker_events: Option<DockerEventsSection>,
    pub wazuh_alerts: Option<WazuhAlertsSection>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WazuhAlertsSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: WazuhAlertsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FimSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: FimConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DockerEventsSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: DockerEventsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HoneypotSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: HoneypotConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpLogSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: HttpLogConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SshLogSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: SshLogConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NotifiersConfig {
    #[serde(default = "default_true")]
    pub console: bool,
    pub telegram: Option<TelegramNotifierSection>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TelegramNotifierSection {
    #[serde(default)]
    pub enabled: bool,
    pub bot_token_env: String,
    pub chat_id_env: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetectorRuleFile {
    pub rules: Vec<DetectorRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetectorRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub surface: Surface,
    pub severity: Severity,
    pub cooldown_secs: u64,
    #[serde(default)]
    pub dispatch_agent: Option<String>,
    pub match_rule: MatchRule,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MatchRule {
    CanaryHit,
    HttpAdaptiveProbe {
        window_secs: u64,
        min_error_responses: usize,
        min_distinct_paths: usize,
    },
    PatternMatch {
        patterns: Vec<String>,
        min_hits: usize,
        window_secs: u64,
    },
    SshBruteForce {
        window_secs: u64,
        min_failures: usize,
    },
    FimChange,
    HostAnomaly {
        event_types: Vec<String>,
    },
    WazuhAlert {
        #[serde(default)]
        rule_ids: Vec<String>,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        min_level: u8,
        #[serde(default = "default_min_hits")]
        min_hits: usize,
        #[serde(default = "default_window_secs")]
        window_secs: u64,
    },
}

fn default_min_hits() -> usize {
    1
}

fn default_window_secs() -> u64 {
    60
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule: DetectorRule,
    pub compiled_patterns: Vec<Regex>,
}

#[derive(Debug, Clone)]
pub struct LoadedBundle {
    pub config: DaredevilConfig,
    pub policy: PolicyConfig,
    pub rules: Vec<CompiledRule>,
    pub knowledge_count: usize,
    pub agents_count: usize,
}

pub fn load_bundle(config_path: &Path) -> Result<LoadedBundle> {
    let raw_cfg = std::fs::read_to_string(config_path)
        .with_context(|| format!("read config {}", config_path.display()))?;
    let mut config: DaredevilConfig = serde_yaml::from_str(&raw_cfg)
        .with_context(|| format!("parse yaml {}", config_path.display()))?;

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    config.policies_file = resolve_relative(base_dir, &config.policies_file);
    config.detectors_dir = resolve_relative(base_dir, &config.detectors_dir);
    config.knowledge_dir = resolve_relative(base_dir, &config.knowledge_dir);
    config.agents_dir = resolve_relative(base_dir, &config.agents_dir);
    config.storage.sqlite_path = resolve_relative(base_dir, &config.storage.sqlite_path);

    if let Some(http) = config.collectors.http_log.as_mut() {
        http.config.path = resolve_relative(base_dir, &http.config.path);
    }
    if let Some(ssh) = config.collectors.ssh_log.as_mut() {
        ssh.config.path = resolve_relative(base_dir, &ssh.config.path);
    }
    if let Some(wazuh) = config.collectors.wazuh_alerts.as_mut() {
        wazuh.config.path = resolve_relative(base_dir, &wazuh.config.path);
    }

    let raw_policy = std::fs::read_to_string(&config.policies_file)
        .with_context(|| format!("read policy {}", config.policies_file.display()))?;
    let policy: PolicyConfig = serde_yaml::from_str(&raw_policy)
        .with_context(|| format!("parse policy {}", config.policies_file.display()))?;

    if policy.max_ban_ttl_secs == 0 {
        bail!("policies.max_ban_ttl_secs must be greater than 0");
    }

    let rules = load_detectors(&config.detectors_dir)?;
    let kb = dd_broker::KnowledgeBase::load_dir(&config.knowledge_dir)
        .map_err(anyhow::Error::msg)
        .context("load knowledge playbooks")?;
    let agents = dd_dispatcher::load_manifests_dir(&config.agents_dir)
        .map_err(anyhow::Error::msg)
        .context("load agent manifests")?;

    // A rule pointing to a missing agent would detect the attack and never respond to it.
    if config.broker.enabled {
        for CompiledRule { rule, .. } in &rules {
            if let Some(agent) = rule.dispatch_agent.as_deref() {
                if !agents.contains_key(agent) {
                    bail!(
                        "rule '{}' dispatches to agent '{agent}', but no manifest with that id exists in {}",
                        rule.id,
                        config.agents_dir.display()
                    );
                }
            }
        }
    }

    Ok(LoadedBundle {
        config,
        policy,
        rules,
        knowledge_count: kb.len(),
        agents_count: agents.len(),
    })
}

fn resolve_relative(base: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    }
}

fn load_detectors(dir: &Path) -> Result<Vec<CompiledRule>> {
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("read detectors dir {}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("yaml") | Some("yml")
            )
        })
        .collect();
    paths.sort();

    let mut compiled = Vec::new();
    for path in paths {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read detector {}", path.display()))?;
        let file: DetectorRuleFile = serde_yaml::from_str(&raw)
            .with_context(|| format!("parse detector {}", path.display()))?;

        for rule in file.rules {
            if !rule.enabled {
                continue;
            }
            let compiled_patterns = match &rule.match_rule {
                MatchRule::PatternMatch { patterns, .. } => {
                    if patterns.is_empty() {
                        bail!("rule '{}' pattern_match requires at least 1 pattern", rule.id);
                    }
                    patterns
                        .iter()
                        .map(|p| {
                            Regex::new(p).with_context(|| {
                                format!("invalid regex '{p}' in rule '{}'", rule.id)
                            })
                        })
                        .collect::<Result<Vec<_>>>()?
                }
                _ => Vec::new(),
            };
            compiled.push(CompiledRule {
                rule,
                compiled_patterns,
            });
        }
    }

    if compiled.is_empty() {
        bail!("no enabled detector rules found in {}", dir.display());
    }
    Ok(compiled)
}

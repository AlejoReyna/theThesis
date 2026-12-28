use dd_domain::AutonomyMode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerKind {
    LlmApi,
    CliAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    #[default]
    OpenAiCompatible,
    Gemini,
    Anthropic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentManifest {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub runner: RunnerKind,
    #[serde(default)]
    pub provider: LlmProvider,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub fallback_model: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub cli_command: Option<Vec<String>>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_turns")]
    pub max_turns: usize,
    #[serde(default = "default_max_actions")]
    pub max_actions: u32,
    #[serde(default = "default_max_ttl_secs")]
    pub max_ttl_secs: u64,
    #[serde(default = "default_max_cost_usd")]
    pub max_cost_usd: f64,
    #[serde(default)]
    pub autonomy: Option<AutonomyMode>,
    #[serde(default)]
    pub escalation_agent: Option<String>,
    #[serde(default = "default_escalation_threshold")]
    pub escalation_confidence_threshold: u8,
    #[serde(default)]
    pub system_prompt: Option<String>,
    pub allowed_tools: Vec<String>,
}

fn default_timeout_secs() -> u64 {
    45
}

fn default_max_turns() -> usize {
    4
}

fn default_max_actions() -> u32 {
    3
}

fn default_max_ttl_secs() -> u64 {
    3600
}

fn default_max_cost_usd() -> f64 {
    0.05
}

fn default_escalation_threshold() -> u8 {
    70
}

pub fn load_manifests_dir(dir: &Path) -> Result<HashMap<String, AgentManifest>, String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("read agents dir {}: {e}", dir.display()))?;
    let mut manifests = HashMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("yaml") | Some("yml")
        ) {
            continue;
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("read agent manifest {}: {e}", path.display()))?;
        let manifest: AgentManifest = serde_yaml::from_str(&raw)
            .map_err(|e| format!("parse agent manifest {}: {e}", path.display()))?;

        if manifest.id.trim().is_empty() {
            return Err(format!("agent manifest {} has empty id", path.display()));
        }
        if manifest.allowed_tools.is_empty() {
            return Err(format!(
                "agent '{}' must declare at least 1 allowed tool",
                manifest.id
            ));
        }
        if manifest.runner == RunnerKind::CliAgent
            && manifest
                .cli_command
                .as_ref()
                .is_none_or(|cmd| cmd.is_empty())
        {
            return Err(format!(
                "cli_agent '{}' requires non-empty cli_command",
                manifest.id
            ));
        }
        manifests.insert(manifest.id.clone(), manifest);
    }
    Ok(manifests)
}

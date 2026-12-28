use anyhow::{Context, Result};
use clap::ValueEnum;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitMode {
    Observe,
    Guarded,
}

const TPL_DAREDEVIL: &str = include_str!("../../../presets/daredevil.example.yaml");
const TPL_POLICIES: &str = include_str!("../../../presets/policies.example.yaml");
const TPL_DET_CANARY: &str = include_str!("../../../presets/detectors/canary.yaml");
const TPL_DET_HTTP: &str = include_str!("../../../presets/detectors/http-cloudflare.yaml");
const TPL_DET_SSH: &str = include_str!("../../../presets/detectors/ssh.yaml");
const TPL_DET_HOST_FIM: &str = include_str!("../../../presets/detectors/host-fim.yaml");
const TPL_DET_WAZUH: &str = include_str!("../../../presets/detectors/wazuh.yaml");
const TPL_DET_ARTEX: &str = include_str!("../../../presets/detectors/artex-behavioral.yaml");
const TPL_AGENT_HUNTER: &str = include_str!("../../../presets/agents/web-agent-hunter.example.yaml");
const TPL_AGENT_DEEP: &str = include_str!("../../../presets/agents/deep-investigator.example.yaml");
const TPL_AGENT_HOST: &str = include_str!("../../../presets/agents/host-responder.example.yaml");
const TPL_KB_AI_RECON: &str = include_str!("../../../presets/knowledge/ai-recon-and-canaries.md");
const TPL_KB_OWASP: &str = include_str!("../../../presets/knowledge/owasp-web-exploitation.md");
const TPL_KB_BRUTE: &str = include_str!("../../../presets/knowledge/brute-force-and-stuffing.md");
const TPL_KB_INJECTION: &str = include_str!("../../../presets/knowledge/prompt-injection-defense.md");
const TPL_KB_EGRESS: &str = include_str!("../../../presets/knowledge/post-exploitation-egress.md");

const TPL_ENV_EXAMPLE: &str = "\
# Daredevil secrets (never commit .env)
GEMINI_API_KEY=
ANTHROPIC_API_KEY=
OPENAI_API_KEY=
CLOUDFLARE_API_TOKEN=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
DAREDEVIL_IPC_SECRET=change-me-32-chars-random
";

pub fn init_project(
    output_dir: &Path,
    mode: InitMode,
    cloudflare_zone: Option<&str>,
) -> Result<()> {
    for sub in ["data", "detectors", "agents", "knowledge"] {
        std::fs::create_dir_all(output_dir.join(sub))
            .with_context(|| format!("create subdir {sub}"))?;
    }

    let mut daredevil_yaml = TPL_DAREDEVIL
        .replace("./policies.example.yaml", "./policies.yaml");
    if let Some(zone) = cloudflare_zone {
        daredevil_yaml = daredevil_yaml
            .replace("default_edge: \"mock\"", "default_edge: \"cloudflare\"")
            .replace("zone_id: \"your-cloudflare-zone-id\"", &format!("zone_id: \"{zone}\""))
            .replace("  cloudflare:\n    enabled: false", "  cloudflare:\n    enabled: true");
    }

    let mode_str = match mode {
        InitMode::Observe => "observe",
        InitMode::Guarded => "guarded",
    };
    let policies_yaml = TPL_POLICIES.replace("mode: observe", &format!("mode: {mode_str}"));

    let files: &[(&str, &str)] = &[
        ("daredevil.yaml", &daredevil_yaml),
        ("policies.yaml", &policies_yaml),
        (".env.example", TPL_ENV_EXAMPLE),
        ("detectors/canary.yaml", TPL_DET_CANARY),
        ("detectors/http-cloudflare.yaml", TPL_DET_HTTP),
        ("detectors/ssh.yaml", TPL_DET_SSH),
        ("detectors/host-fim.yaml", TPL_DET_HOST_FIM),
        ("detectors/wazuh.yaml", TPL_DET_WAZUH),
        ("detectors/artex-behavioral.yaml", TPL_DET_ARTEX),
        ("agents/web-agent-hunter.yaml", TPL_AGENT_HUNTER),
        ("agents/deep-investigator.yaml", TPL_AGENT_DEEP),
        ("agents/host-responder.yaml", TPL_AGENT_HOST),
        ("knowledge/ai-recon-and-canaries.md", TPL_KB_AI_RECON),
        ("knowledge/owasp-web-exploitation.md", TPL_KB_OWASP),
        ("knowledge/brute-force-and-stuffing.md", TPL_KB_BRUTE),
        ("knowledge/prompt-injection-defense.md", TPL_KB_INJECTION),
        ("knowledge/post-exploitation-egress.md", TPL_KB_EGRESS),
    ];

    for (rel, content) in files {
        let dest = output_dir.join(rel);
        std::fs::write(&dest, content)
            .with_context(|| format!("write {}", dest.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_bundle;

    #[test]
    fn init_project_scaffolds_valid_standalone_workspace() {
        let dir = tempfile::tempdir().unwrap();
        init_project(dir.path(), InitMode::Guarded, Some("zone-12345")).unwrap();

        let bundle = load_bundle(&dir.path().join("daredevil.yaml")).unwrap();
        assert_eq!(bundle.policy.mode, dd_domain::AutonomyMode::Guarded);
        assert_eq!(bundle.knowledge_count, 5);
        assert_eq!(bundle.agents_count, 3);
        assert!(bundle.rules.len() >= 6);
        assert_eq!(bundle.config.actuators.default_edge, "cloudflare");
    }

    #[test]
    fn shipped_agents_use_no_retired_model() {
        let dir = tempfile::tempdir().unwrap();
        init_project(dir.path(), InitMode::Guarded, None).unwrap();
        let agents = dd_dispatcher::load_manifests_dir(&dir.path().join("agents")).unwrap();

        // Extend this list when a provider retires or deprecates a model.
        let retired = ["claude-sonnet-4-5", "gemini-2.5-flash"];
        for agent in agents.values() {
            assert!(
                !retired.contains(&agent.model.as_str()),
                "agent '{}' uses {}",
                agent.id,
                agent.model
            );
        }
    }

    #[test]
    fn rejects_rules_that_dispatch_to_a_missing_agent() {
        let dir = tempfile::tempdir().unwrap();
        init_project(dir.path(), InitMode::Guarded, None).unwrap();
        std::fs::remove_file(dir.path().join("agents/host-responder.yaml")).unwrap();
        let config = dir.path().join("daredevil.yaml");

        let err = load_bundle(&config).unwrap_err().to_string();
        assert!(err.contains("ssh_brute_force") && err.contains("host-responder"), "{err}");

        // Without the broker nothing is dispatched, so the reference is harmless.
        let yaml = std::fs::read_to_string(&config).unwrap();
        let disabled = yaml.replacen("broker:\n  enabled: true", "broker:\n  enabled: false", 1);
        assert_ne!(yaml, disabled);
        std::fs::write(&config, disabled).unwrap();
        assert!(load_bundle(&config).is_ok());
    }
}

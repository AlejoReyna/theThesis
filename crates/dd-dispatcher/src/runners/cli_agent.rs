use crate::manifest::AgentManifest;
use dd_domain::Incident;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct CliRunResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

pub struct CliAgentRunner;

impl CliAgentRunner {
    pub async fn run(
        manifest: &AgentManifest,
        incident: &Incident,
        mcp_url: &str,
        capability_secret: &str,
    ) -> Result<CliRunResult, String> {
        let cmd_parts = manifest
            .cli_command
            .as_ref()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| format!("agent '{}' missing cli_command", manifest.id))?;

        let dossier_bytes = serde_json::to_vec(&incident.dossier)
            .map_err(|e| format!("serialize dossier for cli agent: {e}"))?;

        let mut child = Command::new(&cmd_parts[0])
            .args(&cmd_parts[1..])
            .env("DAREDEVIL_MCP_URL", mcp_url)
            .env("DAREDEVIL_CAPABILITY_TOKEN", capability_secret)
            .env("DAREDEVIL_INCIDENT_ID", incident.id.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn cli agent '{}': {e}", cmd_parts[0]))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&dossier_bytes)
                .await
                .map_err(|e| format!("write dossier to cli agent stdin: {e}"))?;
            let _ = stdin.shutdown().await;
        }

        let timeout_dur = Duration::from_secs(manifest.timeout_secs.max(1));
        let output = tokio::time::timeout(timeout_dur, child.wait_with_output())
            .await
            .map_err(|_| {
                format!(
                    "cli agent '{}' timed out after {}s",
                    manifest.id, manifest.timeout_secs
                )
            })?
            .map_err(|e| format!("wait cli agent '{}': {e}", manifest.id))?;

        let exit_code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        if !output.status.success() {
            return Err(format!(
                "cli agent '{}' exited with code {exit_code}: {stderr}",
                manifest.id
            ));
        }

        Ok(CliRunResult {
            stdout,
            stderr,
            exit_code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::RunnerKind;
    use dd_domain::{SecurityEvent, Severity, Surface};

    #[tokio::test]
    async fn cli_runner_passes_env_vars_and_dossier_and_enforces_timeout() {
        let ev = SecurityEvent::new(Surface::Http, "honeypot", Severity::High, "canary_hit", "hit");
        let inc = Incident::from_event("canary_hit", Severity::High, "hit", &ev);

        let manifest = AgentManifest {
            id: "cli-test".into(),
            description: "cli test".into(),
            runner: RunnerKind::CliAgent,
            provider: Default::default(),
            model: String::new(),
            fallback_model: None,
            api_base_url: None,
            api_key_env: None,
            cli_command: Some(vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat >/dev/null; printf '%s:%s' \"$DAREDEVIL_INCIDENT_ID\" \"$DAREDEVIL_CAPABILITY_TOKEN\"".into(),
            ]),
            timeout_secs: 5,
            max_turns: 1,
            max_actions: 1,
            max_ttl_secs: 600,
            max_cost_usd: 0.0,
            autonomy: None,
            escalation_agent: None,
            escalation_confidence_threshold: 70,
            system_prompt: None,
            allowed_tools: vec!["submit_verdict".into()],
        };

        let out = CliAgentRunner::run(&manifest, &inc, "http://127.0.0.1:8788/mcp", "dd_cap_tok")
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, format!("{}:dd_cap_tok", inc.id));

        let slow_manifest = AgentManifest {
            cli_command: Some(vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()]),
            timeout_secs: 1,
            ..manifest
        };
        let err = CliAgentRunner::run(&slow_manifest, &inc, "http://127.0.0.1:8788/mcp", "tok")
            .await
            .unwrap_err();
        assert!(err.contains("timed out"));
    }
}

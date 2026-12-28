use async_trait::async_trait;
use dd_domain::ports::{Actuator, ActuatorOutcome, PortResult};
use dd_domain::ActionCommand;
use serde::Deserialize;
use tokio::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerIsolationStrategy {
    #[default]
    Pause,
    DisconnectNetwork,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DockerActuatorConfig {
    #[serde(default)]
    pub strategy: DockerIsolationStrategy,
    #[serde(default)]
    pub network_name: Option<String>,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

impl Default for DockerActuatorConfig {
    fn default() -> Self {
        Self {
            strategy: DockerIsolationStrategy::Pause,
            network_name: None,
            dry_run: true,
        }
    }
}

fn default_true() -> bool {
    true
}

pub fn validate_container_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("invalid container name length: '{name}'"));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("empty container name".into());
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "container name '{name}' must start with alphanumeric character"
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return Err(format!(
            "container name '{name}' contains disallowed characters"
        ));
    }
    Ok(())
}

pub struct DockerActuator {
    config: DockerActuatorConfig,
}

impl DockerActuator {
    pub fn new(config: DockerActuatorConfig) -> Result<Self, String> {
        if let Some(net) = &config.network_name {
            validate_container_name(net)?;
        }
        Ok(Self { config })
    }
}

#[async_trait]
impl Actuator for DockerActuator {
    fn name(&self) -> &str {
        "docker"
    }

    async fn execute(&self, command: &ActionCommand) -> PortResult<ActuatorOutcome> {
        let container = match command {
            ActionCommand::IsolateContainer { container, .. } => container.as_str(),
            other => {
                return Err(format!(
                    "docker actuator does not support action {}",
                    other.tool_name()
                ))
            }
        };

        validate_container_name(container)?;

        let args: Vec<String> = match self.config.strategy {
            DockerIsolationStrategy::Pause => vec!["pause".into(), container.into()],
            DockerIsolationStrategy::DisconnectNetwork => {
                let net = self
                    .config
                    .network_name
                    .as_deref()
                    .unwrap_or("bridge");
                vec!["network".into(), "disconnect".into(), net.into(), container.into()]
            }
        };

        if self.config.dry_run {
            return Ok(ActuatorOutcome::simulated(Some(format!(
                "docker-dry:{container}"
            ))));
        }

        let output = Command::new("docker")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("failed to run docker: {e}"))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("docker isolate failed: {err}"));
        }

        Ok(ActuatorOutcome::applied(Some(format!("docker:{container}"))))
    }

    async fn revert(&self, target: &str, _external_ref: Option<&str>) -> PortResult<()> {
        validate_container_name(target)?;

        let args: Vec<String> = match self.config.strategy {
            DockerIsolationStrategy::Pause => vec!["unpause".into(), target.into()],
            DockerIsolationStrategy::DisconnectNetwork => {
                let net = self
                    .config
                    .network_name
                    .as_deref()
                    .unwrap_or("bridge");
                vec!["network".into(), "connect".into(), net.into(), target.into()]
            }
        };

        if self.config.dry_run {
            return Ok(());
        }

        let output = Command::new("docker")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("failed to run docker revert: {e}"))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("docker revert failed: {err}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn docker_actuator_rejects_injection_names_and_runs_dry_run() {
        assert!(validate_container_name("--privileged").is_err());
        assert!(validate_container_name("web;rm -rf /").is_err());
        assert!(validate_container_name("api-web_1.prod").is_ok());

        let act = DockerActuator::new(DockerActuatorConfig::default()).unwrap();
        let bad = act
            .execute(&ActionCommand::IsolateContainer {
                container: "web;whoami".into(),
                reason: "test".into(),
            })
            .await;
        assert!(bad.is_err());

        let outcome = act
            .execute(&ActionCommand::IsolateContainer {
                container: "api-web".into(),
                reason: "exec_start".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            outcome,
            ActuatorOutcome::Simulated {
                external_ref: Some("docker-dry:api-web".into()),
            }
        );
        act.revert("api-web", outcome.external_ref()).await.unwrap();
    }
}

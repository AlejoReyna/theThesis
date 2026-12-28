use async_trait::async_trait;
use dd_domain::ports::{Collector, PortResult};
use dd_domain::{SecurityEvent, Severity, Surface};
use serde::Deserialize;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Debug, Clone, Deserialize)]
pub struct DockerEventsConfig {
    #[serde(default)]
    pub watched_containers: Vec<String>,
    #[serde(default = "default_alert_actions")]
    pub alert_actions: Vec<String>,
}

fn default_alert_actions() -> Vec<String> {
    vec!["exec_start".into(), "attach".into(), "oom".into()]
}

pub struct DockerEventsCollector {
    config: DockerEventsConfig,
}

impl DockerEventsCollector {
    pub fn new(config: DockerEventsConfig) -> Self {
        Self { config }
    }

    pub fn parse_event_line(line: &str, config: &DockerEventsConfig) -> Option<SecurityEvent> {
        let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
        let action_raw = v.get("Action").and_then(|s| s.as_str())?;
        let action_name = action_raw.split(':').next()?.trim();

        if !config.alert_actions.iter().any(|a| a == action_name) {
            return None;
        }

        let actor = v.get("Actor");
        let container = actor
            .and_then(|a| a.get("Attributes"))
            .and_then(|attrs| attrs.get("name"))
            .and_then(|s| s.as_str())
            .or_else(|| actor.and_then(|a| a.get("ID")).and_then(|s| s.as_str()))
            .unwrap_or("unknown");

        if !config.watched_containers.is_empty()
            && !config.watched_containers.iter().any(|c| c == container)
        {
            return None;
        }

        let severity = match action_name {
            "exec_start" | "attach" => Severity::Critical,
            _ => Severity::High,
        };

        let mut ev = SecurityEvent::new(
            Surface::Host,
            "docker_events",
            severity,
            format!("docker_{action_name}"),
            format!("Docker container '{container}' emitted suspicious action '{action_raw}'"),
        );
        ev.metadata
            .insert("container".to_string(), container.to_string());
        ev.metadata
            .insert("action".to_string(), action_raw.to_string());
        Some(ev)
    }
}

#[async_trait]
impl Collector for DockerEventsCollector {
    fn name(&self) -> &str {
        "docker_events"
    }

    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()> {
        let mut child = Command::new("docker")
            .args(["events", "--filter", "type=container", "--format", "{{json .}}"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn docker events: {e}"))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "docker events stdout unavailable".to_string())?;
        let mut lines = BufReader::new(stdout).lines();

        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(ev) = Self::parse_event_line(&line, &self.config) {
                if tx.send(ev).await.is_err() {
                    warn!("event channel closed, stopping docker_events collector");
                    break;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_suspicious_docker_exec_event_and_ignores_benign_ones() {
        let cfg = DockerEventsConfig {
            watched_containers: vec!["api-web".into()],
            alert_actions: default_alert_actions(),
        };

        let exec_json = r#"{"Type":"container","Action":"exec_start: /bin/sh","Actor":{"ID":"abc123","Attributes":{"name":"api-web"}}}"#;
        let ev = DockerEventsCollector::parse_event_line(exec_json, &cfg).unwrap();
        assert_eq!(ev.surface, Surface::Host);
        assert_eq!(ev.event_type, "docker_exec_start");
        assert_eq!(ev.severity, Severity::Critical);
        assert_eq!(ev.metadata.get("container").map(String::as_str), Some("api-web"));

        let health_json = r#"{"Type":"container","Action":"health_status: healthy","Actor":{"ID":"abc123","Attributes":{"name":"api-web"}}}"#;
        assert!(DockerEventsCollector::parse_event_line(health_json, &cfg).is_none());

        let other_container = r#"{"Type":"container","Action":"exec_start: /bin/sh","Actor":{"ID":"def","Attributes":{"name":"redis"}}}"#;
        assert!(DockerEventsCollector::parse_event_line(other_container, &cfg).is_none());
    }
}

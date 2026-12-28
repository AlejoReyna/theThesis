use crate::client_ip::parse_ip_str;
use crate::tailer::tail_lines;
use async_trait::async_trait;
use dd_domain::ports::{Collector, PortResult};
use dd_domain::{SecurityEvent, Severity, Surface};
use regex::Regex;
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Debug, Clone, Deserialize)]
pub struct SshLogConfig {
    pub path: PathBuf,
    #[serde(default = "default_true")]
    pub start_at_end: bool,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_poll_ms() -> u64 {
    500
}

static SSH_FAILED_PW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
        .expect("valid ssh failed pw regex")
});
static SSH_INVALID_USER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Invalid user (\S+) from (\S+)").expect("valid ssh invalid user regex")
});
static SSH_CONN_CLOSED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Connection closed by (?:authenticating|invalid) user (\S+) (\S+)")
        .expect("valid ssh closed regex")
});

pub struct SshLogCollector {
    config: SshLogConfig,
}

impl SshLogCollector {
    pub fn new(config: SshLogConfig) -> Self {
        Self { config }
    }

    pub fn parse_line(line: &str) -> Option<SecurityEvent> {
        let (username, ip_str) = if let Some(caps) = SSH_FAILED_PW_RE.captures(line) {
            (caps.get(1)?.as_str(), caps.get(2)?.as_str())
        } else if let Some(caps) = SSH_INVALID_USER_RE.captures(line) {
            (caps.get(1)?.as_str(), caps.get(2)?.as_str())
        } else {
            let caps = SSH_CONN_CLOSED_RE.captures(line)?;
            (caps.get(1)?.as_str(), caps.get(2)?.as_str())
        };

        let client_ip = parse_ip_str(ip_str)?;
        let mut ev = SecurityEvent::new(
            Surface::Auth,
            "ssh_log",
            Severity::Medium,
            "ssh_auth_failure",
            format!("SSH auth failure for user '{username}' from {client_ip}"),
        );
        ev.client_ip = Some(client_ip);
        ev.username = Some(username.to_string());
        Some(ev)
    }
}

#[async_trait]
impl Collector for SshLogCollector {
    fn name(&self) -> &str {
        "ssh_log"
    }

    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()> {
        tail_lines(
            &self.config.path,
            self.config.start_at_end,
            Duration::from_millis(self.config.poll_interval_ms),
            move |line| {
                let tx = tx.clone();
                Box::pin(async move {
                    if let Some(ev) = Self::parse_line(&line) {
                        if tx.send(ev).await.is_err() {
                            warn!("event channel closed, stopping ssh_log collector");
                            return false;
                        }
                    }
                    true
                })
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_auth_failures() {
        let l1 = "Nov 23 13:10:01 pi sshd[1234]: Failed password for invalid user admin from 185.220.101.4 port 55112 ssh2";
        let ev1 = SshLogCollector::parse_line(l1).unwrap();
        assert_eq!(ev1.surface, Surface::Auth);
        assert_eq!(ev1.username.as_deref(), Some("admin"));
        assert_eq!(ev1.client_ip, Some("185.220.101.4".parse().unwrap()));

        let l2 = "Nov 23 13:10:02 pi sshd[1235]: Invalid user deploy from 198.51.100.9 port 44211";
        let ev2 = SshLogCollector::parse_line(l2).unwrap();
        assert_eq!(ev2.username.as_deref(), Some("deploy"));

        let l3 = "Nov 23 13:10:03 pi sshd[1236]: Connection closed by authenticating user root 203.0.113.19 port 33211 [preauth]";
        let ev3 = SshLogCollector::parse_line(l3).unwrap();
        assert_eq!(ev3.username.as_deref(), Some("root"));
    }
}

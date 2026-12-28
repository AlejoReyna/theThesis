use async_trait::async_trait;
use dd_domain::ports::{Collector, PortResult};
use dd_domain::{SecurityEvent, Severity, Surface};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Debug, Clone, Deserialize)]
pub struct FimConfig {
    pub watch_paths: Vec<PathBuf>,
    #[serde(default = "default_poll_secs")]
    pub poll_interval_secs: u64,
}

fn default_poll_secs() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileState {
    Present(String),
    Missing,
}

pub struct FimCollector {
    config: FimConfig,
    baseline: HashMap<PathBuf, FileState>,
}

impl FimCollector {
    pub fn new(config: FimConfig) -> Self {
        let mut baseline = HashMap::new();
        for path in &config.watch_paths {
            baseline.insert(path.clone(), hash_file(path));
        }
        Self { config, baseline }
    }

    pub fn scan_once(&mut self) -> Vec<SecurityEvent> {
        let mut events = Vec::new();
        for path in &self.config.watch_paths {
            let current = hash_file(path);
            let prev = self.baseline.get(path).cloned().unwrap_or(FileState::Missing);

            if current != prev {
                let (event_type, summary) = match (&prev, &current) {
                    (FileState::Missing, FileState::Present(new_h)) => (
                        "fim_created",
                        format!("Critical file created: {} (sha256={})", path.display(), &new_h[..12]),
                    ),
                    (FileState::Present(_), FileState::Missing) => (
                        "fim_deleted",
                        format!("Critical file deleted: {}", path.display()),
                    ),
                    (FileState::Present(old_h), FileState::Present(new_h)) => (
                        "fim_modified",
                        format!(
                            "Critical file modified: {} (old={}, new={})",
                            path.display(),
                            &old_h[..12],
                            &new_h[..12]
                        ),
                    ),
                    (FileState::Missing, FileState::Missing) => continue,
                };

                let mut ev = SecurityEvent::new(
                    Surface::Fim,
                    "fim",
                    Severity::Critical,
                    event_type,
                    summary,
                );
                ev.path = Some(path.display().to_string());
                events.push(ev);
                self.baseline.insert(path.clone(), current);
            }
        }
        events
    }
}

fn hash_file(path: &Path) -> FileState {
    match std::fs::read(path) {
        Ok(bytes) => {
            let digest = Sha256::digest(&bytes);
            FileState::Present(hex::encode(digest))
        }
        Err(_) => FileState::Missing,
    }
}

#[async_trait]
impl Collector for FimCollector {
    fn name(&self) -> &str {
        "fim"
    }

    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()> {
        let mut checker = Self::new(self.config.clone());
        let interval = Duration::from_secs(self.config.poll_interval_secs.max(1));
        loop {
            tokio::time::sleep(interval).await;
            for ev in checker.scan_once() {
                if tx.send(ev).await.is_err() {
                    warn!("event channel closed, stopping fim collector");
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fim_detects_create_modify_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("authorized_keys");
        std::fs::write(&target, b"ssh-ed25519 AAAAinitial\n").unwrap();

        let mut fim = FimCollector::new(FimConfig {
            watch_paths: vec![target.clone()],
            poll_interval_secs: 1,
        });

        assert!(fim.scan_once().is_empty());

        std::fs::write(&target, b"ssh-ed25519 AAAAattacker\n").unwrap();
        let mod_events = fim.scan_once();
        assert_eq!(mod_events.len(), 1);
        assert_eq!(mod_events[0].surface, Surface::Fim);
        assert_eq!(mod_events[0].event_type, "fim_modified");
        assert_eq!(mod_events[0].severity, Severity::Critical);

        std::fs::remove_file(&target).unwrap();
        let del_events = fim.scan_once();
        assert_eq!(del_events.len(), 1);
        assert_eq!(del_events[0].event_type, "fim_deleted");

        std::fs::write(&target, b"recreated\n").unwrap();
        let crt_events = fim.scan_once();
        assert_eq!(crt_events.len(), 1);
        assert_eq!(crt_events[0].event_type, "fim_created");
    }
}

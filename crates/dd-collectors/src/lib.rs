#![forbid(unsafe_code)]

mod client_ip;
pub mod fim;
pub mod honeypot;
pub mod host_docker;
pub mod http_log;
pub mod ssh_log;
mod tailer;
pub mod wazuh;

pub use client_ip::default_trusted_proxies;
pub use fim::{FimCollector, FimConfig};
pub use honeypot::{HoneypotCollector, HoneypotConfig};
pub use host_docker::{DockerEventsCollector, DockerEventsConfig};
pub use http_log::{HttpLogCollector, HttpLogConfig};
pub use ssh_log::{SshLogCollector, SshLogConfig};
pub use wazuh::{WazuhAlertsCollector, WazuhAlertsConfig, WazuhDedupCache};

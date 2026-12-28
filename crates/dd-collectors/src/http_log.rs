use crate::client_ip::{default_trusted_proxies, parse_ip_str, resolve_client_ip, ProxyHeaders};
use crate::tailer::tail_lines;
use async_trait::async_trait;
use dd_domain::ports::{Collector, PortResult};
use dd_domain::{canonicalize_http_target, SecurityEvent, Severity, Surface};
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Debug, Clone, Deserialize)]
pub struct HttpLogConfig {
    pub path: PathBuf,
    #[serde(default = "default_true")]
    pub trust_cloudflare_header: bool,
    /// Peers allowed to convey the client address in proxy headers.
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default = "default_true")]
    pub start_at_end: bool,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_poll_ms() -> u64 {
    250
}

static CLF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(\S+) \S+ \S+ \[[^\]]+\] "([A-Z]+) ([^"\s]+)(?: HTTP/[^"]+)?" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?"#)
        .expect("valid CLF regex")
});

pub struct HttpLogCollector {
    config: HttpLogConfig,
}

impl HttpLogCollector {
    pub fn new(config: HttpLogConfig) -> Self {
        Self { config }
    }

    pub fn parse_line(line: &str, config: &HttpLogConfig) -> Option<SecurityEvent> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.starts_with('{') {
            Self::parse_json_line(trimmed, config)
        } else {
            Self::parse_clf_line(trimmed)
        }
    }

    fn parse_json_line(line: &str, config: &HttpLogConfig) -> Option<SecurityEvent> {
        let v: serde_json::Value = serde_json::from_str(line).ok()?;
        let remote_ip = extract_str(&v, &["remote_ip", "client_ip", "remote_addr"])
            .or_else(|| {
                v.get("request")
                    .and_then(|r| extract_str(r, &["remote_ip", "client_ip"]))
            })
            .and_then(|s| parse_ip_str(&s));

        let client_ip = if config.trust_cloudflare_header {
            let headers = ProxyHeaders {
                single: extract_str(&v, &["cf_connecting_ip", "CF-Connecting-IP"])
                    .or_else(|| {
                        v.get("request")
                            .and_then(|r| r.get("headers"))
                            .and_then(|h| extract_header_ci(h, "cf-connecting-ip"))
                    })
                    .into_iter()
                    .collect(),
                forwarded_for: None,
            };
            resolve_client_ip(remote_ip, &headers, &config.trusted_proxies)
        } else {
            remote_ip
        };

        let method = extract_str(&v, &["method"])
            .or_else(|| v.get("request").and_then(|r| extract_str(r, &["method"])));
        let path = extract_str(&v, &["uri", "path", "request_uri"])
            .or_else(|| v.get("request").and_then(|r| extract_str(r, &["uri", "path"])))
            .map(|p| canonicalize_http_target(&p));
        let status_code = v
            .get("status")
            .or_else(|| v.get("status_code"))
            .and_then(|s| s.as_u64())
            .and_then(|n| u16::try_from(n).ok());
        let user_agent = extract_str(&v, &["user_agent", "http_user_agent"]).or_else(|| {
            v.get("request")
                .and_then(|r| r.get("headers"))
                .and_then(|h| extract_header_ci(h, "user-agent"))
        });

        let severity = match status_code {
            Some(500..=599) => Severity::Medium,
            _ => Severity::Low,
        };

        let summary = format!(
            "{} {} -> {}",
            method.as_deref().unwrap_or("-"),
            path.as_deref().unwrap_or("-"),
            status_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string())
        );

        let mut ev = SecurityEvent::new(Surface::Http, "http_log", severity, "http_request", summary);
        ev.client_ip = client_ip;
        ev.method = method;
        ev.path = path;
        ev.status_code = status_code;
        ev.user_agent = user_agent;
        Some(ev)
    }

    fn parse_clf_line(line: &str) -> Option<SecurityEvent> {
        let caps = CLF_RE.captures(line)?;
        let client_ip = caps.get(1).and_then(|m| parse_ip_str(m.as_str()));
        let method = caps.get(2).map(|m| m.as_str().to_string());
        let path = caps.get(3).map(|m| canonicalize_http_target(m.as_str()));
        let status_code = caps.get(4).and_then(|m| m.as_str().parse::<u16>().ok());
        let user_agent = caps.get(5).map(|m| m.as_str().to_string());

        let severity = match status_code {
            Some(500..=599) => Severity::Medium,
            _ => Severity::Low,
        };

        let summary = format!(
            "{} {} -> {}",
            method.as_deref().unwrap_or("-"),
            path.as_deref().unwrap_or("-"),
            status_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string())
        );

        let mut ev = SecurityEvent::new(Surface::Http, "http_log", severity, "http_request", summary);
        ev.client_ip = client_ip;
        ev.method = method;
        ev.path = path;
        ev.status_code = status_code;
        ev.user_agent = user_agent;
        Some(ev)
    }
}

fn extract_str(v: &serde_json::Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(val) = v.get(*k).and_then(|s| s.as_str()) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn extract_header_ci(headers: &serde_json::Value, target: &str) -> Option<String> {
    let map = headers.as_object()?;
    for (k, val) in map {
        if k.eq_ignore_ascii_case(target) {
            if let Some(s) = val.as_str() {
                return Some(s.to_string());
            }
            if let Some(arr) = val.as_array() {
                if let Some(s) = arr.first().and_then(|x| x.as_str()) {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

#[async_trait]
impl Collector for HttpLogCollector {
    fn name(&self) -> &str {
        "http_log"
    }

    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()> {
        let config = self.config.clone();
        tail_lines(
            &self.config.path,
            self.config.start_at_end,
            Duration::from_millis(self.config.poll_interval_ms),
            move |line| {
                let tx = tx.clone();
                let config = config.clone();
                Box::pin(async move {
                    if let Some(ev) = Self::parse_line(&line, &config) {
                        if tx.send(ev).await.is_err() {
                            warn!("event channel closed, stopping http_log collector");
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
    use std::net::{IpAddr, Ipv4Addr};

    fn config(trust_cloudflare_header: bool) -> HttpLogConfig {
        HttpLogConfig {
            path: PathBuf::from("unused.log"),
            trust_cloudflare_header,
            trusted_proxies: default_trusted_proxies(),
            start_at_end: true,
            poll_interval_ms: 250,
        }
    }

    #[test]
    fn parses_json_log_preferring_cf_connecting_ip() {
        let line = r#"{"remote_ip":"127.0.0.1","cf_connecting_ip":"198.51.100.24","method":"GET","uri":"/api/admin","status":403,"user_agent":"AgentProbe/1.0"}"#;
        let ev = HttpLogCollector::parse_line(line, &config(true)).unwrap();
        assert_eq!(ev.client_ip, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 24))));
        assert_eq!(ev.method.as_deref(), Some("GET"));
        assert_eq!(ev.path.as_deref(), Some("/api/admin"));
        assert_eq!(ev.status_code, Some(403));
        assert_eq!(ev.user_agent.as_deref(), Some("AgentProbe/1.0"));
    }

    #[test]
    fn ignores_cf_header_when_untrusted() {
        let line = r#"{"remote_ip":"127.0.0.1","cf_connecting_ip":"198.51.100.24","method":"GET","uri":"/","status":200}"#;
        let ev = HttpLogCollector::parse_line(line, &config(false)).unwrap();
        assert_eq!(ev.client_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn ignores_forged_cf_header_from_direct_peer() {
        for forged in ["198.51.100.200", "127.0.0.1"] {
            let line = format!(
                r#"{{"remote_ip":"203.0.113.42","cf_connecting_ip":"{forged}","method":"GET","uri":"/.env","status":404}}"#
            );
            let ev = HttpLogCollector::parse_line(&line, &config(true)).unwrap();
            assert_eq!(ev.client_ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));
        }
    }

    #[test]
    fn parses_clf_log_line() {
        let line = r#"203.0.113.5 - - [23/Nov/2026:13:20:00 +0000] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0""#;
        let ev = HttpLogCollector::parse_line(line, &config(true)).unwrap();
        assert_eq!(ev.client_ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
        assert_eq!(ev.method.as_deref(), Some("POST"));
        assert_eq!(ev.path.as_deref(), Some("/login"));
        assert_eq!(ev.status_code, Some(401));
    }
}

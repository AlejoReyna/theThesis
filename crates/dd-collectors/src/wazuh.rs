use crate::client_ip::{default_trusted_proxies, parse_ip_str, resolve_client_ip, ProxyHeaders};
use crate::tailer::tail_lines;
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dd_domain::ports::{Collector, PortResult};
use dd_domain::{SecurityEvent, Severity, Surface};
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, warn};

#[derive(Debug, Clone, Deserialize)]
pub struct WazuhAlertsConfig {
    #[serde(default = "default_wazuh_path")]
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
    #[serde(default = "default_min_rule_level")]
    pub min_rule_level: u8,
    #[serde(default = "default_dedup_window_secs")]
    pub dedup_window_secs: u64,
    #[serde(default = "default_max_dedup_entries")]
    pub max_dedup_entries: usize,
    #[serde(default = "default_canary_paths")]
    pub canary_paths: Vec<String>,
}

impl Default for WazuhAlertsConfig {
    fn default() -> Self {
        Self {
            path: default_wazuh_path(),
            trust_cloudflare_header: true,
            trusted_proxies: default_trusted_proxies(),
            start_at_end: true,
            poll_interval_ms: default_poll_ms(),
            min_rule_level: default_min_rule_level(),
            dedup_window_secs: default_dedup_window_secs(),
            max_dedup_entries: default_max_dedup_entries(),
            canary_paths: default_canary_paths(),
        }
    }
}

fn default_wazuh_path() -> PathBuf {
    PathBuf::from("/var/ossec/logs/alerts/alerts.json")
}

fn default_true() -> bool {
    true
}

fn default_poll_ms() -> u64 {
    250
}

fn default_min_rule_level() -> u8 {
    3
}

fn default_dedup_window_secs() -> u64 {
    2
}

fn default_max_dedup_entries() -> usize {
    4096
}

fn default_canary_paths() -> Vec<String> {
    vec![
        "/.env".into(),
        "/.git/config".into(),
        "/wp-login.php".into(),
        "/api/admin/debug".into(),
        "/actuator/env".into(),
    ]
}

static RE_AUTH_FAILURE_DESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(failed password|authentication failed|authentication error|invalid user|non-existent user|brute force|bad password|preauth)")
        .expect("valid auth failure regex")
});

static RE_CLF_FALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(\S+) \S+ \S+ \[[^\]]+\] "([A-Z]+) ([^"\s]+)(?: HTTP/[^"]+)?" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?"#)
        .expect("valid CLF fallback regex")
});

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SemanticFingerprint {
    rule_id: String,
    surface: Surface,
    client_ip: Option<IpAddr>,
    path: Option<String>,
    method: Option<String>,
    status_code: Option<u16>,
    username: Option<String>,
}

/// Bounded two-tier deduplicator for Wazuh NDJSON alerts:
/// 1) Exact alert ID (or raw SHA-256 fallback) FIFO ring to guarantee idempotence across rotations.
/// 2) Configurable semantic micro-window (`dedup_window_secs`) to suppress duplicate SIEM bursts.
#[derive(Debug)]
pub struct WazuhDedupCache {
    max_entries: usize,
    window: ChronoDuration,
    seen_ids_order: VecDeque<String>,
    seen_ids_set: HashSet<String>,
    semantic_recent: HashMap<SemanticFingerprint, DateTime<Utc>>,
    semantic_order: VecDeque<(SemanticFingerprint, DateTime<Utc>)>,
    pub dropped_exact: u64,
    pub dropped_semantic: u64,
}

impl WazuhDedupCache {
    pub fn new(max_entries: usize, dedup_window_secs: u64) -> Self {
        let cap = max_entries.max(16);
        Self {
            max_entries: cap,
            window: ChronoDuration::seconds(dedup_window_secs as i64),
            seen_ids_order: VecDeque::with_capacity(cap.min(1024)),
            seen_ids_set: HashSet::with_capacity(cap.min(1024)),
            semantic_recent: HashMap::new(),
            semantic_order: VecDeque::new(),
            dropped_exact: 0,
            dropped_semantic: 0,
        }
    }

    fn check_and_insert(&mut self, exact_id: String, ev: &SecurityEvent) -> bool {
        if self.seen_ids_set.contains(&exact_id) {
            self.dropped_exact = self.dropped_exact.saturating_add(1);
            return false;
        }

        if self.seen_ids_order.len() >= self.max_entries {
            if let Some(oldest) = self.seen_ids_order.pop_front() {
                self.seen_ids_set.remove(&oldest);
            }
        }
        self.seen_ids_set.insert(exact_id.clone());
        self.seen_ids_order.push_back(exact_id);

        if self.window.num_seconds() > 0 {
            let cutoff = ev.timestamp - self.window;
            while let Some((_fp, ts)) = self.semantic_order.front() {
                if *ts >= cutoff && self.semantic_order.len() < self.max_entries {
                    break;
                }
                let (old_fp, old_ts) = self.semantic_order.pop_front().expect("non-empty");
                if self.semantic_recent.get(&old_fp) == Some(&old_ts) {
                    self.semantic_recent.remove(&old_fp);
                }
            }

            let fp = SemanticFingerprint {
                rule_id: ev
                    .metadata
                    .get("wazuh_rule_id")
                    .cloned()
                    .unwrap_or_else(|| ev.event_type.clone()),
                surface: ev.surface,
                client_ip: ev.client_ip,
                path: ev.path.clone(),
                method: ev.method.clone(),
                status_code: ev.status_code,
                username: ev.username.clone(),
            };

            if let Some(prev_ts) = self.semantic_recent.get(&fp) {
                let delta = (ev.timestamp - *prev_ts).num_milliseconds().abs();
                if delta <= self.window.num_milliseconds() {
                    self.dropped_semantic = self.dropped_semantic.saturating_add(1);
                    return false;
                }
            }

            self.semantic_recent.insert(fp.clone(), ev.timestamp);
            self.semantic_order.push_back((fp, ev.timestamp));
        }

        true
    }
}

pub struct WazuhAlertsCollector {
    config: WazuhAlertsConfig,
    dedup: Arc<Mutex<WazuhDedupCache>>,
}

impl WazuhAlertsCollector {
    pub fn new(config: WazuhAlertsConfig) -> Self {
        let dedup = Arc::new(Mutex::new(WazuhDedupCache::new(
            config.max_dedup_entries,
            config.dedup_window_secs,
        )));
        Self { config, dedup }
    }

    pub fn dedup_counts(&self) -> (u64, u64) {
        self.dedup
            .lock()
            .map(|g| (g.dropped_exact, g.dropped_semantic))
            .unwrap_or((0, 0))
    }

    /// Stateless parser for a single NDJSON line from Wazuh `alerts.json`.
    pub fn parse_line(line: &str, config: &WazuhAlertsConfig) -> Option<SecurityEvent> {
        let (ev, _) = Self::parse_line_with_id(line, config)?;
        Some(ev)
    }

    /// Stateful ingestion entry point combining NDJSON parsing with 2-tier deduplication.
    pub fn ingest_line(&self, line: &str) -> Option<SecurityEvent> {
        let (ev, exact_id) = Self::parse_line_with_id(line, &self.config)?;
        let mut guard = self.dedup.lock().ok()?;
        if guard.check_and_insert(exact_id, &ev) {
            Some(ev)
        } else {
            debug!(
                wazuh_id = %ev.metadata.get("wazuh_alert_id").map(String::as_str).unwrap_or("-"),
                rule_id = %ev.metadata.get("wazuh_rule_id").map(String::as_str).unwrap_or("-"),
                "deduplicated wazuh alert"
            );
            None
        }
    }

    fn parse_line_with_id(
        line: &str,
        config: &WazuhAlertsConfig,
    ) -> Option<(SecurityEvent, String)> {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            return None;
        }
        let v: Value = serde_json::from_str(trimmed).ok()?;
        let rule = v.get("rule")?;

        let rule_level = extract_u64(rule, &["level"]).unwrap_or(0).min(255) as u8;
        if rule_level < config.min_rule_level {
            return None;
        }

        let rule_id = extract_str_or_num(rule, &["id"]).unwrap_or_else(|| "unknown".to_string());
        let description = extract_str(rule, &["description"])
            .unwrap_or_else(|| format!("Wazuh alert rule {rule_id}"));
        let groups = extract_string_array(rule.get("groups"));
        let mitre_ids = extract_string_array(rule.get("mitre").and_then(|m| m.get("id")));

        let alert_id = extract_str_or_num(&v, &["id"]);
        let exact_dedup_key = alert_id.clone().unwrap_or_else(|| {
            let digest = Sha256::digest(trimmed.as_bytes());
            format!("sha256:{}", hex::encode(digest))
        });

        let timestamp = extract_str(&v, &["timestamp", "@timestamp"])
            .and_then(|ts| parse_wazuh_timestamp(&ts))
            .unwrap_or_else(Utc::now);

        let decoder_name = v
            .get("decoder")
            .and_then(|d| extract_str(d, &["name"]))
            .unwrap_or_default();
        let location = extract_str(&v, &["location"]).unwrap_or_default();
        let full_log = extract_str(&v, &["full_log"]).unwrap_or_default();
        let full_log_json: Option<Value> = {
            let fl = full_log.trim();
            if fl.starts_with('{') {
                serde_json::from_str(fl).ok()
            } else {
                None
            }
        };

        let data = v.get("data");
        let syscheck = v.get("syscheck");

        let peer_ip = extract_peer_ip(&v, data, full_log_json.as_ref(), &full_log);
        let client_ip = if config.trust_cloudflare_header {
            let headers = collect_proxy_headers(data, full_log_json.as_ref());
            resolve_client_ip(peer_ip, &headers, &config.trusted_proxies)
        } else {
            peer_ip
        };

        let (mut path, mut method, mut status_code, user_agent) =
            extract_http_fields(data, full_log_json.as_ref(), &full_log);

        let username = data
            .and_then(|d| extract_str(d, &["dstuser", "srcuser", "user", "username"]))
            .or_else(|| {
                full_log_json
                    .as_ref()
                    .and_then(|j| extract_str(j, &["username", "user"]))
            });

        let has_group = |candidates: &[&str]| -> bool {
            groups
                .iter()
                .any(|g| candidates.iter().any(|c| g.eq_ignore_ascii_case(c)))
        };

        let (surface, event_type) = if syscheck.is_some() || has_group(&["syscheck"]) {
            let sc_path = syscheck
                .and_then(|sc| extract_str(sc, &["path"]))
                .or_else(|| path.take());
            path = sc_path;
            let sc_event = syscheck
                .and_then(|sc| extract_str(sc, &["event"]))
                .unwrap_or_else(|| "modified".to_string());
            let ev_type = match sc_event.to_ascii_lowercase().as_str() {
                "added" | "created" => "fim_created".to_string(),
                "deleted" | "removed" => "fim_deleted".to_string(),
                _ => "fim_modified".to_string(),
            };
            (Surface::Fim, ev_type)
        } else if has_group(&[
            "sshd",
            "pam",
            "authentication_failed",
            "authentication_failures",
            "invalid_login",
            "authentication_success",
            "syslog_sshd",
        ]) || decoder_name.eq_ignore_ascii_case("sshd")
        {
            let is_failure = has_group(&[
                "authentication_failed",
                "authentication_failures",
                "invalid_login",
            ]) || RE_AUTH_FAILURE_DESC.is_match(&description)
                || RE_AUTH_FAILURE_DESC.is_match(&full_log);
            let ev_type = if is_failure {
                "ssh_auth_failure".to_string()
            } else {
                format!("wazuh_rule_{rule_id}")
            };
            (Surface::Auth, ev_type)
        } else if has_group(&[
            "web",
            "accesslog",
            "nginx",
            "apache",
            "web_scan",
            "web-log",
            "canary",
            "artex_canary",
        ]) || decoder_name.to_ascii_lowercase().contains("web")
            || location.to_ascii_lowercase().contains("nginx")
            || location.to_ascii_lowercase().contains("access.log")
            || (path.is_some() && (method.is_some() || status_code.is_some()))
        {
            if status_code.is_none() {
                status_code = data
                    .and_then(|d| extract_u64(d, &["id"]))
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|c| (100..=599).contains(c));
            }
            let is_canary = has_group(&["canary", "artex_canary"])
                || path.as_deref().is_some_and(|p| {
                    config
                        .canary_paths
                        .iter()
                        .any(|canary| p.starts_with(canary))
                });
            let ev_type = if is_canary {
                "canary_hit".to_string()
            } else {
                format!("wazuh_rule_{rule_id}")
            };
            (Surface::Http, ev_type)
        } else if has_group(&[
            "docker",
            "rootcheck",
            "sca",
            "osquery",
            "audit",
            "vulnerability-detector",
        ]) || decoder_name.to_ascii_lowercase().starts_with("docker")
        {
            let docker_action = data
                .and_then(|d| extract_str(d, &["action", "Action"]))
                .or_else(|| {
                    data.and_then(|d| d.get("docker"))
                        .and_then(|dk| extract_str(dk, &["Action", "action"]))
                });
            let ev_type = match docker_action
                .as_deref()
                .and_then(|a| a.split(':').next())
                .map(str::trim)
            {
                Some("exec_start") => "docker_exec_start".to_string(),
                Some("attach") => "docker_attach".to_string(),
                Some("oom") => "docker_oom".to_string(),
                _ => format!("wazuh_rule_{rule_id}"),
            };
            (Surface::Host, ev_type)
        } else if client_ip.is_some() {
            // Non-HTTP network/firewall/IDS alert with external IP
            method = None;
            (Surface::Net, format!("wazuh_rule_{rule_id}"))
        } else {
            method = None;
            (Surface::Host, format!("wazuh_rule_{rule_id}"))
        };

        let severity = map_wazuh_level(rule_level);
        let summary = if full_log.is_empty() {
            format!(
                "[Wazuh #{rule_id} L{rule_level}] {description} (path={})",
                path.as_deref().unwrap_or("-")
            )
        } else {
            format!("[Wazuh #{rule_id} L{rule_level}] {description} | {full_log}")
        };

        let mut ev = SecurityEvent::new(surface, "wazuh_alerts", severity, event_type, summary);
        ev.timestamp = timestamp;
        ev.client_ip = client_ip;
        ev.path = path;
        ev.method = method;
        ev.status_code = status_code;
        ev.user_agent = user_agent;
        ev.username = username;

        if let Some(id) = alert_id {
            ev.metadata.insert("wazuh_alert_id".into(), id);
        }
        ev.metadata.insert("wazuh_rule_id".into(), rule_id);
        ev.metadata
            .insert("wazuh_rule_level".into(), rule_level.to_string());
        if !groups.is_empty() {
            ev.metadata
                .insert("wazuh_groups".into(), groups.join(","));
        }
        if !mitre_ids.is_empty() {
            ev.metadata
                .insert("wazuh_mitre_ids".into(), mitre_ids.join(","));
        }
        if let Some(agent) = v.get("agent") {
            if let Some(agent_name) = extract_str_or_num(agent, &["name", "id"]) {
                ev.metadata.insert("wazuh_agent".into(), agent_name);
            }
        }
        if !decoder_name.is_empty() {
            ev.metadata.insert("wazuh_decoder".into(), decoder_name);
        }
        if !location.is_empty() {
            ev.metadata.insert("wazuh_location".into(), location);
        }

        Some((ev, exact_dedup_key))
    }
}

fn map_wazuh_level(level: u8) -> Severity {
    match level {
        12..=u8::MAX => Severity::Critical,
        8..=11 => Severity::High,
        5..=7 => Severity::Medium,
        _ => Severity::Low,
    }
}

fn parse_wazuh_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f%z") {
        return Some(dt.with_timezone(&Utc));
    }
    None
}

/// Collects proxy headers from structured fields. `full_log` free text is deliberately excluded: it
/// embeds attacker-controlled values such as the User-Agent.
fn collect_proxy_headers(data: Option<&Value>, full_log_json: Option<&Value>) -> ProxyHeaders {
    let nested = data.and_then(|d| d.get("request")).and_then(|r| r.get("headers"));
    let values = |keys: &[&str], name: &str| {
        [
            data.and_then(|d| extract_str(d, keys)),
            nested.and_then(|h| extract_header_ci(h, name)),
            full_log_json.and_then(|j| extract_str(j, keys)),
        ]
        .into_iter()
        .flatten()
    };
    let cf_keys = ["cf_connecting_ip", "CF-Connecting-IP", "cf-connecting-ip"];
    let mut headers = ProxyHeaders {
        cf_connecting_ip: values(&cf_keys, "cf-connecting-ip").next(),
        ..Default::default()
    };
    headers.single.extend(values(&["true_client_ip"], "true-client-ip"));
    headers.single.extend(values(&["x_real_ip"], "x-real-ip"));
    let xff_keys = ["x_forwarded_for", "X-Forwarded-For"];
    headers.forwarded_for = data
        .and_then(|d| extract_str(d, &xff_keys))
        .or_else(|| nested.and_then(|h| extract_header_ci(h, "x-forwarded-for")))
        .or_else(|| full_log_json.and_then(|j| extract_str(j, &xff_keys)));
    headers
}

/// Address of the directly connected peer as reported by Wazuh or by the embedded log.
fn extract_peer_ip(
    root: &Value,
    data: Option<&Value>,
    full_log_json: Option<&Value>,
    full_log: &str,
) -> Option<IpAddr> {
    let direct_keys = [
        "srcip",
        "src_ip",
        "client_ip",
        "remote_ip",
        "remote_addr",
        "ipAddress",
    ];
    if let Some(ip) = data
        .and_then(|d| extract_str(d, &direct_keys))
        .and_then(|s| parse_ip_str(&s))
    {
        return Some(ip);
    }
    if let Some(ip) = data
        .and_then(|d| d.get("win"))
        .and_then(|w| w.get("eventdata"))
        .and_then(|ed| extract_str(ed, &["ipAddress", "srcip"]))
        .and_then(|s| parse_ip_str(&s))
    {
        return Some(ip);
    }
    // Intentionally never inspect `root["agent"]["ip"]` (victim node IP, not attacker IP).
    if let Some(ip) = extract_str(root, &["srcip", "client_ip"]).and_then(|s| parse_ip_str(&s)) {
        return Some(ip);
    }
    if let Some(ip) = full_log_json
        .and_then(|j| extract_str(j, &direct_keys))
        .and_then(|s| parse_ip_str(&s))
    {
        return Some(ip);
    }
    if let Some(ip) = RE_CLF_FALLBACK
        .captures(full_log)
        .and_then(|c| c.get(1))
        .and_then(|m| parse_ip_str(m.as_str()))
    {
        return Some(ip);
    }

    None
}

fn is_http_verb(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "TRACE" | "CONNECT"
    )
}

fn extract_http_fields(
    data: Option<&Value>,
    full_log_json: Option<&Value>,
    full_log: &str,
) -> (Option<String>, Option<String>, Option<u16>, Option<String>) {
    let mut path = data
        .and_then(|d| extract_str(d, &["url", "uri", "request_uri", "path"]))
        .or_else(|| {
            full_log_json.and_then(|j| extract_str(j, &["uri", "url", "request_uri", "path"]))
        });

    let mut method = data
        .and_then(|d| extract_str(d, &["method", "http_method"]))
        .or_else(|| {
            data.and_then(|d| extract_str(d, &["protocol"]))
                .filter(|p| is_http_verb(p))
        })
        .or_else(|| full_log_json.and_then(|j| extract_str(j, &["method"])));

    let mut status_code = data
        .and_then(|d| extract_u64(d, &["status", "status_code", "http_status"]))
        .or_else(|| full_log_json.and_then(|j| extract_u64(j, &["status", "status_code"])))
        .and_then(|n| u16::try_from(n).ok())
        .filter(|c| (100..=599).contains(c));

    let mut user_agent = data
        .and_then(|d| extract_str(d, &["user_agent", "http_user_agent", "userAgent"]))
        .or_else(|| {
            data.and_then(|d| d.get("request"))
                .and_then(|r| r.get("headers"))
                .and_then(|h| extract_header_ci(h, "user-agent"))
        })
        .or_else(|| full_log_json.and_then(|j| extract_str(j, &["user_agent", "http_user_agent"])));

    if path.is_none() && full_log_json.is_none() {
        if let Some(caps) = RE_CLF_FALLBACK.captures(full_log) {
            if method.is_none() {
                method = caps.get(2).map(|m| m.as_str().to_string());
            }
            path = caps.get(3).map(|m| m.as_str().to_string());
            if status_code.is_none() {
                status_code = caps.get(4).and_then(|m| m.as_str().parse::<u16>().ok());
            }
            if user_agent.is_none() {
                user_agent = caps
                    .get(5)
                    .map(|m| m.as_str().to_string())
                    .filter(|s| !s.is_empty());
            }
        }
    }

    (path, method, status_code, user_agent)
}

fn extract_str(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(|val| val.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_str_or_num(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(s) = val.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            } else if let Some(n) = val.as_u64() {
                return Some(n.to_string());
            } else if let Some(n) = val.as_i64() {
                return Some(n.to_string());
            }
        }
    }
    None
}

fn extract_u64(v: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(n) = val.as_u64() {
                return Some(n);
            }
            if let Some(s) = val.as_str() {
                if let Ok(n) = s.trim().parse::<u64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn extract_string_array(v: Option<&Value>) -> Vec<String> {
    let Some(arr) = v.and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|x| x.as_str().map(str::trim))
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn extract_header_ci(headers: &Value, target: &str) -> Option<String> {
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
impl Collector for WazuhAlertsCollector {
    fn name(&self) -> &str {
        "wazuh_alerts"
    }

    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()> {
        let cfg = self.config.clone();
        let dedup = self.dedup.clone();
        tail_lines(
            &self.config.path,
            self.config.start_at_end,
            Duration::from_millis(self.config.poll_interval_ms.max(25)),
            move |line| {
                let tx = tx.clone();
                let cfg = cfg.clone();
                let dedup = dedup.clone();
                Box::pin(async move {
                    if let Some((ev, exact_id)) = Self::parse_line_with_id(&line, &cfg) {
                        let should_emit = dedup
                            .lock()
                            .map(|mut g| g.check_and_insert(exact_id, &ev))
                            .unwrap_or(true);
                        if should_emit && tx.send(ev).await.is_err() {
                            warn!("event channel closed, stopping wazuh_alerts collector");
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
    use std::net::Ipv4Addr;

    #[test]
    fn parses_wazuh_web_canary_alert_with_real_cf_ip_and_ignores_agent_ip() {
        let cfg = WazuhAlertsConfig::default();
        let line = r#"{
            "timestamp":"2026-12-25T14:30:01.123+0000",
            "id":"1735137001.1001",
            "rule":{"level":10,"description":"ARTEX canary touched","id":"100501","groups":["local","web","accesslog","artex"],"mitre":{"id":["T1595.002"]}},
            "agent":{"id":"001","name":"victim-nginx","ip":"10.10.0.20"},
            "decoder":{"name":"json"},
            "location":"/var/log/nginx/access.log",
            "data":{"remote_ip":"172.18.0.2","cf_connecting_ip":"198.51.100.77","method":"GET","uri":"/.env","status":"404","user_agent":"ARTEX-Worker/0.7.2"},
            "full_log":"{\"remote_ip\":\"172.18.0.2\",\"cf_connecting_ip\":\"198.51.100.77\",\"method\":\"GET\",\"uri\":\"/.env\",\"status\":404,\"user_agent\":\"ARTEX-Worker/0.7.2\"}"
        }"#;

        let ev = WazuhAlertsCollector::parse_line(&line.replace('\n', ""), &cfg).unwrap();
        assert_eq!(ev.surface, Surface::Http);
        assert_eq!(ev.event_type, "canary_hit");
        assert_eq!(ev.severity, Severity::High);
        assert_eq!(
            ev.client_ip,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );
        assert_eq!(ev.path.as_deref(), Some("/.env"));
        assert_eq!(ev.method.as_deref(), Some("GET"));
        assert_eq!(ev.status_code, Some(404));
        assert_eq!(ev.user_agent.as_deref(), Some("ARTEX-Worker/0.7.2"));
        assert_eq!(
            ev.metadata.get("wazuh_rule_id").map(String::as_str),
            Some("100501")
        );
        assert_eq!(
            ev.metadata.get("wazuh_mitre_ids").map(String::as_str),
            Some("T1595.002")
        );
    }

    fn client_ip_of(alert: Value) -> Option<String> {
        WazuhAlertsCollector::parse_line(&alert.to_string(), &WazuhAlertsConfig::default())
            .unwrap()
            .client_ip
            .map(|ip| ip.to_string())
    }

    #[test]
    fn proxy_headers_inside_free_text_never_override_srcip() {
        // Default nginx decoder: only `srcip` is structured, the User-Agent stays in full_log.
        for forged in ["198.51.100.200", "127.0.0.1"] {
            for header in ["cf-connecting-ip", "X-Forwarded-For"] {
                let alert = serde_json::json!({
                    "rule": {"level": 5, "id": "31101", "groups": ["web", "accesslog"]},
                    "decoder": {"name": "web-accesslog"},
                    "data": {"srcip": "203.0.113.42", "protocol": "GET", "url": "/.env", "id": "404"},
                    "full_log": format!(
                        "203.0.113.42 - - [25/Dec/2026:16:00:00 +0000] \"GET /.env HTTP/1.1\" 404 9 \"-\" \"{header}: {forged}\""
                    ),
                });
                assert_eq!(client_ip_of(alert).as_deref(), Some("203.0.113.42"));
            }
        }
    }

    #[test]
    fn structured_proxy_headers_require_a_trusted_peer() {
        let alert = |peer: &str| {
            serde_json::json!({
                "rule": {"level": 10, "id": "100501", "groups": ["web"]},
                "data": {"remote_ip": peer, "cf_connecting_ip": "198.51.100.77", "uri": "/.env"},
            })
        };
        // Direct connection to the origin: the header is attacker input.
        assert_eq!(client_ip_of(alert("203.0.113.42")).as_deref(), Some("203.0.113.42"));
        // Docker/cloudflared and the Cloudflare edge are trusted to set it.
        assert_eq!(client_ip_of(alert("172.18.0.2")).as_deref(), Some("198.51.100.77"));
        assert_eq!(client_ip_of(alert("162.158.10.1")).as_deref(), Some("198.51.100.77"));
    }

    #[test]
    fn parses_sshd_and_syscheck_fim_alerts_without_confusing_agent_ip() {
        let cfg = WazuhAlertsConfig::default();

        let ssh_line = r#"{"timestamp":"2026-12-25T14:31:00.000-0600","id":"1735137060.200","rule":{"level":8,"description":"sshd: authentication failed","id":"5716","groups":["syslog","sshd","authentication_failed"]},"agent":{"id":"001","name":"victim","ip":"10.10.0.20"},"decoder":{"name":"sshd"},"data":{"srcip":"203.0.113.55","dstuser":"admin"},"full_log":"Dec 25 14:31:00 victim sshd[99]: Failed password for invalid user admin from 203.0.113.55 port 44222 ssh2"}"#;
        let ssh_ev = WazuhAlertsCollector::parse_line(ssh_line, &cfg).unwrap();
        assert_eq!(ssh_ev.surface, Surface::Auth);
        assert_eq!(ssh_ev.event_type, "ssh_auth_failure");
        assert_eq!(
            ssh_ev.client_ip,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)))
        );
        assert_eq!(ssh_ev.username.as_deref(), Some("admin"));

        let fim_line = r#"{"timestamp":"2026-12-25T14:32:00.000Z","id":"1735137120.300","rule":{"level":12,"description":"Integrity checksum changed","id":"550","groups":["ossec","syscheck"]},"agent":{"id":"001","name":"victim","ip":"10.10.0.20"},"syscheck":{"path":"/etc/ssh/sshd_config","event":"modified"},"full_log":"File '/etc/ssh/sshd_config' modified"}"#;
        let fim_ev = WazuhAlertsCollector::parse_line(fim_line, &cfg).unwrap();
        assert_eq!(fim_ev.surface, Surface::Fim);
        assert_eq!(fim_ev.event_type, "fim_modified");
        assert_eq!(fim_ev.severity, Severity::Critical);
        assert_eq!(fim_ev.client_ip, None, "agent.ip must never leak as client_ip");
        assert_eq!(fim_ev.path.as_deref(), Some("/etc/ssh/sshd_config"));
    }

    #[test]
    fn enforces_min_level_and_two_tier_deduplication() {
        let collector = WazuhAlertsCollector::new(WazuhAlertsConfig {
            min_rule_level: 5,
            dedup_window_secs: 3,
            ..Default::default()
        });

        let low_noise = r#"{"timestamp":"2026-12-25T14:35:00.000Z","id":"1.1","rule":{"level":2,"description":"Low info","id":"1002","groups":["syslog"]}}"#;
        assert!(collector.ingest_line(low_noise).is_none());

        let alert_a = r#"{"timestamp":"2026-12-25T14:35:01.000Z","id":"10.1","rule":{"level":10,"description":"Web scan","id":"31151","groups":["web","web_scan"]},"data":{"srcip":"198.51.100.9","url":"/api/v1/users","protocol":"GET","id":"404"}}"#;
        assert!(collector.ingest_line(alert_a).is_some());

        // Tier 1: Exact same Wazuh alert ID -> dropped
        assert!(collector.ingest_line(alert_a).is_none());

        // Tier 2: Different alert ID within 3s semantic window for identical tuple -> dropped
        let alert_b_dup = r#"{"timestamp":"2026-12-25T14:35:02.500Z","id":"10.2","rule":{"level":10,"description":"Web scan","id":"31151","groups":["web","web_scan"]},"data":{"srcip":"198.51.100.9","url":"/api/v1/users","protocol":"GET","id":"404"}}"#;
        assert!(collector.ingest_line(alert_b_dup).is_none());

        // Different path within same second -> NOT dropped
        let alert_c_distinct = r#"{"timestamp":"2026-12-25T14:35:02.600Z","id":"10.3","rule":{"level":10,"description":"Web scan","id":"31151","groups":["web","web_scan"]},"data":{"srcip":"198.51.100.9","url":"/api/v1/admin","protocol":"GET","id":"403"}}"#;
        assert!(collector.ingest_line(alert_c_distinct).is_some());

        // Same tuple AFTER 3s window expires -> emitted again
        let alert_d_after_window = r#"{"timestamp":"2026-12-25T14:35:06.000Z","id":"10.4","rule":{"level":10,"description":"Web scan","id":"31151","groups":["web","web_scan"]},"data":{"srcip":"198.51.100.9","url":"/api/v1/users","protocol":"GET","id":"404"}}"#;
        assert!(collector.ingest_line(alert_d_after_window).is_some());

        assert_eq!(collector.dedup_counts(), (1, 1));
    }
}

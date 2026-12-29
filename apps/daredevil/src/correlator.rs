use crate::config::{CompiledRule, MatchRule};
use chrono::{DateTime, Duration, Utc};
use dd_domain::ports::{AuditEntry, NotificationMessage, Notifier, StateStore};
use dd_domain::{canonicalize_http_target, Incident, PolicyEngine, SecurityEvent, Surface};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;

const MAX_WINDOW_EVENTS_PER_KEY: usize = 256;
const MAX_TRACKED_KEYS: usize = 4096;
/// Events dropped by the allowlist leave at most one audit row per IP and rule in this window.
const ALLOWLIST_AUDIT_WINDOW_SECS: i64 = 300;

#[derive(Debug, Clone)]
struct WindowSample {
    timestamp: DateTime<Utc>,
    path: Option<String>,
    status_code: Option<u16>,
}

pub struct CorrelatorActor {
    store: Arc<dyn StateStore>,
    notifier: Arc<dyn Notifier>,
    policy: PolicyEngine,
    rules: Vec<CompiledRule>,
    windows: HashMap<(Option<IpAddr>, String), VecDeque<WindowSample>>,
    cooldowns: HashMap<(Option<IpAddr>, String), DateTime<Utc>>,
    dispatcher_tx: Option<mpsc::Sender<(Uuid, String)>>,
}

impl CorrelatorActor {
    pub fn new(
        store: Arc<dyn StateStore>,
        notifier: Arc<dyn Notifier>,
        policy: PolicyEngine,
        rules: Vec<CompiledRule>,
    ) -> Self {
        Self {
            store,
            notifier,
            policy,
            rules,
            windows: HashMap::new(),
            cooldowns: HashMap::new(),
            dispatcher_tx: None,
        }
    }

    pub fn with_dispatcher_tx(mut self, tx: mpsc::Sender<(Uuid, String)>) -> Self {
        self.dispatcher_tx = Some(tx);
        self
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<SecurityEvent>) {
        while let Some(event) = rx.recv().await {
            if let Err(e) = self.process_event(&event).await {
                warn!(error = %e, event_id = %event.id, "correlator failed processing event");
            }
        }
        info!("correlator event channel closed, shutting down cleanly");
    }

    pub async fn process_event(&mut self, event: &SecurityEvent) -> Result<(), String> {
        if event.client_ip.is_none() && !matches!(event.surface, Surface::Fim | Surface::Host) {
            return Ok(());
        }

        if self.windows.len() > MAX_TRACKED_KEYS {
            self.prune_windows(event.timestamp);
        }

        if let Some(ip) = event.client_ip.filter(|ip| self.policy.is_allowlisted(*ip)) {
            debug!(%ip, event_type = %event.event_type, "ignoring event from allowlisted IP");
            return self.audit_allowlisted(ip, event).await;
        }

        let rules_snapshot = self.rules.clone();
        for compiled in &rules_snapshot {
            if compiled.rule.surface != event.surface {
                continue;
            }
            if self.evaluate_rule(event.client_ip, compiled, event) {
                self.handle_match(event.client_ip, compiled, event).await?;
            }
        }
        Ok(())
    }

    /// Leaves a trace of an event dropped by the allowlist, under each rule it would have fired, or
    /// under no rule (`rule_id: null`). It never opens an incident nor notifies.
    async fn audit_allowlisted(&mut self, ip: IpAddr, event: &SecurityEvent) -> Result<(), String> {
        let rules_snapshot = self.rules.clone();
        let mut fired: Vec<Option<&str>> = Vec::new();
        for compiled in &rules_snapshot {
            if compiled.rule.surface == event.surface
                && self.evaluate_rule(Some(ip), compiled, event)
            {
                fired.push(Some(&compiled.rule.id));
            }
        }
        if fired.is_empty() {
            fired.push(None);
        }

        let network = self
            .policy
            .config()
            .immutable_allowlist
            .iter()
            .find(|net| net.contains(&ip.to_canonical()))
            .map(ToString::to_string);

        for rule_id in fired {
            // `handle_match` never sees allowlisted IPs, so these keys do not clash with its own.
            let key = (Some(ip), rule_id.unwrap_or_default().to_string());
            if self
                .cooldowns
                .get(&key)
                .is_some_and(|until| event.timestamp < *until)
            {
                continue;
            }
            self.store
                .record_audit(&AuditEntry {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    incident_id: None,
                    actor: "correlator".into(),
                    event: "event_allowlisted".into(),
                    details_json: serde_json::json!({
                        "ip": ip.to_string(),
                        "rule_id": rule_id,
                        "allowlist": network,
                        "event_type": event.event_type,
                        "source": event.source,
                    })
                    .to_string(),
                })
                .await?;
            let until = event.timestamp + Duration::seconds(ALLOWLIST_AUDIT_WINDOW_SECS);
            self.cooldowns.insert(key, until);
        }
        Ok(())
    }

    fn evaluate_rule(
        &mut self,
        ip: Option<IpAddr>,
        compiled: &CompiledRule,
        event: &SecurityEvent,
    ) -> bool {
        let key = (ip, compiled.rule.id.clone());
        match &compiled.rule.match_rule {
            MatchRule::CanaryHit => ip.is_some() && event.event_type == "canary_hit",
            MatchRule::HttpAdaptiveProbe {
                window_secs,
                min_error_responses,
                min_distinct_paths,
            } => {
                if ip.is_none() || !event.status_code.is_some_and(|c| c >= 400) {
                    return false;
                }
                let q = self.windows.entry(key).or_default();
                push_bounded_sample(
                    q,
                    WindowSample {
                        timestamp: event.timestamp,
                        path: event.path.clone(),
                        status_code: event.status_code,
                    },
                    event.timestamp - Duration::seconds(*window_secs as i64),
                );
                let error_count = q
                    .iter()
                    .filter(|s| s.status_code.is_some_and(|c| c >= 400))
                    .count();
                let distinct_paths: HashSet<&str> =
                    q.iter().filter_map(|s| s.path.as_deref()).collect();
                error_count >= *min_error_responses && distinct_paths.len() >= *min_distinct_paths
            }
            MatchRule::PatternMatch {
                min_hits,
                window_secs,
                ..
            } => {
                if ip.is_none() {
                    return false;
                }
                let canonical_path = event
                    .path
                    .as_deref()
                    .map(canonicalize_http_target)
                    .unwrap_or_default();
                let haystack = format!(
                    "{} {} {} {}",
                    canonical_path,
                    event.path.as_deref().unwrap_or(""),
                    event.user_agent.as_deref().unwrap_or(""),
                    event.raw_summary
                );
                if !compiled
                    .compiled_patterns
                    .iter()
                    .any(|re| re.is_match(&haystack))
                {
                    return false;
                }
                let q = self.windows.entry(key).or_default();
                push_bounded_sample(
                    q,
                    WindowSample {
                        timestamp: event.timestamp,
                        path: event.path.clone(),
                        status_code: event.status_code,
                    },
                    event.timestamp - Duration::seconds(*window_secs as i64),
                );
                q.len() >= *min_hits
            }
            MatchRule::SshBruteForce {
                window_secs,
                min_failures,
            } => {
                if ip.is_none() || event.surface != Surface::Auth || event.event_type != "ssh_auth_failure" {
                    return false;
                }
                let q = self.windows.entry(key).or_default();
                push_bounded_sample(
                    q,
                    WindowSample {
                        timestamp: event.timestamp,
                        path: None,
                        status_code: None,
                    },
                    event.timestamp - Duration::seconds(*window_secs as i64),
                );
                q.len() >= *min_failures
            }
            MatchRule::FimChange => event.surface == Surface::Fim,
            MatchRule::HostAnomaly { event_types } => {
                event.surface == Surface::Host
                    && event_types.iter().any(|t| t == &event.event_type)
            }
            MatchRule::WazuhAlert {
                rule_ids,
                groups,
                min_level,
                min_hits,
                window_secs,
            } => {
                if event.source != "wazuh_alerts" {
                    return false;
                }
                let ev_level = event
                    .metadata
                    .get("wazuh_rule_level")
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(0);
                if ev_level < *min_level {
                    return false;
                }
                if !rule_ids.is_empty() {
                    let matched_id = event
                        .metadata
                        .get("wazuh_rule_id")
                        .is_some_and(|id| rule_ids.iter().any(|r| r == id));
                    if !matched_id {
                        return false;
                    }
                }
                if !groups.is_empty() {
                    let ev_groups = event
                        .metadata
                        .get("wazuh_groups")
                        .map(String::as_str)
                        .unwrap_or("");
                    let matched_group = ev_groups.split(',').any(|g| {
                        let trimmed = g.trim();
                        groups
                            .iter()
                            .any(|want| want.eq_ignore_ascii_case(trimmed))
                    });
                    if !matched_group {
                        return false;
                    }
                }
                let q = self.windows.entry(key).or_default();
                push_bounded_sample(
                    q,
                    WindowSample {
                        timestamp: event.timestamp,
                        path: event.path.clone(),
                        status_code: event.status_code,
                    },
                    event.timestamp - Duration::seconds((*window_secs).max(1) as i64),
                );
                q.len() >= (*min_hits).max(1)
            }
        }
    }

    async fn handle_match(
        &mut self,
        ip: Option<IpAddr>,
        compiled: &CompiledRule,
        event: &SecurityEvent,
    ) -> Result<(), String> {
        let rule = &compiled.rule;
        let key = (ip, rule.id.clone());

        // The incident may change or close between both calls: `coalesce_event` works on what is
        // stored by then, not on the copy read here.
        let active = self
            .store
            .find_active_incident_by_key(ip, &rule.id)
            .await?;
        let coalesced = match active {
            Some(existing) => self.store.coalesce_event(existing.id, event).await?,
            None => None,
        };
        if let Some(existing) = coalesced {
            let within_cooldown = self
                .cooldowns
                .get(&key)
                .is_some_and(|until| event.timestamp < *until);
            if within_cooldown {
                debug!(incident_id = %existing.id, ?ip, rule = %rule.id, "coalesced event within cooldown");
                return Ok(());
            }
        }

        if self
            .cooldowns
            .get(&key)
            .is_some_and(|until| event.timestamp < *until)
        {
            return Ok(());
        }

        let target_label = ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "local-host".to_string());
        let summary = format!(
            "{} detected on {target_label} (rule: {}, path: {})",
            rule.name,
            rule.id,
            event.path.as_deref().unwrap_or("-")
        );
        let incident = Incident::from_event(&rule.id, rule.severity, summary, event);
        self.store.insert_incident(&incident).await?;

        if let Some(attacker_ip) = ip {
            let is_canary = matches!(rule.match_rule, MatchRule::CanaryHit);
            let score_delta = match rule.severity {
                dd_domain::Severity::Critical => 100,
                dd_domain::Severity::High => 50,
                dd_domain::Severity::Medium => 20,
                dd_domain::Severity::Low => 5,
            };
            self.store
                .record_ip_hit(attacker_ip, is_canary, score_delta, &rule.id)
                .await?;
        }

        self.store
            .record_audit(&AuditEntry {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                incident_id: Some(incident.id),
                actor: "correlator".into(),
                event: "incident_detected".into(),
                details_json: serde_json::json!({
                    "rule_id": rule.id,
                    "ip": ip.map(|i| i.to_string()),
                    "mode": format!("{:?}", self.policy.config().mode).to_lowercase(),
                    "dispatch_agent": rule.dispatch_agent,
                })
                .to_string(),
            })
            .await?;

        let cooldown_until = event.timestamp + Duration::seconds(rule.cooldown_secs as i64);
        self.cooldowns.insert(key, cooldown_until);

        let agent_note = rule
            .dispatch_agent
            .as_deref()
            .map(|a| format!("\nAgente despachado: {a}"))
            .unwrap_or_default();

        let msg = NotificationMessage {
            incident_id: Some(incident.id),
            severity: incident.severity,
            title: format!("{} ({target_label})", rule.name),
            body: format!(
                "Incidente: {}\nRegla: {}\nSuperficie: {}\nModo: {:?}\nResumen: {}{}",
                incident.id,
                rule.id,
                incident.surface,
                self.policy.config().mode,
                incident.summary,
                agent_note
            ),
            buttons: Vec::new(),
        };
        self.notifier.notify(&msg).await?;

        if let (Some(tx), Some(agent_id)) = (&self.dispatcher_tx, &rule.dispatch_agent) {
            if let Err(e) = tx.try_send((incident.id, agent_id.clone())) {
                warn!(
                    incident_id = %incident.id,
                    agent = %agent_id,
                    error = %e,
                    "failed to enqueue incident for agent dispatch"
                );
            }
        }
        Ok(())
    }

    fn prune_windows(&mut self, now: DateTime<Utc>) {
        let cutoff = now - Duration::minutes(30);
        self.windows.retain(|_, q| {
            q.back().is_some_and(|last| last.timestamp >= cutoff)
        });
        self.cooldowns.retain(|_, until| *until >= now);
    }
}

fn push_bounded_sample(
    q: &mut VecDeque<WindowSample>,
    sample: WindowSample,
    cutoff: DateTime<Utc>,
) {
    while q.front().is_some_and(|s| s.timestamp < cutoff) {
        q.pop_front();
    }
    if q.len() >= MAX_WINDOW_EVENTS_PER_KEY {
        q.pop_front();
    }
    q.push_back(sample);
}

use crate::knowledge::KnowledgeBase;
use chrono::{DateTime, Duration, Utc};
use dd_domain::ports::{Actuator, ActuatorOutcome, AuditEntry, MitigationRecord, StateStore};
use dd_domain::{
    ActionCommand, CapabilityToken, IncidentState, IncidentTarget, PolicyDecision, PolicyEngine,
    Redactor,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use tracing::warn;
use uuid::Uuid;

#[derive(Default)]
pub struct TokenStore {
    tokens: RwLock<HashMap<String, CapabilityToken>>,
}

impl TokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue(
        &self,
        incident_id: Uuid,
        allowed_tools: Vec<String>,
        incident_target: IncidentTarget,
        max_actions: u32,
        max_ttl_secs: u64,
        valid_for: Duration,
    ) -> Result<(String, CapabilityToken), String> {
        let cap = CapabilityToken::new(
            incident_id,
            allowed_tools,
            incident_target,
            max_actions,
            max_ttl_secs,
            Utc::now() + valid_for,
        );
        let secret = format!("dd_cap_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        self.tokens
            .write()
            .map_err(|_| "token store write lock poisoned".to_string())?
            .insert(secret.clone(), cap.clone());
        Ok((secret, cap))
    }

    pub fn insert_token(&self, secret: String, token: CapabilityToken) -> Result<(), String> {
        self.tokens
            .write()
            .map_err(|_| "token store write lock poisoned".to_string())?
            .insert(secret, token);
        Ok(())
    }

    pub fn inspect(&self, secret: &str) -> Result<CapabilityToken, String> {
        let now = Utc::now();
        let guard = self
            .tokens
            .read()
            .map_err(|_| "token store read lock poisoned".to_string())?;
        let cap = guard
            .get(secret)
            .ok_or_else(|| "invalid or unknown capability token".to_string())?;
        if now >= cap.expires_at {
            return Err("capability token expired".to_string());
        }
        Ok(cap.clone())
    }

    pub fn authorize_read(
        &self,
        secret: &str,
        tool: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<CapabilityToken, String> {
        let guard = self
            .tokens
            .read()
            .map_err(|_| "token store read lock poisoned".to_string())?;
        let cap = guard
            .get(secret)
            .ok_or_else(|| "invalid or unknown capability token".to_string())?;
        if now >= cap.expires_at {
            return Err("capability token expired".to_string());
        }
        if let Some(t) = tool {
            if !cap.allowed_tools.iter().any(|allowed| allowed == t) {
                return Err(format!("tool '{t}' is not authorized by capability token"));
            }
        }
        Ok(cap.clone())
    }

    pub fn authorize_and_consume(
        &self,
        secret: &str,
        action: &ActionCommand,
        now: DateTime<Utc>,
    ) -> Result<CapabilityToken, String> {
        let mut guard = self
            .tokens
            .write()
            .map_err(|_| "token store write lock poisoned".to_string())?;
        let cap = guard
            .get_mut(secret)
            .ok_or_else(|| "invalid or unknown capability token".to_string())?;
        cap.authorize(cap.incident_id, action, now)
            .map_err(|e| e.to_string())?;
        cap.record_use();
        Ok(cap.clone())
    }

    pub fn revoke(&self, secret: &str) -> bool {
        self.tokens
            .write()
            .map(|mut g| g.remove(secret).is_some())
            .unwrap_or(false)
    }

    pub fn prune_expired(&self, now: DateTime<Utc>) -> usize {
        let Ok(mut guard) = self.tokens.write() else {
            return 0;
        };
        let before = guard.len();
        guard.retain(|_, cap| cap.expires_at > now);
        before.saturating_sub(guard.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ToolCallOutcome {
    Data {
        data: Value,
    },
    Executed {
        mitigation_id: Uuid,
        actuator: String,
        external_ref: Option<String>,
        expires_at: DateTime<Utc>,
    },
    Simulated {
        actuator: String,
        target: String,
        external_ref: Option<String>,
    },
    Observed {
        reason: String,
    },
    AwaitingApproval {
        reason: String,
    },
}

pub struct BrokerEngine {
    pub store: Arc<dyn StateStore>,
    pub policy: PolicyEngine,
    pub knowledge: Arc<KnowledgeBase>,
    pub tokens: Arc<TokenStore>,
    pub actuators: HashMap<String, Arc<dyn Actuator>>,
    pub default_edge_actuator: String,
    verdicts: Arc<Mutex<HashMap<Uuid, Value>>>,
}

impl BrokerEngine {
    pub fn new(
        store: Arc<dyn StateStore>,
        policy: PolicyEngine,
        knowledge: Arc<KnowledgeBase>,
        tokens: Arc<TokenStore>,
        actuators: HashMap<String, Arc<dyn Actuator>>,
        default_edge_actuator: impl Into<String>,
    ) -> Self {
        Self {
            store,
            policy,
            knowledge,
            tokens,
            actuators,
            default_edge_actuator: default_edge_actuator.into(),
            verdicts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn get_verdict(&self, incident_id: Uuid) -> Option<Value> {
        self.verdicts
            .lock()
            .ok()
            .and_then(|m| m.get(&incident_id).cloned())
    }

    pub fn allowed_tool_schemas(&self, allowed: &[String]) -> Vec<Value> {
        crate::mcp::allowed_tool_schemas(allowed)
    }

    pub async fn revert_mitigation(
        &self,
        mitigation_id: Uuid,
        actor: &str,
    ) -> Result<MitigationRecord, String> {
        let mut mit = self
            .store
            .get_mitigation(mitigation_id)
            .await?
            .ok_or_else(|| format!("mitigation {mitigation_id} not found"))?;

        if mit.status != "active" {
            return Err(format!(
                "mitigation {mitigation_id} is not active (status={})",
                mit.status
            ));
        }

        let actuator = self
            .actuators
            .get(&mit.actuator)
            .ok_or_else(|| format!("actuator '{}' is not registered", mit.actuator))?;

        actuator
            .revert(&mit.target, mit.external_ref.as_deref())
            .await?;

        self.store
            .mark_mitigation_status(mit.id, "reverted")
            .await?;
        mit.status = "reverted".to_string();

        self.move_incident(mit.incident_id, IncidentState::RolledBack).await;

        self.audit(
            Some(mit.incident_id),
            actor,
            "mitigation_reverted",
            json!({
                "mitigation_id": mit.id,
                "actuator": mit.actuator,
                "target": mit.target,
                "external_ref": mit.external_ref,
            }),
        )
        .await?;

        Ok(mit)
    }

    pub async fn call_tool(
        &self,
        bearer: &str,
        tool_name: &str,
        args: Value,
    ) -> Result<ToolCallOutcome, String> {
        let now = Utc::now();

        match tool_name {
            "query_ip_events" => {
                let cap = self.tokens.authorize_read(bearer, Some(tool_name), now)?;
                let ip_str = req_str(&args, "ip")?;
                let ip: IpAddr = ip_str
                    .parse()
                    .map_err(|e| format!("invalid ip '{ip_str}': {e}"))?;
                let rep = self.store.get_ip_reputation(ip).await?;
                let recent = self.store.list_recent_incidents(50).await?;
                let matching: Vec<Value> = recent
                    .into_iter()
                    .filter(|inc| inc.client_ip == Some(ip))
                    .take(10)
                    .map(|inc| {
                        json!({
                            "id": inc.id,
                            "rule_id": inc.rule_id,
                            "severity": inc.severity,
                            "state": inc.state,
                            "event_count": inc.event_count,
                            "last_seen": inc.last_seen,
                            "summary": inc.summary,
                        })
                    })
                    .collect();

                self.audit(
                    Some(cap.incident_id),
                    "mcp_tool",
                    "query_ip_events",
                    json!({ "ip": ip.to_string(), "matches": matching.len() }),
                )
                .await?;

                Ok(ToolCallOutcome::Data {
                    data: json!({
                        "ip": ip.to_string(),
                        "reputation": rep,
                        "recent_incidents": matching,
                    }),
                })
            }

            "search_defense_playbook" => {
                let cap = self.tokens.authorize_read(bearer, Some(tool_name), now)?;
                let query = req_str(&args, "query")?;
                let hits: Vec<Value> = self
                    .knowledge
                    .search(&query)
                    .into_iter()
                    .take(3)
                    .map(|pb| {
                        json!({
                            "slug": pb.slug,
                            "title": pb.title,
                            "content": pb.content,
                        })
                    })
                    .collect();

                self.audit(
                    Some(cap.incident_id),
                    "mcp_tool",
                    "search_defense_playbook",
                    json!({ "query": Redactor::sanitize_str(&query), "hits": hits.len() }),
                )
                .await?;

                Ok(ToolCallOutcome::Data {
                    data: json!({ "playbooks": hits }),
                })
            }

            "escalate_to_agent" => {
                let cap = self.tokens.authorize_read(bearer, Some(tool_name), now)?;
                let target_agent = Redactor::sanitize_str(&req_str(&args, "target_agent")?);
                let summary = Redactor::sanitize_str(&req_str(&args, "summary")?);

                self.audit(
                    Some(cap.incident_id),
                    "mcp_tool",
                    "escalation_requested",
                    json!({ "target_agent": target_agent, "summary": summary }),
                )
                .await?;

                Ok(ToolCallOutcome::Data {
                    data: json!({
                        "escalated_to": target_agent,
                        "incident_id": cap.incident_id,
                    }),
                })
            }

            "submit_verdict" => {
                let cap = self.tokens.authorize_read(bearer, Some(tool_name), now)?;
                let threat_type = Redactor::sanitize_str(&req_str(&args, "threat_type")?);
                let confidence_pct = args
                    .get("confidence_pct")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| "missing integer 'confidence_pct'".to_string())?
                    .min(100);
                let summary = Redactor::sanitize_str(&req_str(&args, "summary")?);

                let verdict = json!({
                    "incident_id": cap.incident_id,
                    "threat_type": threat_type,
                    "confidence_pct": confidence_pct,
                    "summary": summary,
                    "submitted_at": now,
                });

                self.verdicts
                    .lock()
                    .map_err(|_| "verdicts mutex poisoned".to_string())?
                    .insert(cap.incident_id, verdict.clone());

                self.audit(
                    Some(cap.incident_id),
                    "mcp_tool",
                    "agent_verdict",
                    verdict.clone(),
                )
                .await?;

                Ok(ToolCallOutcome::Data { data: verdict })
            }

            "temp_ban_ip" | "challenge_ip" | "enable_tarpit" | "rate_limit_ip"
            | "isolate_container" => self.execute_defensive_tool(bearer, tool_name, args, now).await,

            other => Err(format!("unknown MCP tool '{other}'")),
        }
    }

    async fn execute_defensive_tool(
        &self,
        bearer: &str,
        tool_name: &str,
        args: Value,
        now: DateTime<Utc>,
    ) -> Result<ToolCallOutcome, String> {
        let cmd = match parse_action_command(tool_name, &args) {
            Ok(cmd) => cmd,
            Err(e) => {
                if let Ok(cap) = self.tokens.inspect(bearer) {
                    self.audit(
                        Some(cap.incident_id),
                        "capability_token",
                        "capability_denied",
                        json!({
                            "tool": tool_name,
                            "target": args.get("ip").or_else(|| args.get("container")),
                            "reason": e,
                        }),
                    )
                    .await?;
                }
                return Err(e);
            }
        };
        let cap = match self.tokens.authorize_and_consume(bearer, &cmd, now) {
            Ok(cap) => cap,
            Err(e) => {
                // An agent steered towards someone else's subject must leave a trace.
                if let Ok(inspected) = self.tokens.inspect(bearer) {
                    self.audit(
                        Some(inspected.incident_id),
                        "capability_token",
                        "capability_denied",
                        json!({
                            "tool": tool_name,
                            "target": cmd
                                .target_ip()
                                .map(|ip| ip.to_string())
                                .or_else(|| cmd.target_container().map(ToString::to_string)),
                            "reason": e,
                        }),
                    )
                    .await?;
                }
                return Err(e);
            }
        };

        let incident_target = match self.store.get_incident(cap.incident_id).await? {
            Some(incident) => incident.attributed_target(),
            None => {
                let reason = format!(
                    "incident {} is missing; mitigation is not bound to an attributed subject",
                    cap.incident_id
                );
                self.audit(
                    Some(cap.incident_id),
                    "policy_engine",
                    "policy_denied",
                    json!({ "tool": tool_name, "reason": reason }),
                )
                .await?;
                return Err(format!("policy denied: {reason}"));
            }
        };

        match self.policy.evaluate_bound(&cmd, &incident_target) {
            PolicyDecision::Deny { reason } => {
                self.audit(
                    Some(cap.incident_id),
                    "policy_engine",
                    "policy_denied",
                    json!({ "tool": tool_name, "reason": reason }),
                )
                .await?;
                Err(format!("policy denied: {reason}"))
            }
            PolicyDecision::ObserveOnly { reason } => {
                self.audit(
                    Some(cap.incident_id),
                    "policy_engine",
                    "action_observed",
                    json!({ "tool": tool_name, "reason": reason, "command": cmd }),
                )
                .await?;
                Ok(ToolCallOutcome::Observed { reason })
            }
            PolicyDecision::RequireApproval { reason } => {
                self.move_incident(cap.incident_id, IncidentState::AwaitingApproval).await;
                self.audit(
                    Some(cap.incident_id),
                    "policy_engine",
                    "action_pending_approval",
                    json!({ "tool": tool_name, "reason": reason, "command": cmd }),
                )
                .await?;
                Ok(ToolCallOutcome::AwaitingApproval { reason })
            }
            PolicyDecision::Allow => {
                let actuator_key = match &cmd {
                    ActionCommand::EnableTarpit { .. } => "tarpit",
                    ActionCommand::IsolateContainer { .. } => "docker",
                    _ => self.default_edge_actuator.as_str(),
                };
                let actuator = self.actuators.get(actuator_key).ok_or_else(|| {
                    format!("no actuator registered for '{actuator_key}'")
                })?;

                let actuator_outcome = actuator.execute(&cmd).await?;
                let ttl_secs = cmd
                    .ttl_secs()
                    .unwrap_or_else(|| self.policy.config().max_ban_ttl_secs);
                let target = cmd
                    .target_ip()
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| match &cmd {
                        ActionCommand::IsolateContainer { container, .. } => container.clone(),
                        _ => "unknown".to_string(),
                    });

                match actuator_outcome {
                    ActuatorOutcome::Simulated { external_ref } => {
                        // Dry-run never reached the kernel or runtime: audit it, but do not persist
                        // an active mitigation the reconciler would later try to remove.
                        self.audit(
                            Some(cap.incident_id),
                            "broker",
                            "action_simulated",
                            json!({
                                "simulated": true,
                                "actuator": actuator.name(),
                                "target": target,
                                "external_ref": external_ref,
                                "command": cmd,
                            }),
                        )
                        .await?;

                        Ok(ToolCallOutcome::Simulated {
                            actuator: actuator.name().to_string(),
                            target,
                            external_ref,
                        })
                    }
                    ActuatorOutcome::Applied { external_ref } => {
                        let mitigation = MitigationRecord {
                            id: Uuid::new_v4(),
                            incident_id: cap.incident_id,
                            actuator: actuator.name().to_string(),
                            action: cmd.clone(),
                            target,
                            created_at: now,
                            expires_at: now + Duration::seconds(ttl_secs as i64),
                            status: "active".to_string(),
                            external_ref: external_ref.clone(),
                        };
                        self.store.record_mitigation(&mitigation).await?;

                        self.move_incident(cap.incident_id, IncidentState::Mitigated).await;

                        self.audit(
                            Some(cap.incident_id),
                            "broker",
                            "action_executed",
                            json!({
                                "mitigation_id": mitigation.id,
                                "actuator": mitigation.actuator,
                                "external_ref": external_ref,
                                "expires_at": mitigation.expires_at,
                                "command": cmd,
                            }),
                        )
                        .await?;

                        Ok(ToolCallOutcome::Executed {
                            mitigation_id: mitigation.id,
                            actuator: mitigation.actuator,
                            external_ref: mitigation.external_ref,
                            expires_at: mitigation.expires_at,
                        })
                    }
                }
            }
        }
    }

    /// The action already took place, so a storage failure is reported and does not undo it.
    async fn move_incident(&self, id: Uuid, next: IncidentState) {
        if let Err(e) = self.store.transition_incident(id, next).await {
            warn!(incident_id = %id, state = %next, error = %e, "failed to update incident state");
        }
    }

    async fn audit(
        &self,
        incident_id: Option<Uuid>,
        actor: &str,
        event: &str,
        details: Value,
    ) -> Result<(), String> {
        self.store
            .record_audit(&AuditEntry {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                incident_id,
                actor: actor.to_string(),
                event: event.to_string(),
                details_json: details.to_string(),
            })
            .await
    }
}

fn req_str(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing or empty string field '{key}'"))
}

fn req_ip(args: &Value) -> Result<IpAddr, String> {
    let raw = req_str(args, "ip")?;
    if raw.contains('/') {
        return Err(format!(
            "target '{raw}' must be an exact IP address, not a CIDR"
        ));
    }
    raw.parse::<IpAddr>()
        .map_err(|e| format!("invalid ip '{raw}': {e}"))
}

fn req_u64(args: &Value, key: &str) -> Result<u64, String> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("missing unsigned integer field '{key}'"))
}

fn parse_action_command(tool_name: &str, args: &Value) -> Result<ActionCommand, String> {
    match tool_name {
        "temp_ban_ip" => Ok(ActionCommand::TempBanIp {
            ip: req_ip(args)?,
            ttl_secs: req_u64(args, "ttl_secs")?,
            reason: Redactor::sanitize_str(&req_str(args, "reason")?),
        }),
        "challenge_ip" => Ok(ActionCommand::ChallengeIp {
            ip: req_ip(args)?,
            ttl_secs: req_u64(args, "ttl_secs")?,
            reason: Redactor::sanitize_str(&req_str(args, "reason")?),
        }),
        "enable_tarpit" => Ok(ActionCommand::EnableTarpit {
            ip: req_ip(args)?,
            ttl_secs: req_u64(args, "ttl_secs")?,
            reason: Redactor::sanitize_str(&req_str(args, "reason")?),
        }),
        "rate_limit_ip" => {
            let rps_u64 = req_u64(args, "rps")?;
            let rps = u32::try_from(rps_u64)
                .map_err(|_| "field 'rps' exceeds u32".to_string())?;
            Ok(ActionCommand::RateLimitIp {
                ip: req_ip(args)?,
                rps,
                ttl_secs: req_u64(args, "ttl_secs")?,
                reason: Redactor::sanitize_str(&req_str(args, "reason")?),
            })
        }
        "isolate_container" => Ok(ActionCommand::IsolateContainer {
            container: Redactor::sanitize_str(&req_str(args, "container")?),
            reason: Redactor::sanitize_str(&req_str(args, "reason")?),
        }),
        _ => Err(format!("unsupported defensive tool '{tool_name}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::{MockActuator, NftablesActuator, NftablesConfig};
    use crate::reconciler::MitigationReconciler;
    use dd_domain::ports::StateStore;
    use dd_domain::{AutonomyMode, Incident, PolicyConfig, SecurityEvent, Severity, Surface};
    use dd_storage::SqliteStore;

    async fn engine_with(
        actuator_name: &str,
        actuator: Arc<dyn Actuator>,
    ) -> (BrokerEngine, Arc<SqliteStore>, Uuid, String) {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        let mut ev = SecurityEvent::new(Surface::Auth, "ssh", Severity::High, "ssh_auth_failure", "fail");
        ev.client_ip = Some(ip);
        let inc = Incident::from_event("ssh_rule", Severity::High, "synthetic ssh", &ev);
        store.insert_incident(&inc).await.unwrap();

        let tokens = Arc::new(TokenStore::new());
        let (secret, _) = tokens
            .issue(
                inc.id,
                vec!["temp_ban_ip".into()],
                IncidentTarget::ip_only(ip),
                2,
                1800,
                Duration::seconds(60),
            )
            .unwrap();

        let mut actuators = HashMap::new();
        actuators.insert(actuator_name.to_string(), actuator);
        let engine = BrokerEngine::new(
            store.clone(),
            PolicyEngine::new(PolicyConfig {
                mode: AutonomyMode::Guarded,
                ..Default::default()
            }),
            Arc::new(KnowledgeBase::default()),
            tokens,
            actuators,
            actuator_name,
        );
        (engine, store, inc.id, secret)
    }

    #[tokio::test]
    async fn dry_run_nftables_is_audited_as_simulated_and_not_counted() {
        let nft = Arc::new(NftablesActuator::new(NftablesConfig::default()).unwrap());
        let (engine, store, incident_id, secret) = engine_with("nftables", nft.clone()).await;

        let outcome = engine
            .call_tool(
                &secret,
                "temp_ban_ip",
                json!({
                    "ip": "198.51.100.42",
                    "ttl_secs": 600,
                    "reason": "synthetic dry-run"
                }),
            )
            .await
            .unwrap();

        match outcome {
            ToolCallOutcome::Simulated {
                actuator,
                target,
                external_ref,
            } => {
                assert_eq!(actuator, "nftables");
                assert_eq!(target, "198.51.100.42");
                assert_eq!(external_ref.as_deref(), Some("nft-dry:198.51.100.42"));
            }
            other => panic!("expected simulated outcome, got {other:?}"),
        }

        assert!(store.list_active_mitigations(10).await.unwrap().is_empty());
        assert!(store
            .list_expired_mitigations(Utc::now() + Duration::hours(2))
            .await
            .unwrap()
            .is_empty());
        assert_ne!(
            store.get_incident(incident_id).await.unwrap().unwrap().state,
            IncidentState::Mitigated
        );

        let audits = store.list_audit_entries(10).await.unwrap();
        let simulated = audits
            .iter()
            .find(|a| a.event == "action_simulated")
            .expect("dry-run must write a simulated audit entry");
        assert!(simulated.details_json.contains("\"simulated\":true"));
        assert!(!audits.iter().any(|a| a.event == "action_executed"));

        let mut actuators = HashMap::new();
        actuators.insert("nftables".into(), nft as Arc<dyn Actuator>);
        let reconciler = MitigationReconciler::new(store, actuators);
        assert_eq!(
            reconciler
                .reconcile_once(Utc::now() + Duration::hours(2))
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn applied_mock_actuator_is_recorded_as_executed_mitigation() {
        let mock = Arc::new(MockActuator::new());
        let (engine, store, incident_id, secret) = engine_with("mock", mock.clone()).await;

        let outcome = engine
            .call_tool(
                &secret,
                "temp_ban_ip",
                json!({
                    "ip": "198.51.100.42",
                    "ttl_secs": 600,
                    "reason": "synthetic applied"
                }),
            )
            .await
            .unwrap();

        match outcome {
            ToolCallOutcome::Executed { actuator, .. } => assert_eq!(actuator, "mock"),
            other => panic!("expected executed outcome, got {other:?}"),
        }
        assert_eq!(mock.executed.lock().unwrap().len(), 1);
        assert_eq!(store.list_active_mitigations(10).await.unwrap().len(), 1);
        assert_eq!(
            store.get_incident(incident_id).await.unwrap().unwrap().state,
            IncidentState::Mitigated
        );
        let audits = store.list_audit_entries(10).await.unwrap();
        assert!(audits.iter().any(|a| a.event == "action_executed"));
        assert!(!audits.iter().any(|a| a.event == "action_simulated"));
    }
}

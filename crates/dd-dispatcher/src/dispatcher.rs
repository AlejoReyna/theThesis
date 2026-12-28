use crate::budget::{BudgetGuard, CircuitBreaker};
use crate::manifest::{AgentManifest, RunnerKind};
use crate::runners::{CliAgentRunner, LlmApiRunner, LlmRunResult};
use chrono::{Duration, Utc};
use dd_broker::{BrokerEngine, ToolCallOutcome};
use dd_domain::ports::{AuditEntry, NotificationActionButton, NotificationMessage, Notifier};
use dd_domain::{IncidentState, Severity, Surface};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Semaphore};
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DispatchReport {
    pub incident_id: Uuid,
    pub agent_id: String,
    pub escalated_to: Option<String>,
    pub executed_mitigations: Vec<(Uuid, String)>,
    pub awaiting_approval: bool,
    pub observed_only: bool,
    pub degraded: bool,
}

pub struct AgentDispatcher {
    broker: Arc<BrokerEngine>,
    notifier: Arc<dyn Notifier>,
    manifests: HashMap<String, AgentManifest>,
    mcp_url: String,
    llm_runner: LlmApiRunner,
    semaphore: Arc<Semaphore>,
    queue_wait_timeout: std::time::Duration,
    active_incidents: Mutex<HashSet<Uuid>>,
    budget_guard: BudgetGuard,
    circuit_breaker: CircuitBreaker,
    fallback_lock: AsyncMutex<()>,
}

impl AgentDispatcher {
    pub fn new(
        broker: Arc<BrokerEngine>,
        notifier: Arc<dyn Notifier>,
        manifests: HashMap<String, AgentManifest>,
        mcp_url: impl Into<String>,
    ) -> Result<Self, String> {
        let max_concurrent = broker.policy.config().max_concurrent_agents.max(1);
        let budget_guard = BudgetGuard::from_policy(broker.policy.config());
        Ok(Self {
            broker,
            notifier,
            manifests,
            mcp_url: mcp_url.into(),
            llm_runner: LlmApiRunner::new()?,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            queue_wait_timeout: std::time::Duration::from_millis(250),
            active_incidents: Mutex::new(HashSet::new()),
            budget_guard,
            circuit_breaker: CircuitBreaker::new(3, 120),
            fallback_lock: AsyncMutex::new(()),
        })
    }

    pub fn with_queue_wait_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.queue_wait_timeout = timeout;
        self
    }

    pub async fn run_loop(self: Arc<Self>, mut rx: mpsc::Receiver<(Uuid, String)>) {
        while let Some((incident_id, agent_id)) = rx.recv().await {
            let me = self.clone();
            tokio::spawn(async move {
                match me.dispatch(incident_id, &agent_id).await {
                    Ok(rep) => {
                        info!(
                            incident_id = %rep.incident_id,
                            agent = %rep.agent_id,
                            mitigations = rep.executed_mitigations.len(),
                            degraded = rep.degraded,
                            "agent dispatch completed"
                        );
                    }
                    Err(e) => {
                        warn!(incident_id = %incident_id, agent = %agent_id, error = %e, "agent dispatch failed");
                    }
                }
            });
        }
    }

    pub async fn dispatch(
        &self,
        incident_id: Uuid,
        agent_id: &str,
    ) -> Result<DispatchReport, String> {
        {
            let mut active = self
                .active_incidents
                .lock()
                .map_err(|_| "active_incidents mutex poisoned".to_string())?;
            if !active.insert(incident_id) {
                return Err(format!("incident {incident_id} already has an active dispatch"));
            }
        }

        let res = self.dispatch_inner(incident_id, agent_id).await;

        if let Ok(mut active) = self.active_incidents.lock() {
            active.remove(&incident_id);
        }
        res
    }

    async fn dispatch_inner(
        &self,
        incident_id: Uuid,
        agent_id: &str,
    ) -> Result<DispatchReport, String> {
        let manifest = self
            .manifests
            .get(agent_id)
            .ok_or_else(|| format!("unknown agent manifest '{agent_id}'"))?
            .clone();

        // Fast pre-checks BEFORE acquiring the concurrency semaphore so exhausted-budget (`B0`)
        // or open-circuit incidents contain immediately instead of waiting behind hung LLM calls.
        let now = Utc::now();
        if let Err(reason) = self.circuit_breaker.allow_request(now) {
            return self
                .degrade_gracefully(incident_id, agent_id, &reason)
                .await;
        }

        if let Err(reason) = self
            .budget_guard
            .check_can_spend(self.broker.store.as_ref(), manifest.max_cost_usd, now)
            .await
        {
            return self
                .degrade_gracefully(incident_id, agent_id, &reason)
                .await;
        }

        // Bounded wait on LLM concurrency slots: if all agent workers remain saturated past
        // `queue_wait_timeout` (e.g. 2 hung 45s requests), contain immediately rather than stalling 90s.
        let _permit = match tokio::time::timeout(self.queue_wait_timeout, self.semaphore.acquire()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => return Err("dispatcher semaphore closed".to_string()),
            Err(_) => {
                let reason = format!(
                    "agent concurrency slots saturated after {} ms",
                    self.queue_wait_timeout.as_millis()
                );
                return self
                    .degrade_gracefully(incident_id, agent_id, &reason)
                    .await;
            }
        };

        // Re-check circuit and budget once the permit is held in case a sibling task tripped them.
        let now = Utc::now();
        if let Err(reason) = self.circuit_breaker.allow_request(now) {
            return self
                .degrade_gracefully(incident_id, agent_id, &reason)
                .await;
        }

        if let Err(reason) = self
            .budget_guard
            .check_can_spend(self.broker.store.as_ref(), manifest.max_cost_usd, now)
            .await
        {
            return self
                .degrade_gracefully(incident_id, agent_id, &reason)
                .await;
        }

        let mut run_res = match self.invoke_single(&manifest, incident_id).await {
            Ok(r) => {
                self.circuit_breaker.record_success();
                r
            }
            Err(err) => {
                self.circuit_breaker.record_failure(Utc::now());
                return self.degrade_gracefully(incident_id, agent_id, &err).await;
            }
        };

        let mut escalated_to = None;
        if let Some(esc_id) = manifest.escalation_agent.as_deref() {
            let confidence = run_res
                .verdict
                .as_ref()
                .and_then(|v| v.get("confidence_pct"))
                .and_then(|v| v.as_u64())
                .unwrap_or(100);

            if confidence < u64::from(manifest.escalation_confidence_threshold) {
                if let Some(esc_manifest) = self.manifests.get(esc_id) {
                    match self.invoke_single(esc_manifest, incident_id).await {
                        Ok(esc_res) => {
                            escalated_to = Some(esc_id.to_string());
                            run_res
                                .executed_mitigations
                                .extend(esc_res.executed_mitigations);
                            run_res.awaiting_approval |= esc_res.awaiting_approval;
                            run_res.observed_only |= esc_res.observed_only;
                            if esc_res.verdict.is_some() {
                                run_res.verdict = esc_res.verdict;
                            }
                        }
                        // The first agent deferred the decision and the second cannot take it.
                        Err(err) if run_res.executed_mitigations.is_empty() => {
                            return self.degrade_gracefully(incident_id, esc_id, &err).await;
                        }
                        Err(err) => {
                            warn!(incident_id = %incident_id, agent = esc_id, error = %err, "escalation failed");
                        }
                    }
                }
            }
        }

        let mut buttons = vec![NotificationActionButton {
            label: "Ver Dossier".into(),
            callback_data: format!("dossier:{incident_id}"),
        }];
        if let Some((mit_id, _)) = run_res.executed_mitigations.first() {
            buttons.insert(
                0,
                NotificationActionButton {
                    label: "Revertir".into(),
                    callback_data: format!("revert:{mit_id}"),
                },
            );
        }
        if run_res.awaiting_approval {
            buttons.insert(
                0,
                NotificationActionButton {
                    label: "Aprobar".into(),
                    callback_data: format!("approve:{incident_id}"),
                },
            );
        }

        let verdict_summary = run_res
            .verdict
            .as_ref()
            .and_then(|v| v.get("summary"))
            .and_then(|v| v.as_str())
            .unwrap_or("Análisis agéntico completado");

        let msg = NotificationMessage {
            incident_id: Some(incident_id),
            severity: Severity::High,
            title: format!("Agente '{agent_id}' completó análisis"),
            body: format!(
                "Incidente: {incident_id}\nMitigaciones ejecutadas: {}\nEscalado a: {}\nVeredicto: {verdict_summary}",
                run_res.executed_mitigations.len(),
                escalated_to.as_deref().unwrap_or("ninguno"),
            ),
            buttons,
        };
        let _ = self.notifier.notify(&msg).await;

        Ok(DispatchReport {
            incident_id,
            agent_id: agent_id.to_string(),
            escalated_to,
            executed_mitigations: run_res.executed_mitigations,
            awaiting_approval: run_res.awaiting_approval,
            observed_only: run_res.observed_only,
            degraded: false,
        })
    }

    async fn invoke_single(
        &self,
        manifest: &AgentManifest,
        incident_id: Uuid,
    ) -> Result<LlmRunResult, String> {
        let incident = self
            .broker
            .store
            .transition_incident(incident_id, IncidentState::AgentRunning)
            .await?
            .ok_or_else(|| format!("incident {incident_id} not found"))?;

        let max_ttl = manifest
            .max_ttl_secs
            .min(self.broker.policy.config().max_ban_ttl_secs);
        let valid_for = Duration::seconds((manifest.timeout_secs + 15) as i64);

        let (secret, _) = self.broker.tokens.issue(
            incident_id,
            manifest.allowed_tools.clone(),
            incident.attributed_target(),
            manifest.max_actions,
            max_ttl,
            valid_for,
        )?;

        let run_outcome = match manifest.runner {
            RunnerKind::LlmApi => {
                self.llm_runner
                    .run(manifest, &incident, &self.broker, &secret)
                    .await
            }
            RunnerKind::CliAgent => {
                let cli_res =
                    CliAgentRunner::run(manifest, &incident, &self.mcp_url, &secret).await;
                cli_res.map(|_| LlmRunResult {
                    model_used: "cli".to_string(),
                    verdict: self.broker.get_verdict(incident_id),
                    ..Default::default()
                })
            }
        };

        self.broker.tokens.revoke(&secret);

        let run_res = run_outcome?;
        if run_res.estimated_cost_usd > 0.0 || run_res.tokens_in > 0 {
            let _ = self
                .budget_guard
                .record_spend(
                    self.broker.store.as_ref(),
                    &manifest.id,
                    &run_res.model_used,
                    run_res.estimated_cost_usd,
                    run_res.tokens_in,
                    run_res.tokens_out,
                )
                .await;
        }

        Ok(run_res)
    }

    /// Reversible, short-lived containment for high-severity incidents when no agent can decide.
    ///
    /// It holds a single-use token bound to the incident source and goes through the same broker
    /// path as an agent, so the allowlist, autonomy mode and audit log apply unchanged. Returns the
    /// executed mitigation, if any, and a note for the owner.
    async fn contain_without_agent(&self, incident_id: Uuid) -> (Option<(Uuid, String)>, String) {
        // Two incidents from one IP may degrade at once: apply a single containment.
        let _guard = self.fallback_lock.lock().await;
        let store = &self.broker.store;
        let policy = self.broker.policy.config();
        let ttl_secs = policy
            .fallback_containment_ttl_secs
            .min(policy.max_ban_ttl_secs);
        let skip = |why: &str| (None, format!("Sin contención automática: {why}."));

        if ttl_secs == 0 {
            return skip("desactivada en las políticas");
        }
        let incident = match store.get_incident(incident_id).await {
            Ok(Some(incident)) => incident,
            Ok(None) => return skip("el incidente no existe"),
            Err(e) => return skip(&format!("no se pudo leer el incidente ({e})")),
        };
        if incident.severity < Severity::High {
            return skip("la severidad es menor que alta");
        }
        let Some(ip) = incident.client_ip else {
            return skip("el incidente no tiene IP de origen");
        };
        if !matches!(
            incident.state,
            IncidentState::Detected | IncidentState::Coalescing | IncidentState::AgentRunning
        ) {
            return skip(&format!("el incidente está en estado {}", incident.state));
        }
        let now = Utc::now();
        match store.list_active_mitigations(1000).await {
            Ok(active)
                if active
                    .iter()
                    .any(|m| m.target == ip.to_string() && m.expires_at > now) =>
            {
                return skip(&format!("{ip} ya tiene una mitigación activa"));
            }
            Ok(_) => {}
            Err(e) => return skip(&format!("no se pudieron leer las mitigaciones ({e})")),
        }

        let tool = fallback_tool(incident.surface, &self.broker.default_edge_actuator);
        let secret = match self.broker.tokens.issue(
            incident_id,
            vec![tool.to_string()],
            incident.attributed_target(),
            1,
            ttl_secs,
            Duration::seconds(30),
        ) {
            Ok((secret, _)) => secret,
            Err(e) => return skip(&e),
        };
        let outcome = self
            .broker
            .call_tool(
                &secret,
                tool,
                json!({
                    "ip": ip.to_string(),
                    "ttl_secs": ttl_secs,
                    "reason": format!("deterministic fallback for rule {}", incident.rule_id),
                }),
            )
            .await;
        self.broker.tokens.revoke(&secret);

        match outcome {
            Ok(ToolCallOutcome::Executed {
                mitigation_id,
                actuator,
                ..
            }) => (
                Some((mitigation_id, actuator)),
                format!("Contención determinista: {tool} sobre {ip} por {ttl_secs} s."),
            ),
            Ok(ToolCallOutcome::Simulated { .. }) => {
                skip("la mitigación se simuló en dry-run y no se aplicó")
            }
            Ok(ToolCallOutcome::Observed { reason } | ToolCallOutcome::AwaitingApproval { reason }) => {
                skip(&reason)
            }
            Ok(ToolCallOutcome::Data { .. }) => skip("respuesta inesperada del broker"),
            Err(e) => {
                warn!(incident_id = %incident_id, tool, error = %e, "deterministic containment failed");
                skip(&e)
            }
        }
    }

    async fn degrade_gracefully(
        &self,
        incident_id: Uuid,
        agent_id: &str,
        reason: &str,
    ) -> Result<DispatchReport, String> {
        let (mitigation, containment) = self.contain_without_agent(incident_id).await;

        let _ = self
            .broker
            .store
            .record_audit(&AuditEntry {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                incident_id: Some(incident_id),
                actor: "dispatcher".into(),
                event: "dispatcher_degraded".into(),
                details_json: json!({
                    "agent": agent_id,
                    "reason": reason,
                    "containment": containment,
                    "mitigation_id": mitigation.as_ref().map(|(id, _)| id),
                })
                .to_string(),
            })
            .await;

        let mut buttons = vec![NotificationActionButton {
            label: "Ver Dossier".into(),
            callback_data: format!("dossier:{incident_id}"),
        }];
        if let Some((mit_id, _)) = &mitigation {
            buttons.insert(
                0,
                NotificationActionButton {
                    label: "Revertir".into(),
                    callback_data: format!("revert:{mit_id}"),
                },
            );
        }

        let _ = self
            .notifier
            .notify(&NotificationMessage {
                incident_id: Some(incident_id),
                severity: Severity::Medium,
                title: format!("Degradación determinista (agente '{agent_id}')"),
                body: format!(
                    "Incidente: {incident_id}\nMotivo: {reason}\n{containment}\nSentinel continúa operando en modo determinista."
                ),
                buttons,
            })
            .await;

        Ok(DispatchReport {
            incident_id,
            agent_id: agent_id.to_string(),
            escalated_to: None,
            observed_only: mitigation.is_none(),
            executed_mitigations: mitigation.into_iter().collect(),
            awaiting_approval: false,
            degraded: true,
        })
    }
}

/// A challenge only makes sense for web traffic behind an edge that can serve it; anything else
/// (SSH, or nftables as the edge) needs a packet-level block.
fn fallback_tool(surface: Surface, edge_actuator: &str) -> &'static str {
    if surface == Surface::Http && edge_actuator != "nftables" {
        "challenge_ip"
    } else {
        "temp_ban_ip"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::LlmProvider;
    use async_trait::async_trait;
    use dd_broker::{KnowledgeBase, MockActuator, TokenStore};
    use dd_domain::ports::{Actuator, PortResult, StateStore};
    use dd_domain::{
        ActionCommand, AutonomyMode, Incident, PolicyConfig, PolicyEngine, SecurityEvent,
    };
    use dd_storage::SqliteStore;

    const ATTACKER: &str = "203.0.113.42";

    #[derive(Default)]
    struct CaptureNotifier(Mutex<Vec<NotificationMessage>>);

    #[async_trait]
    impl Notifier for CaptureNotifier {
        fn name(&self) -> &str {
            "capture"
        }

        async fn notify(&self, message: &NotificationMessage) -> PortResult<()> {
            self.0.lock().unwrap().push(message.clone());
            Ok(())
        }
    }

    struct Harness {
        dispatcher: AgentDispatcher,
        store: Arc<SqliteStore>,
        mock: Arc<MockActuator>,
        notifier: Arc<CaptureNotifier>,
    }

    impl Harness {
        /// The agent endpoint refuses connections, as when the LLM provider is unreachable.
        fn new(policy: PolicyConfig) -> Self {
            Self::with_agents(policy, |manifest| vec![manifest])
        }

        fn with_agents(
            policy: PolicyConfig,
            agents: impl FnOnce(AgentManifest) -> Vec<AgentManifest>,
        ) -> Self {
            let store = Arc::new(SqliteStore::open_in_memory().unwrap());
            let mock = Arc::new(MockActuator::new());
            let notifier = Arc::new(CaptureNotifier::default());
            let actuators: HashMap<String, Arc<dyn Actuator>> =
                HashMap::from([("mock".to_string(), mock.clone() as Arc<dyn Actuator>)]);
            let broker = Arc::new(BrokerEngine::new(
                store.clone(),
                PolicyEngine::new(policy),
                Arc::new(KnowledgeBase::default()),
                Arc::new(TokenStore::new()),
                actuators,
                "mock",
            ));
            let manifest = AgentManifest {
                id: "hunter".into(),
                description: "test".into(),
                runner: RunnerKind::LlmApi,
                provider: LlmProvider::OpenAiCompatible,
                model: "unreachable".into(),
                fallback_model: None,
                api_base_url: Some("http://127.0.0.1:1/v1".into()),
                api_key_env: None,
                cli_command: None,
                timeout_secs: 5,
                max_turns: 2,
                max_actions: 2,
                max_ttl_secs: 1800,
                max_cost_usd: 0.05,
                autonomy: None,
                escalation_agent: None,
                escalation_confidence_threshold: 70,
                system_prompt: None,
                allowed_tools: vec!["temp_ban_ip".into()],
            };
            let dispatcher = AgentDispatcher::new(
                broker,
                notifier.clone(),
                agents(manifest).into_iter().map(|m| (m.id.clone(), m)).collect(),
                "http://127.0.0.1:1/mcp",
            )
            .unwrap();
            Self {
                dispatcher,
                store,
                mock,
                notifier,
            }
        }

        async fn incident(&self, surface: Surface, severity: Severity, ip: Option<&str>) -> Uuid {
            let mut ev = SecurityEvent::new(surface, "test", severity, "test_event", "evidence");
            ev.client_ip = ip.map(|ip| ip.parse().unwrap());
            let inc = Incident::from_event("test_rule", severity, "test", &ev);
            self.store.insert_incident(&inc).await.unwrap();
            inc.id
        }

        fn executed(&self) -> Vec<ActionCommand> {
            let executed = self.mock.executed.lock().unwrap();
            executed.iter().map(|(cmd, _)| cmd.clone()).collect()
        }
    }

    fn guarded() -> PolicyConfig {
        PolicyConfig {
            mode: AutonomyMode::Guarded,
            ..Default::default()
        }
    }

    fn without_budget() -> PolicyConfig {
        PolicyConfig {
            hourly_budget_usd: 0.0,
            ..guarded()
        }
    }

    #[tokio::test]
    async fn exhausted_budget_still_contains_high_severity_incident() {
        let h = Harness::new(without_budget());
        let id = h.incident(Surface::Http, Severity::High, Some(ATTACKER)).await;

        let report = h.dispatcher.dispatch(id, "hunter").await.unwrap();

        assert!(report.degraded && !report.observed_only);
        assert_eq!(report.executed_mitigations.len(), 1);
        let executed = h.executed();
        assert_eq!(executed.len(), 1);
        assert_eq!(executed[0].tool_name(), "challenge_ip");
        assert_eq!(executed[0].target_ip(), Some(ATTACKER.parse().unwrap()));
        assert_eq!(executed[0].ttl_secs(), Some(900));
        assert_eq!(
            h.store.get_incident(id).await.unwrap().unwrap().state,
            IncidentState::Mitigated
        );

        let audits = h.store.list_audit_entries(10).await.unwrap();
        for event in ["action_executed", "dispatcher_degraded"] {
            assert!(audits.iter().any(|a| a.event == event), "missing audit {event}");
        }
        let notes = h.notifier.0.lock().unwrap();
        let revert = format!("revert:{}", report.executed_mitigations[0].0);
        assert!(notes[0].buttons.iter().any(|b| b.callback_data == revert));
        assert!(notes[0].body.contains("hourly budget exceeded"));
    }

    #[tokio::test]
    async fn unreachable_llm_and_open_circuit_still_contain() {
        let h = Harness::new(guarded());
        for n in 1..=4 {
            let ip = format!("203.0.113.{n}");
            let id = h.incident(Surface::Http, Severity::High, Some(&ip)).await;
            let report = h.dispatcher.dispatch(id, "hunter").await.unwrap();
            assert!(report.degraded);
            assert_eq!(report.executed_mitigations.len(), 1, "incident {n}");
        }
        let notes = h.notifier.0.lock().unwrap();
        assert!(!notes[0].body.contains("circuit breaker open"));
        assert!(notes[3].body.contains("circuit breaker open"));
    }

    #[tokio::test]
    async fn failed_escalation_contains_when_the_first_agent_deferred() {
        let app = axum::Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(|| async {
                axum::Json(json!({
                    "choices": [{ "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [{
                            "id": "v",
                            "type": "function",
                            "function": {
                                "name": "submit_verdict",
                                "arguments": "{\"threat_type\":\"unknown\",\"confidence_pct\":10,\"summary\":\"unsure\"}"
                            }
                        }]
                    }}],
                    "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let h = Harness::with_agents(guarded(), |unreachable| {
            let investigator = AgentManifest {
                id: "investigator".into(),
                ..unreachable.clone()
            };
            let hunter = AgentManifest {
                api_base_url: Some(url),
                escalation_agent: Some("investigator".into()),
                allowed_tools: vec!["submit_verdict".into()],
                ..unreachable
            };
            vec![hunter, investigator]
        });
        let id = h.incident(Surface::Http, Severity::High, Some(ATTACKER)).await;
        let report = h.dispatcher.dispatch(id, "hunter").await.unwrap();
        assert!(report.degraded);
        assert_eq!(report.agent_id, "investigator");
        assert_eq!(h.executed().len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn fallback_never_repeats_nor_overrides_previous_decisions() {
        let h = Harness::new(without_budget());
        let first = h.incident(Surface::Http, Severity::High, Some(ATTACKER)).await;
        let second = h.incident(Surface::Http, Severity::High, Some(ATTACKER)).await;
        let (a, b) = tokio::join!(
            h.dispatcher.dispatch(first, "hunter"),
            h.dispatcher.dispatch(second, "hunter")
        );
        let applied = [a.unwrap(), b.unwrap()]
            .iter()
            .map(|r| r.executed_mitigations.len())
            .sum::<usize>();
        assert_eq!(applied, 1);

        for path in [
            &[IncidentState::AgentRunning, IncidentState::AwaitingApproval][..],
            &[IncidentState::Mitigated, IncidentState::RolledBack],
            &[IncidentState::Closed],
        ] {
            let id = h.incident(Surface::Http, Severity::High, Some("203.0.113.77")).await;
            for &state in path {
                let stored = h.store.transition_incident(id, state).await.unwrap().unwrap();
                assert_eq!(stored.state, state);
            }
            let report = h.dispatcher.dispatch(id, "hunter").await.unwrap();
            assert!(report.executed_mitigations.is_empty(), "path {path:?}");
        }
        assert_eq!(h.executed().len(), 1);
    }

    #[tokio::test]
    async fn fallback_respects_policy_severity_and_missing_source() {
        let observe = PolicyConfig {
            mode: AutonomyMode::Observe,
            ..without_budget()
        };
        let disabled = PolicyConfig {
            fallback_containment_ttl_secs: 0,
            ..without_budget()
        };
        for (policy, severity, ip) in [
            (without_budget(), Severity::Medium, Some(ATTACKER)),
            (without_budget(), Severity::Critical, None),
            (without_budget(), Severity::High, Some("192.168.1.10")),
            (observe, Severity::High, Some(ATTACKER)),
            (disabled, Severity::High, Some(ATTACKER)),
        ] {
            let label = format!("{:?} {severity:?} {ip:?}", policy.mode);
            let h = Harness::new(policy);
            let id = h.incident(Surface::Http, severity, ip).await;
            let report = h.dispatcher.dispatch(id, "hunter").await.unwrap();
            assert!(report.degraded && report.observed_only, "{label}");
            assert!(h.executed().is_empty(), "{label}");
        }
    }

    #[tokio::test]
    async fn fallback_bans_when_a_web_challenge_cannot_apply() {
        let h = Harness::new(PolicyConfig {
            max_ban_ttl_secs: 300,
            ..without_budget()
        });
        let id = h.incident(Surface::Auth, Severity::High, Some(ATTACKER)).await;
        h.dispatcher.dispatch(id, "hunter").await.unwrap();
        assert_eq!(h.executed()[0].tool_name(), "temp_ban_ip");
        assert_eq!(h.executed()[0].ttl_secs(), Some(300));

        assert_eq!(fallback_tool(Surface::Http, "cloudflare"), "challenge_ip");
        assert_eq!(fallback_tool(Surface::Http, "nftables"), "temp_ban_ip");
    }

    #[tokio::test]
    async fn dry_run_dispatch_does_not_count_simulated_mitigations() {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let nft = Arc::new(dd_broker::NftablesActuator::new(Default::default()).unwrap());
        let notifier = Arc::new(CaptureNotifier::default());
        let actuators: HashMap<String, Arc<dyn Actuator>> =
            HashMap::from([("nftables".to_string(), nft as Arc<dyn Actuator>)]);
        let broker = Arc::new(BrokerEngine::new(
            store.clone(),
            PolicyEngine::new(without_budget()),
            Arc::new(KnowledgeBase::default()),
            Arc::new(TokenStore::new()),
            actuators,
            "nftables",
        ));
        let manifest = AgentManifest {
            id: "hunter".into(),
            description: "test".into(),
            runner: RunnerKind::LlmApi,
            provider: LlmProvider::OpenAiCompatible,
            model: "unreachable".into(),
            fallback_model: None,
            api_base_url: Some("http://127.0.0.1:1/v1".into()),
            api_key_env: None,
            cli_command: None,
            timeout_secs: 5,
            max_turns: 2,
            max_actions: 2,
            max_ttl_secs: 1800,
            max_cost_usd: 0.05,
            autonomy: None,
            escalation_agent: None,
            escalation_confidence_threshold: 70,
            system_prompt: None,
            allowed_tools: vec!["temp_ban_ip".into()],
        };
        let dispatcher = AgentDispatcher::new(
            broker,
            notifier.clone(),
            HashMap::from([("hunter".into(), manifest)]),
            "http://127.0.0.1:1/mcp",
        )
        .unwrap();

        let mut ev = SecurityEvent::new(Surface::Auth, "ssh", Severity::High, "ssh_auth_failure", "fail");
        ev.client_ip = Some("198.51.100.42".parse().unwrap());
        let inc = Incident::from_event("ssh_rule", Severity::High, "synthetic", &ev);
        store.insert_incident(&inc).await.unwrap();

        let report = dispatcher.dispatch(inc.id, "hunter").await.unwrap();
        assert!(report.degraded);
        assert!(report.executed_mitigations.is_empty());
        assert!(report.observed_only);
        assert!(store.list_active_mitigations(10).await.unwrap().is_empty());
        assert_ne!(
            store.get_incident(inc.id).await.unwrap().unwrap().state,
            IncidentState::Mitigated
        );

        let audits = store.list_audit_entries(20).await.unwrap();
        let simulated = audits
            .iter()
            .find(|a| a.event == "action_simulated")
            .expect("dry-run dispatch must audit a simulated action");
        assert!(simulated.details_json.contains("simulated"));
        assert!(!audits.iter().any(|a| a.event == "action_executed"));

        let notes = notifier.0.lock().unwrap();
        assert!(notes[0].body.contains("dry-run") || notes[0].body.contains("simuló"));
        assert!(!notes[0].body.contains("Mitigaciones ejecutadas: 1"));
    }

    #[tokio::test]
    async fn applied_fake_actuator_dispatch_counts_mitigation() {
        let h = Harness::new(without_budget());
        let id = h
            .incident(Surface::Auth, Severity::High, Some("198.51.100.42"))
            .await;
        let report = h.dispatcher.dispatch(id, "hunter").await.unwrap();
        assert_eq!(report.executed_mitigations.len(), 1);
        assert_eq!(h.store.list_active_mitigations(10).await.unwrap().len(), 1);
        assert_eq!(
            h.store.get_incident(id).await.unwrap().unwrap().state,
            IncidentState::Mitigated
        );
    }
}

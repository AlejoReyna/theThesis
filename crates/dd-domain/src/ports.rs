use crate::actions::ActionCommand;
use crate::events::{SecurityEvent, Severity};
use crate::incident::{Incident, IncidentState};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpReputation {
    pub ip: IpAddr,
    pub incident_count: u64,
    pub canary_hits: u64,
    pub last_seen: DateTime<Utc>,
    pub score: i64,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitigationRecord {
    pub id: Uuid,
    pub incident_id: Uuid,
    pub actuator: String,
    pub action: ActionCommand,
    pub target: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: String,
    pub external_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub incident_id: Option<Uuid>,
    pub actor: String,
    pub event: String,
    pub details_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationActionButton {
    pub label: String,
    pub callback_data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationMessage {
    pub incident_id: Option<Uuid>,
    pub severity: Severity,
    pub title: String,
    pub body: String,
    pub buttons: Vec<NotificationActionButton>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetRecord {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub agent_name: String,
    pub model: String,
    pub estimated_cost_usd: f64,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentVerdict {
    pub threat_type: String,
    pub confidence_pct: u8,
    pub summary: String,
    pub recommended_actions: Vec<ActionCommand>,
}

pub type PortResult<T> = Result<T, String>;

/// Result of a defensive actuator command. Dry-run must return [`ActuatorOutcome::Simulated`]
/// so callers cannot treat a kernel-less action as applied containment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActuatorOutcome {
    Applied { external_ref: Option<String> },
    Simulated { external_ref: Option<String> },
}

impl ActuatorOutcome {
    pub fn applied(external_ref: Option<String>) -> Self {
        Self::Applied { external_ref }
    }

    pub fn simulated(external_ref: Option<String>) -> Self {
        Self::Simulated { external_ref }
    }

    pub fn external_ref(&self) -> Option<&str> {
        match self {
            Self::Applied { external_ref } | Self::Simulated { external_ref } => {
                external_ref.as_deref()
            }
        }
    }
}

#[async_trait]
pub trait Collector: Send + Sync {
    fn name(&self) -> &str;
    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()>;
}

#[async_trait]
pub trait StateStore: Send + Sync {
    /// Stores a new incident. Fails if it already exists: a stored incident only changes through
    /// `transition_incident` and `coalesce_event`, which never write back a stale copy.
    async fn insert_incident(&self, incident: &Incident) -> PortResult<()>;
    /// Atomically moves a stored incident to `next`. A move the state machine forbids leaves it
    /// unchanged. Returns the incident as stored afterwards, or `None` if it does not exist.
    async fn transition_incident(
        &self,
        id: Uuid,
        next: IncidentState,
    ) -> PortResult<Option<Incident>>;
    /// Atomically adds an event to a stored incident. Returns the incident as stored afterwards, or
    /// `None` if it does not exist or has already reached a terminal state.
    async fn coalesce_event(
        &self,
        id: Uuid,
        event: &SecurityEvent,
    ) -> PortResult<Option<Incident>>;
    async fn get_incident(&self, id: Uuid) -> PortResult<Option<Incident>>;
    async fn list_recent_incidents(&self, limit: usize) -> PortResult<Vec<Incident>>;
    async fn find_active_incident_by_key(
        &self,
        ip: Option<IpAddr>,
        rule_id: &str,
    ) -> PortResult<Option<Incident>>;
    async fn record_ip_hit(
        &self,
        ip: IpAddr,
        is_canary: bool,
        score_delta: i64,
        note: &str,
    ) -> PortResult<()>;
    async fn get_ip_reputation(&self, ip: IpAddr) -> PortResult<Option<IpReputation>>;
    async fn list_top_ips(&self, limit: usize) -> PortResult<Vec<IpReputation>>;
    async fn record_audit(&self, entry: &AuditEntry) -> PortResult<()>;
    async fn list_audit_entries(&self, limit: usize) -> PortResult<Vec<AuditEntry>>;
    async fn record_mitigation(&self, record: &MitigationRecord) -> PortResult<()>;
    async fn get_mitigation(&self, id: Uuid) -> PortResult<Option<MitigationRecord>>;
    async fn mark_mitigation_status(&self, id: Uuid, status: &str) -> PortResult<()>;
    async fn list_active_mitigations(&self, limit: usize) -> PortResult<Vec<MitigationRecord>>;
    async fn list_expired_mitigations(&self, now: DateTime<Utc>)
        -> PortResult<Vec<MitigationRecord>>;
    async fn record_budget_usage(&self, record: &BudgetRecord) -> PortResult<()>;
    async fn sum_budget_since(&self, since: DateTime<Utc>) -> PortResult<f64>;
}

#[async_trait]
pub trait Notifier: Send + Sync {
    fn name(&self) -> &str;
    async fn notify(&self, message: &NotificationMessage) -> PortResult<()>;
}

#[async_trait]
pub trait Actuator: Send + Sync {
    fn name(&self) -> &str;
    async fn execute(&self, command: &ActionCommand) -> PortResult<ActuatorOutcome>;
    async fn revert(&self, target: &str, external_ref: Option<&str>) -> PortResult<()>;
}

#[async_trait]
pub trait AgentRunner: Send + Sync {
    fn name(&self) -> &str;
    async fn analyze(&self, incident: &Incident) -> PortResult<AgentVerdict>;
}

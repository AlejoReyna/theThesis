use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Surface {
    Net,
    Http,
    Auth,
    Host,
    Fim,
}

impl fmt::Display for Surface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Net => write!(f, "net"),
            Self::Http => write!(f, "http"),
            Self::Auth => write!(f, "auth"),
            Self::Host => write!(f, "host"),
            Self::Fim => write!(f, "fim"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => write!(f, "low"),
            Self::Medium => write!(f, "medium"),
            Self::High => write!(f, "high"),
            Self::Critical => write!(f, "critical"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub surface: Surface,
    pub source: String,
    pub client_ip: Option<IpAddr>,
    pub severity: Severity,
    pub event_type: String,
    pub path: Option<String>,
    pub method: Option<String>,
    pub status_code: Option<u16>,
    pub user_agent: Option<String>,
    pub username: Option<String>,
    pub raw_summary: String,
    pub metadata: BTreeMap<String, String>,
}

impl SecurityEvent {
    pub fn new(
        surface: Surface,
        source: impl Into<String>,
        severity: Severity,
        event_type: impl Into<String>,
        raw_summary: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            surface,
            source: source.into(),
            client_ip: None,
            severity,
            event_type: event_type.into(),
            path: None,
            method: Option::None,
            status_code: None,
            user_agent: None,
            username: None,
            raw_summary: raw_summary.into(),
            metadata: BTreeMap::new(),
        }
    }
}

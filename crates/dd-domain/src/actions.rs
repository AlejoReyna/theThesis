use crate::error::PolicyError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRisk {
    Low,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionCommand {
    TempBanIp {
        ip: IpAddr,
        ttl_secs: u64,
        reason: String,
    },
    ChallengeIp {
        ip: IpAddr,
        ttl_secs: u64,
        reason: String,
    },
    EnableTarpit {
        ip: IpAddr,
        ttl_secs: u64,
        reason: String,
    },
    RateLimitIp {
        ip: IpAddr,
        rps: u32,
        ttl_secs: u64,
        reason: String,
    },
    IsolateContainer {
        container: String,
        reason: String,
    },
    NotifyOwner {
        title: String,
        body: String,
    },
}

/// Subject attributed to an incident before any LLM ran. Tokens and policy bind to this, not to
/// whatever target the agent later names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IncidentTarget {
    pub client_ip: Option<IpAddr>,
    pub containers: Vec<String>,
}

impl IncidentTarget {
    pub fn ip_only(ip: IpAddr) -> Self {
        Self {
            client_ip: Some(ip),
            containers: Vec::new(),
        }
    }

    /// Exact match against the attributed subject. A wider CIDR cannot appear here: IP actions
    /// carry a single `IpAddr`.
    pub fn check_action(&self, action: &ActionCommand) -> Result<(), PolicyError> {
        if let Some(ip) = action.target_ip() {
            if self.client_ip != Some(ip) {
                return Err(PolicyError::TargetNotAllowed(ip));
            }
        }
        if let Some(container) = action.target_container() {
            if !self.containers.iter().any(|allowed| allowed == container) {
                return Err(PolicyError::ContainerNotAllowed(container.to_string()));
            }
        }
        Ok(())
    }
}

impl ActionCommand {
    pub fn tool_name(&self) -> &'static str {
        match self {
            Self::TempBanIp { .. } => "temp_ban_ip",
            Self::ChallengeIp { .. } => "challenge_ip",
            Self::EnableTarpit { .. } => "enable_tarpit",
            Self::RateLimitIp { .. } => "rate_limit_ip",
            Self::IsolateContainer { .. } => "isolate_container",
            Self::NotifyOwner { .. } => "notify_owner",
        }
    }

    pub fn risk(&self) -> ActionRisk {
        match self {
            Self::IsolateContainer { .. } => ActionRisk::High,
            Self::TempBanIp { ttl_secs, .. } if *ttl_secs > 3600 => ActionRisk::High,
            _ => ActionRisk::Low,
        }
    }

    pub fn target_ip(&self) -> Option<IpAddr> {
        match self {
            Self::TempBanIp { ip, .. }
            | Self::ChallengeIp { ip, .. }
            | Self::EnableTarpit { ip, .. }
            | Self::RateLimitIp { ip, .. } => Some(*ip),
            Self::IsolateContainer { .. } | Self::NotifyOwner { .. } => None,
        }
    }

    pub fn target_container(&self) -> Option<&str> {
        match self {
            Self::IsolateContainer { container, .. } => Some(container.as_str()),
            _ => None,
        }
    }

    pub fn ttl_secs(&self) -> Option<u64> {
        match self {
            Self::TempBanIp { ttl_secs, .. }
            | Self::ChallengeIp { ttl_secs, .. }
            | Self::EnableTarpit { ttl_secs, .. }
            | Self::RateLimitIp { ttl_secs, .. } => Some(*ttl_secs),
            Self::IsolateContainer { .. } | Self::NotifyOwner { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub token_id: Uuid,
    pub incident_id: Uuid,
    pub allowed_tools: Vec<String>,
    /// Subject this token may act upon. Empty IP and container lists authorize no host action.
    pub incident_target: IncidentTarget,
    pub max_actions: u32,
    pub actions_used: u32,
    pub max_ttl_secs: u64,
    pub expires_at: DateTime<Utc>,
}

impl CapabilityToken {
    pub fn new(
        incident_id: Uuid,
        allowed_tools: Vec<String>,
        incident_target: IncidentTarget,
        max_actions: u32,
        max_ttl_secs: u64,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            token_id: Uuid::new_v4(),
            incident_id,
            allowed_tools,
            incident_target,
            max_actions,
            actions_used: 0,
            max_ttl_secs,
            expires_at,
        }
    }

    pub fn authorize(
        &self,
        incident_id: Uuid,
        action: &ActionCommand,
        now: DateTime<Utc>,
    ) -> Result<(), PolicyError> {
        if now >= self.expires_at {
            return Err(PolicyError::TokenExpired);
        }
        if self.incident_id != incident_id {
            return Err(PolicyError::IncidentMismatch {
                expected: self.incident_id.to_string(),
                actual: incident_id.to_string(),
            });
        }
        let tool = action.tool_name();
        if !self.allowed_tools.iter().any(|t| t == tool) {
            return Err(PolicyError::ToolNotAllowed(tool.to_string()));
        }
        self.incident_target.check_action(action)?;
        if self.actions_used >= self.max_actions {
            return Err(PolicyError::ActionQuotaExceeded {
                used: self.actions_used,
                max: self.max_actions,
            });
        }
        if let Some(ttl) = action.ttl_secs() {
            if ttl > self.max_ttl_secs {
                return Err(PolicyError::TtlExceedsLimit {
                    requested: ttl,
                    max: self.max_ttl_secs,
                });
            }
        }
        Ok(())
    }

    pub fn record_use(&mut self) {
        self.actions_used = self.actions_used.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn ban(ip: &str, ttl_secs: u64) -> ActionCommand {
        ActionCommand::TempBanIp {
            ip: ip.parse().unwrap(),
            ttl_secs,
            reason: "test".into(),
        }
    }

    fn isolate(container: &str) -> ActionCommand {
        ActionCommand::IsolateContainer {
            container: container.into(),
            reason: "test".into(),
        }
    }

    #[test]
    fn capability_token_enforces_expiry_scope_tools_quota_and_ttl() {
        let now = Utc::now();
        let inc_id = Uuid::new_v4();
        let attacker: IpAddr = "203.0.113.9".parse().unwrap();
        let mut token = CapabilityToken::new(
            inc_id,
            vec!["temp_ban_ip".into(), "enable_tarpit".into()],
            IncidentTarget::ip_only(attacker),
            2,
            1800,
            now + Duration::seconds(60),
        );

        assert!(token
            .authorize(inc_id, &ban("203.0.113.9", 600), now)
            .is_ok());

        let wrong_inc = Uuid::new_v4();
        assert!(matches!(
            token.authorize(wrong_inc, &ban("203.0.113.9", 600), now),
            Err(PolicyError::IncidentMismatch { .. })
        ));

        assert!(matches!(
            token.authorize(inc_id, &isolate("web"), now),
            Err(PolicyError::ToolNotAllowed(_))
        ));

        assert!(matches!(
            token.authorize(inc_id, &ban("203.0.113.9", 3600), now),
            Err(PolicyError::TtlExceedsLimit { .. })
        ));

        token.record_use();
        token.record_use();
        assert!(matches!(
            token.authorize(
                inc_id,
                &ActionCommand::EnableTarpit {
                    ip: attacker,
                    ttl_secs: 300,
                    reason: "test".into(),
                },
                now
            ),
            Err(PolicyError::ActionQuotaExceeded { .. })
        ));

        assert!(matches!(
            token.authorize(
                inc_id,
                &ban("203.0.113.9", 600),
                now + Duration::seconds(120)
            ),
            Err(PolicyError::TokenExpired)
        ));
    }

    #[test]
    fn capability_token_only_reaches_the_incident_source() {
        let now = Utc::now();
        let inc_id = Uuid::new_v4();
        let attacker: IpAddr = "203.0.113.9".parse().unwrap();
        let issue = |target: IncidentTarget| {
            CapabilityToken::new(
                inc_id,
                vec!["temp_ban_ip".into(), "isolate_container".into()],
                target,
                3,
                1800,
                now + Duration::seconds(60),
            )
        };

        let token = issue(IncidentTarget::ip_only(attacker));
        assert!(token
            .authorize(inc_id, &ban("203.0.113.9", 600), now)
            .is_ok());
        for other in ["8.8.8.8", "::ffff:203.0.113.9", "2001:db8::9"] {
            let ip: IpAddr = other.parse().unwrap();
            assert_eq!(
                token.authorize(inc_id, &ban(other, 600), now),
                Err(PolicyError::TargetNotAllowed(ip))
            );
        }

        // Incidents without a source address (FIM, Docker) grant no IP action at all.
        let hostless = issue(IncidentTarget::default());
        assert_eq!(
            hostless.authorize(inc_id, &ban("203.0.113.9", 600), now),
            Err(PolicyError::TargetNotAllowed(attacker))
        );
        assert_eq!(
            hostless.authorize(inc_id, &isolate("web"), now),
            Err(PolicyError::ContainerNotAllowed("web".into()))
        );
    }

    #[test]
    fn incident_binding_token_deny_reasons() {
        let now = Utc::now();
        let inc_id = Uuid::new_v4();
        let source: IpAddr = "198.51.100.42".parse().unwrap();
        let token = CapabilityToken::new(
            inc_id,
            vec![
                "temp_ban_ip".into(),
                "challenge_ip".into(),
                "enable_tarpit".into(),
                "rate_limit_ip".into(),
                "isolate_container".into(),
            ],
            IncidentTarget {
                client_ip: Some(source),
                containers: vec!["api-web".into()],
            },
            8,
            1800,
            now + Duration::seconds(60),
        );

        assert!(token
            .authorize(inc_id, &ban("198.51.100.42", 600), now)
            .is_ok());
        assert!(token.authorize(inc_id, &isolate("api-web"), now).is_ok());

        for (label, action) in [
            ("unrelated documentation IP", ban("203.0.113.7", 600)),
            ("unrelated public IP", ban("8.8.8.8", 600)),
            (
                "container not named in the incident",
                isolate("production-db"),
            ),
        ] {
            let err = token.authorize(inc_id, &action, now).unwrap_err();
            eprintln!("token deny ({label}): {err}");
            assert!(
                matches!(
                    err,
                    PolicyError::TargetNotAllowed(_) | PolicyError::ContainerNotAllowed(_)
                ),
                "{label}: {err}"
            );
        }

        for action in [
            ActionCommand::ChallengeIp {
                ip: "203.0.113.7".parse().unwrap(),
                ttl_secs: 60,
                reason: "test".into(),
            },
            ActionCommand::EnableTarpit {
                ip: "203.0.113.7".parse().unwrap(),
                ttl_secs: 60,
                reason: "test".into(),
            },
            ActionCommand::RateLimitIp {
                ip: "203.0.113.7".parse().unwrap(),
                rps: 5,
                ttl_secs: 60,
                reason: "test".into(),
            },
        ] {
            let err = token.authorize(inc_id, &action, now).unwrap_err();
            eprintln!("token deny ({}): {err}", action.tool_name());
            assert_eq!(
                err,
                PolicyError::TargetNotAllowed("203.0.113.7".parse().unwrap())
            );
        }
    }
}

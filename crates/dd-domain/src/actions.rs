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
    /// Addresses this token may act upon. Empty means that no IP action is authorized.
    pub allowed_targets: Vec<IpAddr>,
    pub max_actions: u32,
    pub actions_used: u32,
    pub max_ttl_secs: u64,
    pub expires_at: DateTime<Utc>,
}

impl CapabilityToken {
    pub fn new(
        incident_id: Uuid,
        allowed_tools: Vec<String>,
        allowed_targets: Vec<IpAddr>,
        max_actions: u32,
        max_ttl_secs: u64,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            token_id: Uuid::new_v4(),
            incident_id,
            allowed_tools,
            allowed_targets,
            max_actions,
            actions_used: 0,
            max_ttl_secs,
            expires_at,
        }
    }

    pub fn authorize(
        &self,
        incident_id: Uuid,
        tool: &str,
        target_ip: Option<IpAddr>,
        requested_ttl: Option<u64>,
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
        if !self.allowed_tools.iter().any(|t| t == tool) {
            return Err(PolicyError::ToolNotAllowed(tool.to_string()));
        }
        if let Some(ip) = target_ip.filter(|ip| !self.allowed_targets.contains(ip)) {
            return Err(PolicyError::TargetNotAllowed(ip));
        }
        if self.actions_used >= self.max_actions {
            return Err(PolicyError::ActionQuotaExceeded {
                used: self.actions_used,
                max: self.max_actions,
            });
        }
        if let Some(ttl) = requested_ttl {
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

    #[test]
    fn capability_token_enforces_expiry_scope_tools_quota_and_ttl() {
        let now = Utc::now();
        let inc_id = Uuid::new_v4();
        let attacker: Option<IpAddr> = Some("203.0.113.9".parse().unwrap());
        let mut token = CapabilityToken::new(
            inc_id,
            vec!["temp_ban_ip".into(), "enable_tarpit".into()],
            attacker.into_iter().collect(),
            2,
            1800,
            now + Duration::seconds(60),
        );

        assert!(token.authorize(inc_id, "temp_ban_ip", attacker, Some(600), now).is_ok());

        let wrong_inc = Uuid::new_v4();
        assert!(matches!(
            token.authorize(wrong_inc, "temp_ban_ip", attacker, Some(600), now),
            Err(PolicyError::IncidentMismatch { .. })
        ));

        assert!(matches!(
            token.authorize(inc_id, "isolate_container", None, None, now),
            Err(PolicyError::ToolNotAllowed(_))
        ));

        assert!(matches!(
            token.authorize(inc_id, "temp_ban_ip", attacker, Some(3600), now),
            Err(PolicyError::TtlExceedsLimit { .. })
        ));

        token.record_use();
        token.record_use();
        assert!(matches!(
            token.authorize(inc_id, "enable_tarpit", attacker, Some(300), now),
            Err(PolicyError::ActionQuotaExceeded { .. })
        ));

        assert!(matches!(
            token.authorize(inc_id, "temp_ban_ip", attacker, Some(600), now + Duration::seconds(120)),
            Err(PolicyError::TokenExpired)
        ));
    }
    #[test]
    fn capability_token_only_reaches_the_incident_source() {
        let now = Utc::now();
        let inc_id = Uuid::new_v4();
        let attacker: IpAddr = "203.0.113.9".parse().unwrap();
        let issue = |targets: Vec<IpAddr>| {
            CapabilityToken::new(
                inc_id,
                vec!["temp_ban_ip".into(), "isolate_container".into()],
                targets,
                3,
                1800,
                now + Duration::seconds(60),
            )
        };

        let token = issue(vec![attacker]);
        assert!(token.authorize(inc_id, "temp_ban_ip", Some(attacker), Some(600), now).is_ok());
        for other in ["8.8.8.8", "::ffff:203.0.113.9", "2001:db8::9"] {
            let ip: IpAddr = other.parse().unwrap();
            assert_eq!(
                token.authorize(inc_id, "temp_ban_ip", Some(ip), Some(600), now),
                Err(PolicyError::TargetNotAllowed(ip))
            );
        }

        // Incidents without a source address (FIM, Docker) grant no IP action at all.
        let hostless = issue(Vec::new());
        assert_eq!(
            hostless.authorize(inc_id, "temp_ban_ip", Some(attacker), Some(600), now),
            Err(PolicyError::TargetNotAllowed(attacker))
        );
        assert!(hostless.authorize(inc_id, "isolate_container", None, None, now).is_ok());
    }
}

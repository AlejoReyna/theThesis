use crate::actions::{ActionCommand, ActionRisk, IncidentTarget};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutonomyMode {
    Observe,
    Guarded,
    Autonomous,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub mode: AutonomyMode,
    #[serde(default = "default_allowlist")]
    pub immutable_allowlist: Vec<IpNet>,
    #[serde(default = "default_max_ban_ttl")]
    pub max_ban_ttl_secs: u64,
    /// TTL of the deterministic containment applied when no agent can run. 0 disables it.
    #[serde(default = "default_fallback_containment_ttl")]
    pub fallback_containment_ttl_secs: u64,
    #[serde(default = "default_max_concurrent_agents")]
    pub max_concurrent_agents: usize,
    #[serde(default = "default_hourly_budget")]
    pub hourly_budget_usd: f64,
    #[serde(default = "default_daily_budget")]
    pub daily_budget_usd: f64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: AutonomyMode::Observe,
            immutable_allowlist: default_allowlist(),
            max_ban_ttl_secs: default_max_ban_ttl(),
            fallback_containment_ttl_secs: default_fallback_containment_ttl(),
            max_concurrent_agents: default_max_concurrent_agents(),
            hourly_budget_usd: default_hourly_budget(),
            daily_budget_usd: default_daily_budget(),
        }
    }
}

pub fn default_allowlist() -> Vec<IpNet> {
    [
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10", // Tailscale / CGNAT
        "fc00::/7",      // IPv6 unique local addresses, Tailscale included
    ]
    .into_iter()
    .map(|cidr| cidr.parse().expect("valid default CIDR"))
    .collect()
}

/// Addresses that never identify a remote attacker (RFC 6890). Blocking them can cut the host off
/// from its own services, router or metadata endpoint, so no configuration can make them targets.
static NEVER_TARGETS: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",      // "this network"
        "127.0.0.0/8",    // loopback
        "169.254.0.0/16", // link-local, cloud metadata
        "224.0.0.0/4",    // multicast
        "240.0.0.0/4",    // reserved and broadcast
        "::/128",         // unspecified
        "::1/128",        // loopback
        "fe80::/10",      // link-local, usually the IPv6 router
        "ff00::/8",       // multicast
    ]
    .into_iter()
    .map(|cidr| cidr.parse().expect("valid built-in CIDR"))
    .collect()
});

/// `ip` is also compared in canonical form, so `::ffff:192.168.1.10` matches `192.168.0.0/16`.
fn any_contains(nets: &[IpNet], ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    nets.iter()
        .any(|net| net.contains(&ip) || net.contains(&canonical))
}

fn default_max_ban_ttl() -> u64 {
    3600
}

fn default_fallback_containment_ttl() -> u64 {
    900
}

fn default_max_concurrent_agents() -> usize {
    2
}

fn default_hourly_budget() -> f64 {
    0.25
}

fn default_daily_budget() -> f64 {
    2.0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyDecision {
    Allow,
    RequireApproval { reason: String },
    ObserveOnly { reason: String },
    Deny { reason: String },
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    config: PolicyConfig,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Networks the owner trusts: their events are ignored and they are never targets.
    pub fn is_allowlisted(&self, ip: IpAddr) -> bool {
        any_contains(&self.config.immutable_allowlist, ip)
    }

    /// Whether no action may target `ip`. Wider than the allowlist: events from the extra addresses
    /// are still detected and reported.
    pub fn is_protected(&self, ip: IpAddr) -> bool {
        self.is_allowlisted(ip) || any_contains(&NEVER_TARGETS, ip)
    }

    /// Bind a mitigation to the incident subject, then apply [`Self::evaluate`].
    /// Allowlisted addresses stay denied even when they match the incident.
    pub fn evaluate_bound(
        &self,
        action: &ActionCommand,
        incident_target: &IncidentTarget,
    ) -> PolicyDecision {
        if let Err(err) = incident_target.check_action(action) {
            return PolicyDecision::Deny {
                reason: err.to_string(),
            };
        }
        self.evaluate(action)
    }

    pub fn evaluate(&self, action: &ActionCommand) -> PolicyDecision {
        // Rule 1: Immutable allowlist and special-purpose addresses (anti-lockout)
        if let Some(ip) = action.target_ip() {
            if self.is_allowlisted(ip) {
                return PolicyDecision::Deny {
                    reason: format!("target IP {ip} is in immutable allowlist"),
                };
            }
            if self.is_protected(ip) {
                return PolicyDecision::Deny {
                    reason: format!("target IP {ip} is a protected special-purpose address"),
                };
            }
        }

        // Rule 2: TTL bounds
        if let Some(ttl) = action.ttl_secs() {
            if ttl == 0 || ttl > self.config.max_ban_ttl_secs {
                return PolicyDecision::Deny {
                    reason: format!(
                        "ttl_secs ({ttl}) must be between 1 and {}",
                        self.config.max_ban_ttl_secs
                    ),
                };
            }
        }

        // Rule 3: Autonomy mode
        match self.config.mode {
            AutonomyMode::Observe => PolicyDecision::ObserveOnly {
                reason: format!("policy mode is observe; {} not executed", action.tool_name()),
            },
            AutonomyMode::Guarded => match action.risk() {
                ActionRisk::Low => PolicyDecision::Allow,
                ActionRisk::High => PolicyDecision::RequireApproval {
                    reason: format!(
                        "high-risk action {} requires owner approval in guarded mode",
                        action.tool_name()
                    ),
                },
            },
            AutonomyMode::Autonomous => PolicyDecision::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::IncidentTarget;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn allowlist_denies_lan_loopback_tailscale_and_ipv6_loopback() {
        let engine = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Autonomous,
            ..Default::default()
        });

        for ip in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 4, 2)),
            IpAddr::V4(Ipv4Addr::new(100, 101, 102, 103)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let cmd = ActionCommand::TempBanIp {
                ip,
                ttl_secs: 600,
                reason: "test".into(),
            };
            assert!(
                matches!(engine.evaluate(&cmd), PolicyDecision::Deny { .. }),
                "expected deny for allowlisted IP {ip}"
            );
        }
    }

    fn ban(ip: &str) -> ActionCommand {
        ActionCommand::TempBanIp {
            ip: ip.parse().unwrap(),
            ttl_secs: 600,
            reason: "test".into(),
        }
    }

    #[test]
    fn protected_addresses_are_denied_in_every_notation() {
        let engine = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Autonomous,
            ..Default::default()
        });
        for ip in [
            "::ffff:192.168.1.10",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
            "fd00::1",
            "fd7a:115c:a1e0::1",
            "169.254.169.254",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert!(
                matches!(engine.evaluate(&ban(ip)), PolicyDecision::Deny { .. }),
                "expected deny for {ip}"
            );
        }
        for ip in ["198.51.100.7", "::ffff:198.51.100.7", "2001:db8::7", "223.255.255.1"] {
            assert_eq!(engine.evaluate(&ban(ip)), PolicyDecision::Allow, "{ip}");
        }
    }

    #[test]
    fn special_purpose_addresses_stay_protected_with_an_empty_allowlist() {
        let engine = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Autonomous,
            immutable_allowlist: Vec::new(),
            ..Default::default()
        });
        for ip in ["127.0.0.1", "::1", "fe80::1", "169.254.169.254"] {
            assert!(
                matches!(engine.evaluate(&ban(ip)), PolicyDecision::Deny { .. }),
                "expected deny for {ip}"
            );
            // Protected as a target, but its events are not silenced.
            assert!(!engine.is_allowlisted(ip.parse().unwrap()));
        }
        // Private ranges are the owner's choice.
        assert_eq!(engine.evaluate(&ban("192.168.1.10")), PolicyDecision::Allow);
    }

    #[test]
    fn ttl_bounds_are_enforced() {
        let engine = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Autonomous,
            max_ban_ttl_secs: 1800,
            ..Default::default()
        });
        let public_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        assert!(matches!(
            engine.evaluate(&ActionCommand::TempBanIp {
                ip: public_ip,
                ttl_secs: 0,
                reason: "zero".into(),
            }),
            PolicyDecision::Deny { .. }
        ));

        assert!(matches!(
            engine.evaluate(&ActionCommand::TempBanIp {
                ip: public_ip,
                ttl_secs: 3600,
                reason: "too long".into(),
            }),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn autonomy_modes_behave_as_specified() {
        let public_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let low_risk = ActionCommand::TempBanIp {
            ip: public_ip,
            ttl_secs: 600,
            reason: "canary".into(),
        };
        let high_risk = ActionCommand::IsolateContainer {
            container: "web".into(),
            reason: "egress anomaly".into(),
        };

        let observe = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Observe,
            ..Default::default()
        });
        assert!(matches!(
            observe.evaluate(&low_risk),
            PolicyDecision::ObserveOnly { .. }
        ));

        let guarded = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Guarded,
            ..Default::default()
        });
        assert_eq!(guarded.evaluate(&low_risk), PolicyDecision::Allow);
        assert!(matches!(
            guarded.evaluate(&high_risk),
            PolicyDecision::RequireApproval { .. }
        ));

        let auto = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Autonomous,
            ..Default::default()
        });
        assert_eq!(auto.evaluate(&low_risk), PolicyDecision::Allow);
        assert_eq!(auto.evaluate(&high_risk), PolicyDecision::Allow);
    }

    #[test]
    fn incident_binding_policy_deny_reasons() {
        let mut allowlist = default_allowlist();
        allowlist.push("172.31.34.204/32".parse().unwrap());
        let engine = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Autonomous,
            immutable_allowlist: allowlist,
            ..Default::default()
        });
        let incident = IncidentTarget {
            client_ip: Some("198.51.100.42".parse().unwrap()),
            containers: vec!["api-web".into()],
        };

        assert_eq!(
            engine.evaluate_bound(&ban("198.51.100.42"), &incident),
            PolicyDecision::Allow
        );
        assert_eq!(
            engine.evaluate_bound(
                &ActionCommand::IsolateContainer {
                    container: "api-web".into(),
                    reason: "test".into(),
                },
                &incident
            ),
            PolicyDecision::Allow
        );

        for (label, action) in [
            ("unrelated documentation IP", ban("203.0.113.7")),
            ("unrelated public IP", ban("8.8.8.8")),
            (
                "container not named in the incident",
                ActionCommand::IsolateContainer {
                    container: "production-db".into(),
                    reason: "injected".into(),
                },
            ),
        ] {
            match engine.evaluate_bound(&action, &incident) {
                PolicyDecision::Deny { reason } => {
                    eprintln!("policy deny ({label}): {reason}");
                    assert!(!reason.is_empty());
                }
                other => panic!("expected deny for {label}, got {other:?}"),
            }
        }

        // Allowlisted address is denied even when it is the incident source.
        let allowlisted_incident = IncidentTarget::ip_only("172.31.34.204".parse().unwrap());
        match engine.evaluate_bound(&ban("172.31.34.204"), &allowlisted_incident) {
            PolicyDecision::Deny { reason } => {
                eprintln!("policy deny (allowlisted incident IP): {reason}");
                assert!(reason.contains("immutable allowlist"));
            }
            other => panic!("expected allowlist deny, got {other:?}"),
        }
    }
}

use async_trait::async_trait;
use dd_domain::ports::{Actuator, ActuatorOutcome, PortResult};
use dd_domain::ActionCommand;
use serde::Deserialize;
use std::net::IpAddr;
use tokio::process::Command;

#[derive(Debug, Clone, Deserialize)]
pub struct NftablesConfig {
    #[serde(default = "default_table_name")]
    pub table_name: String,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

impl Default for NftablesConfig {
    fn default() -> Self {
        Self {
            table_name: default_table_name(),
            dry_run: true,
        }
    }
}

fn default_table_name() -> String {
    "sentinel_defense".to_string()
}

fn default_true() -> bool {
    true
}

pub struct NftablesActuator {
    config: NftablesConfig,
}

impl NftablesActuator {
    pub fn new(config: NftablesConfig) -> Result<Self, String> {
        validate_nft_identifier(&config.table_name)?;
        Ok(Self { config })
    }

    pub fn build_add_args(&self, ip: IpAddr, ttl_secs: u64) -> Vec<String> {
        let set_name = set_for_ip(ip);
        let elem = format!("{{ {ip} timeout {ttl_secs}s }}");
        vec![
            "add".into(),
            "element".into(),
            "inet".into(),
            self.config.table_name.clone(),
            set_name.into(),
            elem,
        ]
    }

    /// Builds idempotent `nft destroy element` arguments (`nftables >= 1.0.7`).
    /// Unlike `delete element`, `destroy element` succeeds when the kernel set timeout
    /// has already evicted the IP prior to reconciler cleanup.
    pub fn build_delete_args(&self, ip: IpAddr) -> Vec<String> {
        let set_name = set_for_ip(ip);
        let elem = format!("{{ {ip} }}");
        vec![
            "destroy".into(),
            "element".into(),
            "inet".into(),
            self.config.table_name.clone(),
            set_name.into(),
            elem,
        ]
    }

    fn build_legacy_delete_args(&self, ip: IpAddr) -> Vec<String> {
        let set_name = set_for_ip(ip);
        let elem = format!("{{ {ip} }}");
        vec![
            "delete".into(),
            "element".into(),
            "inet".into(),
            self.config.table_name.clone(),
            set_name.into(),
            elem,
        ]
    }
}

fn is_element_already_absent(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such file or directory") || lower.contains("element does not exist")
}

fn is_destroy_unsupported(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("syntax error") && lower.contains("destroy")
}

fn set_for_ip(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "blocked_v4",
        IpAddr::V6(_) => "blocked_v6",
    }
}

fn validate_nft_identifier(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!("invalid nftables table name '{name}'"));
    }
    Ok(())
}

#[async_trait]
impl Actuator for NftablesActuator {
    fn name(&self) -> &str {
        "nftables"
    }

    async fn execute(&self, command: &ActionCommand) -> PortResult<ActuatorOutcome> {
        let (ip, ttl_secs) = match command {
            ActionCommand::TempBanIp { ip, ttl_secs, .. } => (*ip, *ttl_secs),
            other => {
                return Err(format!(
                    "nftables actuator does not support action {}",
                    other.tool_name()
                ))
            }
        };

        let args = self.build_add_args(ip, ttl_secs);
        if self.config.dry_run {
            return Ok(ActuatorOutcome::simulated(Some(format!("nft-dry:{ip}"))));
        }

        let output = Command::new("nft")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("failed to run nft: {e}"))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("nft add failed: {err}"));
        }

        Ok(ActuatorOutcome::applied(Some(format!("nft:{ip}"))))
    }

    async fn revert(&self, target: &str, _external_ref: Option<&str>) -> PortResult<()> {
        let ip: IpAddr = target
            .parse()
            .map_err(|e| format!("nftables revert invalid ip '{target}': {e}"))?;
        let args = self.build_delete_args(ip);
        if self.config.dry_run {
            return Ok(());
        }

        let output = Command::new("nft")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("failed to run nft destroy: {e}"))?;

        if output.status.success() {
            return Ok(());
        }

        let err = String::from_utf8_lossy(&output.stderr);
        if is_element_already_absent(&err) {
            return Ok(());
        }

        if is_destroy_unsupported(&err) {
            let legacy_args = self.build_legacy_delete_args(ip);
            let legacy_out = Command::new("nft")
                .args(&legacy_args)
                .output()
                .await
                .map_err(|e| format!("failed to run nft delete fallback: {e}"))?;
            if legacy_out.status.success() {
                return Ok(());
            }
            let legacy_err = String::from_utf8_lossy(&legacy_out.stderr);
            if is_element_already_absent(&legacy_err) {
                return Ok(());
            }
            return Err(format!("nft delete failed: {legacy_err}"));
        }

        Err(format!("nft destroy failed: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nftables_builds_timeout_args_for_v4_and_v6_and_runs_dry_run() {
        let act = NftablesActuator::new(NftablesConfig::default()).unwrap();
        let v4: IpAddr = "203.0.113.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();

        assert_eq!(
            act.build_add_args(v4, 600),
            vec![
                "add",
                "element",
                "inet",
                "sentinel_defense",
                "blocked_v4",
                "{ 203.0.113.10 timeout 600s }"
            ]
        );
        assert_eq!(
            act.build_add_args(v6, 300),
            vec![
                "add",
                "element",
                "inet",
                "sentinel_defense",
                "blocked_v6",
                "{ 2001:db8::1 timeout 300s }"
            ]
        );
        assert_eq!(
            act.build_delete_args(v4),
            vec![
                "destroy",
                "element",
                "inet",
                "sentinel_defense",
                "blocked_v4",
                "{ 203.0.113.10 }"
            ]
        );
        assert!(is_element_already_absent(
            "Error: Could not process rule: No such file or directory"
        ));
        assert!(is_destroy_unsupported(
            "Error: syntax error, unexpected destroy"
        ));

        let outcome = act
            .execute(&ActionCommand::TempBanIp {
                ip: v4,
                ttl_secs: 600,
                reason: "ssh brute force".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            outcome,
            ActuatorOutcome::Simulated {
                external_ref: Some("nft-dry:203.0.113.10".into()),
            }
        );
        act.revert("203.0.113.10", outcome.external_ref())
            .await
            .unwrap();
    }
}

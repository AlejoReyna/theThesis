use async_trait::async_trait;
use dd_domain::ports::{Actuator, PortResult};
use dd_domain::ActionCommand;
pub use dd_domain::TarpitRegistry;
use std::net::IpAddr;

pub struct TarpitActuator {
    registry: TarpitRegistry,
}

impl TarpitActuator {
    pub fn new(registry: TarpitRegistry) -> Self {
        Self { registry }
    }
}

#[async_trait]
impl Actuator for TarpitActuator {
    fn name(&self) -> &str {
        "tarpit"
    }

    async fn execute(&self, command: &ActionCommand) -> PortResult<Option<String>> {
        match command {
            ActionCommand::EnableTarpit { ip, ttl_secs, .. } => {
                self.registry.add(*ip, *ttl_secs)?;
                Ok(Some(format!("tarpit:{ip}")))
            }
            other => Err(format!(
                "tarpit actuator does not support action {}",
                other.tool_name()
            )),
        }
    }

    async fn revert(&self, target: &str, _external_ref: Option<&str>) -> PortResult<()> {
        let ip: IpAddr = target
            .parse()
            .map_err(|e| format!("tarpit revert invalid ip '{target}': {e}"))?;
        self.registry.remove(ip)
    }
}

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use dd_domain::ports::{Actuator, PortResult};
use dd_domain::ActionCommand;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

#[derive(Debug, Default, Clone)]
pub struct TarpitRegistry {
    entries: Arc<RwLock<HashMap<IpAddr, DateTime<Utc>>>>,
}

impl TarpitRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, ip: IpAddr, ttl_secs: u64) -> Result<(), String> {
        let expires_at = Utc::now() + Duration::seconds(ttl_secs as i64);
        self.entries
            .write()
            .map_err(|_| "tarpit lock poisoned".to_string())?
            .insert(ip, expires_at);
        Ok(())
    }

    pub fn remove(&self, ip: IpAddr) -> Result<(), String> {
        self.entries
            .write()
            .map_err(|_| "tarpit lock poisoned".to_string())?
            .remove(&ip);
        Ok(())
    }

    pub fn is_tarpitted(&self, ip: IpAddr, now: DateTime<Utc>) -> bool {
        self.entries
            .read()
            .ok()
            .and_then(|map| map.get(&ip).copied())
            .is_some_and(|exp| exp > now)
    }

    pub fn prune(&self, now: DateTime<Utc>) -> usize {
        let Ok(mut map) = self.entries.write() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, exp| *exp > now);
        before.saturating_sub(map.len())
    }
}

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

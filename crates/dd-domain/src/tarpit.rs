use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// Shared, thread-safe registry of dynamically tarpitted client IP addresses.
///
/// Lives in `dd-domain` (pure in-memory state, no I/O) so both actuators (`dd-broker`)
/// and HTTP listeners/proxies (`dd-collectors` / `dd-proxy`) consult the exact same instance.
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
            .insert(ip.to_canonical(), expires_at);
        Ok(())
    }

    pub fn remove(&self, ip: IpAddr) -> Result<(), String> {
        self.entries
            .write()
            .map_err(|_| "tarpit lock poisoned".to_string())?
            .remove(&ip.to_canonical());
        Ok(())
    }

    pub fn is_tarpitted(&self, ip: IpAddr, now: DateTime<Utc>) -> bool {
        let canonical = ip.to_canonical();
        self.entries
            .read()
            .ok()
            .and_then(|map| map.get(&canonical).copied())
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

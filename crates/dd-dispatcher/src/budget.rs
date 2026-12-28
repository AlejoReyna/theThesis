use chrono::{DateTime, Duration, Utc};
use dd_domain::ports::{BudgetRecord, StateStore};
use dd_domain::PolicyConfig;
use std::sync::Mutex;
use uuid::Uuid;

pub struct BudgetGuard {
    hourly_limit_usd: f64,
    daily_limit_usd: f64,
}

impl BudgetGuard {
    pub fn from_policy(policy: &PolicyConfig) -> Self {
        Self {
            hourly_limit_usd: policy.hourly_budget_usd,
            daily_limit_usd: policy.daily_budget_usd,
        }
    }

    pub async fn check_can_spend(
        &self,
        store: &dyn StateStore,
        requested_max_cost_usd: f64,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let hour_spent = store
            .sum_budget_since(now - Duration::hours(1))
            .await?;
        if hour_spent + requested_max_cost_usd > self.hourly_limit_usd {
            return Err(format!(
                "hourly budget exceeded (spent={hour_spent:.4}, requested={requested_max_cost_usd:.4}, limit={:.4})",
                self.hourly_limit_usd
            ));
        }

        let day_spent = store
            .sum_budget_since(now - Duration::hours(24))
            .await?;
        if day_spent + requested_max_cost_usd > self.daily_limit_usd {
            return Err(format!(
                "daily budget exceeded (spent={day_spent:.4}, requested={requested_max_cost_usd:.4}, limit={:.4})",
                self.daily_limit_usd
            ));
        }

        Ok(())
    }

    pub async fn record_spend(
        &self,
        store: &dyn StateStore,
        agent_name: &str,
        model: &str,
        estimated_cost_usd: f64,
        tokens_in: u64,
        tokens_out: u64,
    ) -> Result<(), String> {
        store
            .record_budget_usage(&BudgetRecord {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                agent_name: agent_name.to_string(),
                model: model.to_string(),
                estimated_cost_usd,
                tokens_in,
                tokens_out,
            })
            .await
    }
}

#[derive(Debug)]
struct BreakerState {
    consecutive_failures: usize,
    opened_until: Option<DateTime<Utc>>,
}

pub struct CircuitBreaker {
    failure_threshold: usize,
    open_duration: Duration,
    state: Mutex<BreakerState>,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: usize, open_duration_secs: i64) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            open_duration: Duration::seconds(open_duration_secs.max(1)),
            state: Mutex::new(BreakerState {
                consecutive_failures: 0,
                opened_until: None,
            }),
        }
    }

    pub fn allow_request(&self, now: DateTime<Utc>) -> Result<(), String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "circuit breaker mutex poisoned".to_string())?;
        if let Some(until) = guard.opened_until {
            if now < until {
                return Err(format!("circuit breaker open until {}", until.to_rfc3339()));
            }
            // Half-open: reset and allow probe
            guard.opened_until = None;
            guard.consecutive_failures = 0;
        }
        Ok(())
    }

    pub fn record_success(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.consecutive_failures = 0;
            guard.opened_until = None;
        }
    }

    pub fn record_failure(&self, now: DateTime<Utc>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            if guard.consecutive_failures >= self.failure_threshold {
                guard.opened_until = Some(now + self.open_duration);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dd_storage::SqliteStore;

    #[tokio::test]
    async fn budget_guard_enforces_hourly_and_daily_limits() {
        let store = SqliteStore::open_in_memory().unwrap();
        let policy = PolicyConfig {
            hourly_budget_usd: 0.10,
            daily_budget_usd: 0.20,
            ..Default::default()
        };
        let guard = BudgetGuard::from_policy(&policy);
        let now = Utc::now();

        assert!(guard.check_can_spend(&store, 0.05, now).await.is_ok());
        guard
            .record_spend(&store, "agent", "model", 0.08, 100, 50)
            .await
            .unwrap();
        assert!(guard.check_can_spend(&store, 0.05, now).await.is_err());
    }

    #[test]
    fn circuit_breaker_opens_after_threshold_and_closes_after_cooldown() {
        let cb = CircuitBreaker::new(3, 60);
        let now = Utc::now();

        assert!(cb.allow_request(now).is_ok());
        cb.record_failure(now);
        cb.record_failure(now);
        assert!(cb.allow_request(now).is_ok());
        cb.record_failure(now);
        assert!(cb.allow_request(now + Duration::seconds(10)).is_err());
        assert!(cb.allow_request(now + Duration::seconds(65)).is_ok());
    }
}

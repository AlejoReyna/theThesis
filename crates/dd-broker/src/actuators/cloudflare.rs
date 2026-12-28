use async_trait::async_trait;
use dd_domain::ports::{Actuator, ActuatorOutcome, PortResult};
use dd_domain::ActionCommand;
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct CloudflareConfig {
    pub api_token: String,
    pub zone_id: String,
    pub api_base_url: String,
}

impl CloudflareConfig {
    pub fn from_env(api_token_env: &str, zone_id: impl Into<String>) -> Result<Self, String> {
        let api_token = std::env::var(api_token_env)
            .map_err(|_| format!("missing cloudflare api token env var '{api_token_env}'"))?;
        Ok(Self {
            api_token,
            zone_id: zone_id.into(),
            api_base_url: "https://api.cloudflare.com/client/v4".to_string(),
        })
    }
}

pub struct CloudflareActuator {
    config: CloudflareConfig,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct CfResponse {
    success: bool,
    result: Option<CfRuleResult>,
    #[serde(default)]
    errors: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CfRuleResult {
    id: String,
}

impl CloudflareActuator {
    pub fn new(config: CloudflareConfig) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("build cloudflare reqwest client: {e}"))?;
        Ok(Self { config, client })
    }

    fn access_rules_url(&self) -> String {
        format!(
            "{}/zones/{}/firewall/access_rules/rules",
            self.config.api_base_url.trim_end_matches('/'),
            self.config.zone_id
        )
    }
}

#[async_trait]
impl Actuator for CloudflareActuator {
    fn name(&self) -> &str {
        "cloudflare"
    }

    async fn execute(&self, command: &ActionCommand) -> PortResult<ActuatorOutcome> {
        let (ip, mode, reason) = match command {
            ActionCommand::TempBanIp { ip, reason, .. } => (*ip, "block", reason.as_str()),
            ActionCommand::ChallengeIp { ip, reason, .. } => {
                (*ip, "managed_challenge", reason.as_str())
            }
            other => {
                return Err(format!(
                    "cloudflare actuator does not support action {}",
                    other.tool_name()
                ))
            }
        };

        let target = match ip {
            IpAddr::V4(_) => "ip",
            IpAddr::V6(_) => "ip6",
        };

        let payload = serde_json::json!({
            "mode": mode,
            "configuration": {
                "target": target,
                "value": ip.to_string(),
            },
            "notes": format!("daredevil: {reason}")
        });

        let resp = self
            .client
            .post(self.access_rules_url())
            .bearer_auth(&self.config.api_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("cloudflare request failed: {e}"))?;

        let status = resp.status();
        let body: CfResponse = resp
            .json()
            .await
            .map_err(|e| format!("cloudflare invalid json response ({status}): {e}"))?;

        if !status.is_success() || !body.success {
            return Err(format!(
                "cloudflare API error {status}: {:?}",
                body.errors
            ));
        }

        let rule_id = body
            .result
            .map(|r| r.id)
            .ok_or_else(|| "cloudflare response missing result.id".to_string())?;

        Ok(ActuatorOutcome::applied(Some(rule_id)))
    }

    async fn revert(&self, _target: &str, external_ref: Option<&str>) -> PortResult<()> {
        let rule_id = external_ref
            .ok_or_else(|| "cloudflare revert requires external_ref rule_id".to_string())?;
        let url = format!("{}/{}", self.access_rules_url(), rule_id);
        let resp = self
            .client
            .delete(url)
            .bearer_auth(&self.config.api_token)
            .send()
            .await
            .map_err(|e| format!("cloudflare delete request failed: {e}"))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("cloudflare delete error {status}: {text}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, post};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[derive(Default, Clone)]
    struct MockCfState {
        created_modes: Arc<Mutex<Vec<String>>>,
        deleted_ids: Arc<Mutex<Vec<String>>>,
    }

    async fn mock_create_rule(
        State(st): State<MockCfState>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != "Bearer cf-secret-token" {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"success": false, "errors": ["bad token"]})),
            );
        }
        let mode = body["mode"].as_str().unwrap_or("").to_string();
        st.created_modes.lock().unwrap().push(mode);
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "success": true,
                "result": { "id": "cf-rule-999" }
            })),
        )
    }

    async fn mock_delete_rule(
        State(st): State<MockCfState>,
        Path((_zone, rule_id)): Path<(String, String)>,
    ) -> Json<serde_json::Value> {
        st.deleted_ids.lock().unwrap().push(rule_id);
        Json(serde_json::json!({"success": true}))
    }

    #[tokio::test]
    async fn cloudflare_actuator_creates_block_challenge_and_reverts() {
        let state = MockCfState::default();
        let app = Router::new()
            .route(
                "/zones/{zone}/firewall/access_rules/rules",
                post(mock_create_rule),
            )
            .route(
                "/zones/{zone}/firewall/access_rules/rules/{id}",
                delete(mock_delete_rule),
            )
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let actuator = CloudflareActuator::new(CloudflareConfig {
            api_token: "cf-secret-token".into(),
            zone_id: "zone-abc".into(),
            api_base_url: format!("http://{addr}"),
        })
        .unwrap();

        let ip: IpAddr = "203.0.113.55".parse().unwrap();
        let outcome = actuator
            .execute(&ActionCommand::TempBanIp {
                ip,
                ttl_secs: 600,
                reason: "canary".into(),
            })
            .await
            .unwrap();
        let ext_ref = match outcome {
            ActuatorOutcome::Applied { external_ref } => {
                external_ref.expect("cloudflare applied outcome must carry a rule id")
            }
            other => panic!("expected applied cloudflare outcome, got {other:?}"),
        };
        assert_eq!(ext_ref, "cf-rule-999");

        actuator
            .execute(&ActionCommand::ChallengeIp {
                ip,
                ttl_secs: 300,
                reason: "probe".into(),
            })
            .await
            .unwrap();

        actuator
            .revert("203.0.113.55", Some(&ext_ref))
            .await
            .unwrap();

        assert_eq!(
            *state.created_modes.lock().unwrap(),
            vec!["block".to_string(), "managed_challenge".to_string()]
        );
        assert_eq!(
            *state.deleted_ids.lock().unwrap(),
            vec!["cf-rule-999".to_string()]
        );

        handle.abort();
    }
}

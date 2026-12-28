use async_trait::async_trait;
use dd_domain::ports::{Actuator, ActuatorOutcome, PortResult};
use dd_domain::{ActionCommand, PolicyDecision, PolicyEngine};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ActuatordRequest {
    Execute {
        auth_secret: String,
        actuator: String,
        command: ActionCommand,
    },
    Revert {
        auth_secret: String,
        actuator: String,
        target: String,
        external_ref: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActuatordResponse {
    pub ok: bool,
    pub outcome: Option<ActuatorOutcome>,
    pub error: Option<String>,
}

pub struct UnixSocketActuator {
    actuator_name: String,
    socket_path: PathBuf,
    auth_secret: String,
}

impl UnixSocketActuator {
    pub fn new(
        actuator_name: impl Into<String>,
        socket_path: impl Into<PathBuf>,
        auth_secret: impl Into<String>,
    ) -> Self {
        Self {
            actuator_name: actuator_name.into(),
            socket_path: socket_path.into(),
            auth_secret: auth_secret.into(),
        }
    }

    async fn send_request(&self, req: &ActuatordRequest) -> PortResult<ActuatordResponse> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| format!("connect actuatord socket {}: {e}", self.socket_path.display()))?;

        let mut payload =
            serde_json::to_vec(req).map_err(|e| format!("serialize ipc request: {e}"))?;
        payload.push(b'\n');

        stream
            .write_all(&payload)
            .await
            .map_err(|e| format!("write ipc request: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush ipc request: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read ipc response: {e}"))?;

        serde_json::from_str(line.trim()).map_err(|e| format!("parse ipc response: {e}"))
    }
}

#[async_trait]
impl Actuator for UnixSocketActuator {
    fn name(&self) -> &str {
        &self.actuator_name
    }

    async fn execute(&self, command: &ActionCommand) -> PortResult<ActuatorOutcome> {
        let resp = self
            .send_request(&ActuatordRequest::Execute {
                auth_secret: self.auth_secret.clone(),
                actuator: self.actuator_name.clone(),
                command: command.clone(),
            })
            .await?;

        if resp.ok {
            resp.outcome
                .ok_or_else(|| "actuatord response missing actuator outcome".to_string())
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| "actuatord execution failed".to_string()))
        }
    }

    async fn revert(&self, target: &str, external_ref: Option<&str>) -> PortResult<()> {
        let resp = self
            .send_request(&ActuatordRequest::Revert {
                auth_secret: self.auth_secret.clone(),
                actuator: self.actuator_name.clone(),
                target: target.to_string(),
                external_ref: external_ref.map(ToString::to_string),
            })
            .await?;

        if resp.ok {
            Ok(())
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| "actuatord revert failed".to_string()))
        }
    }
}

pub async fn serve_actuatord_unix(
    socket_path: &Path,
    auth_secret: String,
    policy: PolicyEngine,
    actuators: HashMap<String, Arc<dyn Actuator>>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create socket dir: {e}"))?;
        }
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .map_err(|e| format!("remove stale socket {}: {e}", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("bind unix socket {}: {e}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", socket_path.display()))?;

    let actuators = Arc::new(actuators);
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let secret = auth_secret.clone();
                    let pol = policy.clone();
                    let acts = actuators.clone();
                    tokio::spawn(async move {
                        handle_ipc_conn(stream, &secret, &pol, &acts).await;
                    });
                }
                Err(e) => {
                    warn!(error = %e, "actuatord unix accept error");
                    break;
                }
            }
        }
    });

    Ok(handle)
}

async fn handle_ipc_conn(
    stream: UnixStream,
    expected_secret: &str,
    policy: &PolicyEngine,
    actuators: &HashMap<String, Arc<dyn Actuator>>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    if reader.read_line(&mut line).await.is_err() {
        return;
    }

    let resp = match serde_json::from_str::<ActuatordRequest>(line.trim()) {
        Err(e) => ActuatordResponse {
            ok: false,
            outcome: None,
            error: Some(format!("invalid request json: {e}")),
        },
        Ok(ActuatordRequest::Execute {
            auth_secret,
            actuator,
            command,
        }) => {
            if !constant_time_eq(&auth_secret, expected_secret) {
                ActuatordResponse {
                    ok: false,
                    outcome: None,
                    error: Some("unauthorized ipc secret".into()),
                }
            } else if let PolicyDecision::Deny { reason } = policy.evaluate(&command) {
                // Double Barrier: actuatord never executes against immutable allowlist / bounds
                ActuatordResponse {
                    ok: false,
                    outcome: None,
                    error: Some(format!("actuatord double-barrier denied: {reason}")),
                }
            } else if let Some(act) = actuators.get(&actuator) {
                match act.execute(&command).await {
                    Ok(outcome) => ActuatordResponse {
                        ok: true,
                        outcome: Some(outcome),
                        error: None,
                    },
                    Err(e) => ActuatordResponse {
                        ok: false,
                        outcome: None,
                        error: Some(e),
                    },
                }
            } else {
                ActuatordResponse {
                    ok: false,
                    outcome: None,
                    error: Some(format!("unknown actuator '{actuator}'")),
                }
            }
        }
        Ok(ActuatordRequest::Revert {
            auth_secret,
            actuator,
            target,
            external_ref,
        }) => {
            if !constant_time_eq(&auth_secret, expected_secret) {
                ActuatordResponse {
                    ok: false,
                    outcome: None,
                    error: Some("unauthorized ipc secret".into()),
                }
            } else if let Some(act) = actuators.get(&actuator) {
                match act.revert(&target, external_ref.as_deref()).await {
                    Ok(()) => ActuatordResponse {
                        ok: true,
                        outcome: None,
                        error: None,
                    },
                    Err(e) => ActuatordResponse {
                        ok: false,
                        outcome: None,
                        error: Some(e),
                    },
                }
            } else {
                ActuatordResponse {
                    ok: false,
                    outcome: None,
                    error: Some(format!("unknown actuator '{actuator}'")),
                }
            }
        }
    };

    if let Ok(mut out) = serde_json::to_vec(&resp) {
        out.push(b'\n');
        let _ = write_half.write_all(&out).await;
        let _ = write_half.flush().await;
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::{NftablesActuator, NftablesConfig};
    use dd_domain::{AutonomyMode, PolicyConfig};

    #[tokio::test]
    async fn unix_socket_ipc_executes_reverts_and_enforces_secret_and_double_barrier() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("dd.sock");

        let policy = PolicyEngine::new(PolicyConfig {
            mode: AutonomyMode::Guarded,
            ..Default::default()
        });
        let nft = Arc::new(NftablesActuator::new(NftablesConfig::default()).unwrap());
        let mut actuators: HashMap<String, Arc<dyn Actuator>> = HashMap::new();
        actuators.insert("nftables".into(), nft);

        let srv = serve_actuatord_unix(&sock_path, "ipc-secret-123".into(), policy, actuators)
            .await
            .unwrap();

        let client = UnixSocketActuator::new("nftables", &sock_path, "ipc-secret-123");
        let outcome = client
            .execute(&ActionCommand::TempBanIp {
                ip: "203.0.113.5".parse().unwrap(),
                ttl_secs: 300,
                reason: "ssh brute".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            outcome,
            ActuatorOutcome::Simulated {
                external_ref: Some("nft-dry:203.0.113.5".into()),
            }
        );
        client
            .revert("203.0.113.5", outcome.external_ref())
            .await
            .unwrap();

        // Double Barrier rejects allowlisted IP even directly over IPC
        let barrier_err = client
            .execute(&ActionCommand::TempBanIp {
                ip: "192.168.1.1".parse().unwrap(),
                ttl_secs: 300,
                reason: "bypass".into(),
            })
            .await
            .unwrap_err();
        assert!(barrier_err.contains("double-barrier denied"));

        // Bad secret rejected
        let bad_client = UnixSocketActuator::new("nftables", &sock_path, "wrong-secret");
        let auth_err = bad_client
            .execute(&ActionCommand::TempBanIp {
                ip: "203.0.113.5".parse().unwrap(),
                ttl_secs: 300,
                reason: "bad".into(),
            })
            .await
            .unwrap_err();
        assert!(auth_err.contains("unauthorized"));

        srv.abort();
    }
}

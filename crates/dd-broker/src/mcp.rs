use crate::engine::BrokerEngine;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub fn mcp_router(engine: Arc<BrokerEngine>) -> Router {
    Router::new().route("/mcp", post(handle_mcp)).with_state(engine)
}

pub async fn spawn_mcp_server(
    bind_addr: &str,
    engine: Arc<BrokerEngine>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("bind MCP server on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("MCP server local_addr: {e}"))?;

    let app = mcp_router(engine);
    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            warn!(error = %e, "MCP server stopped with error");
        }
    });

    Ok((local_addr, handle))
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get("authorization")?.to_str().ok()?;
    raw.strip_prefix("Bearer ").map(str::trim)
}

async fn handle_mcp(
    State(engine): State<Arc<BrokerEngine>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> (StatusCode, Json<JsonRpcResponse>) {
    let Some(bearer) = extract_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(JsonRpcResponse::err(
                req.id,
                -32001,
                "missing Authorization: Bearer <capability_token>",
            )),
        );
    };

    let cap = match engine.tokens.inspect(bearer) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(JsonRpcResponse::err(req.id, -32001, e)),
            );
        }
    };

    match req.method.as_str() {
        "initialize" => (
            StatusCode::OK,
            Json(JsonRpcResponse::ok(
                req.id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "daredevil-action-broker",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "capabilities": {
                        "resources": {},
                        "tools": {}
                    }
                }),
            )),
        ),

        "tools/list" => {
            let tools = allowed_tool_schemas(&cap.allowed_tools);
            (
                StatusCode::OK,
                Json(JsonRpcResponse::ok(req.id, json!({ "tools": tools }))),
            )
        }

        "tools/call" => {
            let Some(name) = req.params.get("name").and_then(|v| v.as_str()) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(JsonRpcResponse::err(req.id, -32602, "missing params.name")),
                );
            };
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match engine.call_tool(bearer, name, args).await {
                Ok(outcome) => {
                    let text = serde_json::to_string_pretty(&outcome).unwrap_or_default();
                    (
                        StatusCode::OK,
                        Json(JsonRpcResponse::ok(
                            req.id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "structuredContent": outcome,
                            }),
                        )),
                    )
                }
                Err(e) => (
                    StatusCode::OK,
                    Json(JsonRpcResponse::err(req.id, -32000, e)),
                ),
            }
        }

        "resources/list" => {
            let mut resources = vec![
                json!({
                    "uri": format!("incident://{}/dossier", cap.incident_id),
                    "name": "Incident Dossier (Sanitized)",
                    "mimeType": "application/json",
                }),
                json!({
                    "uri": "system://health",
                    "name": "Daredevil System Health",
                    "mimeType": "application/json",
                }),
            ];

            if let Ok(Some(inc)) = engine.store.get_incident(cap.incident_id).await {
                if let Some(ip) = inc.client_ip {
                    resources.push(json!({
                        "uri": format!("ip://{ip}/history"),
                        "name": format!("IP Reputation & History ({ip})"),
                        "mimeType": "application/json",
                    }));
                }
            }

            for pb in engine.knowledge.list() {
                resources.push(json!({
                    "uri": format!("kb://playbooks/{}", pb.slug),
                    "name": pb.title,
                    "mimeType": "text/markdown",
                }));
            }

            (
                StatusCode::OK,
                Json(JsonRpcResponse::ok(
                    req.id,
                    json!({ "resources": resources }),
                )),
            )
        }

        "resources/read" => {
            let Some(uri) = req.params.get("uri").and_then(|v| v.as_str()) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(JsonRpcResponse::err(req.id, -32602, "missing params.uri")),
                );
            };
            match read_resource(&engine, cap.incident_id, uri).await {
                Ok((mime, text)) => (
                    StatusCode::OK,
                    Json(JsonRpcResponse::ok(
                        req.id,
                        json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": mime,
                                "text": text,
                            }]
                        }),
                    )),
                ),
                Err(e) => (
                    StatusCode::OK,
                    Json(JsonRpcResponse::err(req.id, -32602, e)),
                ),
            }
        }

        other => (
            StatusCode::OK,
            Json(JsonRpcResponse::err(
                req.id,
                -32601,
                format!("method '{other}' not found"),
            )),
        ),
    }
}

async fn read_resource(
    engine: &BrokerEngine,
    scoped_incident_id: Uuid,
    uri: &str,
) -> Result<(&'static str, String), String> {
    if let Some(rest) = uri.strip_prefix("incident://") {
        let Some(id_str) = rest.strip_suffix("/dossier") else {
            return Err("invalid incident resource URI".to_string());
        };
        let requested_id =
            Uuid::parse_str(id_str).map_err(|e| format!("invalid incident uuid: {e}"))?;
        if requested_id != scoped_incident_id {
            return Err("capability token cannot read a different incident dossier".to_string());
        }
        let inc = engine
            .store
            .get_incident(requested_id)
            .await?
            .ok_or_else(|| "incident not found".to_string())?;
        let text = serde_json::to_string_pretty(&inc.dossier).map_err(|e| e.to_string())?;
        return Ok(("application/json", text));
    }

    if let Some(rest) = uri.strip_prefix("ip://") {
        let Some(ip_str) = rest.strip_suffix("/history") else {
            return Err("invalid ip resource URI".to_string());
        };
        let ip = ip_str
            .parse::<std::net::IpAddr>()
            .map_err(|e| format!("invalid ip: {e}"))?;
        let rep = engine.store.get_ip_reputation(ip).await?;
        let text = serde_json::to_string_pretty(&json!({
            "ip": ip.to_string(),
            "reputation": rep,
        }))
        .map_err(|e| e.to_string())?;
        return Ok(("application/json", text));
    }

    if uri == "system://health" {
        let active = engine.store.list_active_mitigations(50).await?;
        let text = serde_json::to_string_pretty(&json!({
            "mode": engine.policy.config().mode,
            "active_mitigations": active.len(),
            "knowledge_playbooks": engine.knowledge.len(),
            "registered_actuators": engine.actuators.keys().collect::<Vec<_>>(),
        }))
        .map_err(|e| e.to_string())?;
        return Ok(("application/json", text));
    }

    if let Some(slug) = uri.strip_prefix("kb://playbooks/") {
        let pb = engine
            .knowledge
            .get(slug)
            .ok_or_else(|| format!("playbook '{slug}' not found"))?;
        return Ok(("text/markdown", pb.content.clone()));
    }

    Err(format!("unknown resource URI '{uri}'"))
}

pub fn allowed_tool_schemas(allowed: &[String]) -> Vec<Value> {
    all_tool_definitions()
        .into_iter()
        .filter(|t| {
            t.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|name| allowed.iter().any(|a| a == name))
        })
        .collect()
}

fn all_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "query_ip_events",
            "description": "Read local IP reputation and recent incidents for an IP address.",
            "inputSchema": {
                "type": "object",
                "properties": { "ip": { "type": "string" } },
                "required": ["ip"]
            }
        }),
        json!({
            "name": "search_defense_playbook",
            "description": "Search curated MITRE D3FEND / OWASP defensive playbooks.",
            "inputSchema": {
                "type": "object",
                "properties": { "query": { "type": "string" } },
                "required": ["query"]
            }
        }),
        json!({
            "name": "temp_ban_ip",
            "description": "Temporarily ban an attacker IP at the edge actuator (with TTL).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "ttl_secs": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" }
                },
                "required": ["ip", "ttl_secs", "reason"]
            }
        }),
        json!({
            "name": "challenge_ip",
            "description": "Apply a Cloudflare managed challenge to an IP (with TTL).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "ttl_secs": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" }
                },
                "required": ["ip", "ttl_secs", "reason"]
            }
        }),
        json!({
            "name": "enable_tarpit",
            "description": "Slow down HTTP responses to waste an AI attacker's time and tokens.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "ttl_secs": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" }
                },
                "required": ["ip", "ttl_secs", "reason"]
            }
        }),
        json!({
            "name": "rate_limit_ip",
            "description": "Temporarily rate-limit requests per second from an IP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "rps": { "type": "integer", "minimum": 1 },
                    "ttl_secs": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" }
                },
                "required": ["ip", "rps", "ttl_secs", "reason"]
            }
        }),
        json!({
            "name": "isolate_container",
            "description": "Propose isolating a compromised Docker container (requires approval in guarded mode).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "container": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["container", "reason"]
            }
        }),
        json!({
            "name": "escalate_to_agent",
            "description": "Request escalation to a stronger specialist agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_agent": { "type": "string" },
                    "summary": { "type": "string" }
                },
                "required": ["target_agent", "summary"]
            }
        }),
        json!({
            "name": "submit_verdict",
            "description": "Submit structured final verdict for the incident.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "threat_type": { "type": "string" },
                    "confidence_pct": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "summary": { "type": "string" }
                },
                "required": ["threat_type", "confidence_pct", "summary"]
            }
        }),
    ]
}

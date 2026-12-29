use crate::client_ip::{default_trusted_proxies, resolve_client_ip, ProxyHeaders};
use async_trait::async_trait;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use chrono::Utc;
use dd_domain::ports::{Collector, PortResult};
use dd_domain::{
    canonicalize_http_path, canonicalize_http_target, SecurityEvent, Severity, Surface,
    TarpitRegistry,
};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tracing::{info, warn};

/// Hard ceiling of 64 KiB per request body; combined with `default_max_tarpit_conns = 32`,
/// concurrent request-body buffers are bounded to <= 2 MiB under load (preserving H1 < 30 MB).
const MAX_HONEYPOT_BODY_BYTES: usize = 64 * 1024;
const DYNAMIC_TARPIT_DEFAULT_DELAY_MS: u64 = 1500;

#[derive(Debug, Clone, Deserialize)]
pub struct HoneypotConfig {
    pub bind_addr: String,
    #[serde(default = "default_canary_paths")]
    pub canary_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub trust_cloudflare_header: bool,
    /// Peers allowed to convey the client address in proxy headers.
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<IpNet>,
    #[serde(default)]
    pub tarpit_delay_ms: u64,
    #[serde(default = "default_max_tarpit_conns")]
    pub max_concurrent_tarpits: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_tarpit_conns() -> usize {
    32
}

fn default_canary_paths() -> Vec<String> {
    vec![
        "/.env".into(),
        "/.git/config".into(),
        "/wp-login.php".into(),
        "/api/admin/debug".into(),
        "/actuator/env".into(),
    ]
}

#[derive(Clone)]
struct HoneypotState {
    tx: mpsc::Sender<SecurityEvent>,
    canary_paths: Vec<String>,
    trust_cloudflare_header: bool,
    trusted_proxies: Arc<[IpNet]>,
    tarpit_delay_ms: u64,
    tarpit_sem: Arc<Semaphore>,
    tarpit_registry: TarpitRegistry,
}

pub struct HoneypotCollector {
    config: HoneypotConfig,
    tarpit_registry: TarpitRegistry,
}

impl HoneypotCollector {
    pub fn new(config: HoneypotConfig) -> Self {
        Self {
            config,
            tarpit_registry: TarpitRegistry::new(),
        }
    }

    pub fn with_tarpit_registry(mut self, registry: TarpitRegistry) -> Self {
        self.tarpit_registry = registry;
        self
    }

    pub async fn bind_and_run_with_addr(
        &self,
        addr: &str,
        tx: mpsc::Sender<SecurityEvent>,
    ) -> PortResult<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind honeypot on {addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("honeypot local_addr: {e}"))?;

        let state = HoneypotState {
            tx,
            canary_paths: self
                .config
                .canary_paths
                .iter()
                .map(|p| canonicalize_http_path(p))
                .collect(),
            trust_cloudflare_header: self.config.trust_cloudflare_header,
            trusted_proxies: self.config.trusted_proxies.clone().into(),
            tarpit_delay_ms: self.config.tarpit_delay_ms,
            tarpit_sem: Arc::new(Semaphore::new(self.config.max_concurrent_tarpits.max(1))),
            tarpit_registry: self.tarpit_registry.clone(),
        };

        let app = Router::new()
            .route("/", any(handle_honeypot_request))
            .route("/{*rest}", any(handle_honeypot_request))
            .layer(DefaultBodyLimit::max(MAX_HONEYPOT_BODY_BYTES))
            .with_state(state);

        let handle = tokio::spawn(async move {
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(listener, service).await {
                warn!(error = %e, "honeypot server stopped with error");
            }
        });

        Ok((local_addr, handle))
    }
}

fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    trust_cf: bool,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer = peer_addr.ip().to_canonical();
    if !trust_cf {
        return peer;
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
    };
    // Repeated or non-text values are kept, so that they are rejected instead of taken as absent.
    let cf_values: Vec<&str> = headers
        .get_all("cf-connecting-ip")
        .iter()
        .map(|v| v.to_str().unwrap_or_default())
        .collect();
    let claims = ProxyHeaders {
        cf_connecting_ip: (!cf_values.is_empty()).then(|| cf_values.join(", ")),
        forwarded_for: header("x-forwarded-for"),
        ..Default::default()
    };
    resolve_client_ip(Some(peer), &claims, trusted_proxies).unwrap_or(peer)
}

async fn handle_honeypot_request(
    State(state): State<HoneypotState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let path = canonicalize_http_path(uri.path());
    let canonical_uri = canonicalize_http_target(&uri.to_string());
    let client_ip = extract_client_ip(
        &headers,
        peer_addr,
        state.trust_cloudflare_header,
        &state.trusted_proxies,
    );
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let is_canary = state.canary_paths.iter().any(|c| path.starts_with(c));
    let event_type = if is_canary {
        "canary_hit"
    } else {
        "honeypot_probe"
    };
    let severity = if is_canary {
        Severity::High
    } else {
        Severity::Medium
    };

    let auth_excerpt = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| format!(" Authorization: {v}"))
        .unwrap_or_default();

    let summary = format!(
        "Honeypot {event_type}: {} {}{}",
        method,
        canonical_uri,
        auth_excerpt
    );

    let mut ev = SecurityEvent::new(Surface::Http, "honeypot", severity, event_type, summary);
    ev.client_ip = Some(client_ip);
    ev.method = Some(method.to_string());
    ev.path = Some(canonical_uri);
    ev.status_code = Some(StatusCode::NOT_FOUND.as_u16());
    ev.user_agent = user_agent;

    if let Err(e) = state.tx.try_send(ev) {
        warn!(error = %e, "honeypot event dropped due to backpressure or closed channel");
    }

    let dynamically_tarpitted = state.tarpit_registry.is_tarpitted(client_ip, Utc::now());
    let effective_delay_ms = if dynamically_tarpitted {
        state.tarpit_delay_ms.max(DYNAMIC_TARPIT_DEFAULT_DELAY_MS)
    } else {
        state.tarpit_delay_ms
    };

    if effective_delay_ms > 0 {
        if let Ok(_permit) = state.tarpit_sem.clone().try_acquire_owned() {
            tokio::time::sleep(Duration::from_millis(effective_delay_ms)).await;
        }
    }

    (StatusCode::NOT_FOUND, "Not Found")
}

#[async_trait]
impl Collector for HoneypotCollector {
    fn name(&self) -> &str {
        "honeypot"
    }

    async fn run(&self, tx: mpsc::Sender<SecurityEvent>) -> PortResult<()> {
        let (addr, handle) = self
            .bind_and_run_with_addr(&self.config.bind_addr, tx)
            .await?;
        info!(bind_addr = %addr, "honeypot collector listening");
        let _ = handle.await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_peer_cannot_forge_identity_but_cloudflared_can_convey_it() {
        let trusted = default_trusted_proxies();
        let resolve = |peer: &str, name: &'static str, value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(name, value.parse().unwrap());
            extract_client_ip(&headers, SocketAddr::new(peer.parse().unwrap(), 9), true, &trusted)
                .to_string()
        };
        for name in ["cf-connecting-ip", "x-forwarded-for"] {
            assert_eq!(resolve("203.0.113.42", name, "127.0.0.1"), "203.0.113.42");
            assert_eq!(resolve("203.0.113.42", name, "198.51.100.200"), "203.0.113.42");
            assert_eq!(resolve("127.0.0.1", name, "198.51.100.77"), "198.51.100.77");
        }
    }

    #[test]
    fn repeated_or_non_text_cf_header_falls_back_to_peer() {
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut repeated = HeaderMap::new();
        repeated.append("cf-connecting-ip", "10.0.0.1".parse().unwrap());
        repeated.append("cf-connecting-ip", "172.31.46.45".parse().unwrap());
        let mut non_text = HeaderMap::new();
        non_text.insert("cf-connecting-ip", [0xff].as_slice().try_into().unwrap());
        for mut headers in [repeated, non_text] {
            headers.insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
            assert_eq!(
                extract_client_ip(&headers, peer, true, &default_trusted_proxies()),
                peer.ip()
            );
        }
    }

    #[tokio::test]
    async fn honeypot_extracts_cf_ip_and_emits_canary_hit() {
        let (tx, mut rx) = mpsc::channel(16);
        let collector = HoneypotCollector::new(HoneypotConfig {
            bind_addr: "127.0.0.1:0".into(),
            canary_paths: vec!["/.env".into()],
            trust_cloudflare_header: true,
            trusted_proxies: default_trusted_proxies(),
            tarpit_delay_ms: 25,
            max_concurrent_tarpits: 4,
        });

        let (addr, handle) = collector
            .bind_and_run_with_addr("127.0.0.1:0", tx)
            .await
            .unwrap();

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/.env"))
            .header("CF-Connecting-IP", "203.0.113.88")
            .header("User-Agent", "AutonomousAgent/0.1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

        let ev = rx.recv().await.expect("expected canary event");
        assert_eq!(ev.event_type, "canary_hit");
        assert_eq!(ev.severity, Severity::High);
        assert_eq!(ev.client_ip, Some("203.0.113.88".parse().unwrap()));
        assert_eq!(ev.path.as_deref(), Some("/.env"));

        handle.abort();
    }
}

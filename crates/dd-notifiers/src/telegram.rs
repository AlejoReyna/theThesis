use async_trait::async_trait;
use dd_domain::ports::{NotificationMessage, Notifier, PortResult};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelegramCallbackAction {
    RevertMitigation(Uuid),
    ApproveIncident(Uuid),
    ShowDossier(Uuid),
}

pub fn parse_callback_data(data: &str) -> Option<TelegramCallbackAction> {
    let (kind, raw_id) = data.split_once(':')?;
    let id = Uuid::parse_str(raw_id.trim()).ok()?;
    match kind {
        "revert" => Some(TelegramCallbackAction::RevertMitigation(id)),
        "approve" => Some(TelegramCallbackAction::ApproveIncident(id)),
        "dossier" => Some(TelegramCallbackAction::ShowDossier(id)),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
struct TgUpdatesResponse {
    ok: bool,
    #[serde(default)]
    result: Vec<TgUpdate>,
}

#[derive(Debug, Deserialize)]
struct TgUpdate {
    update_id: i64,
    callback_query: Option<TgCallbackQuery>,
}

#[derive(Debug, Deserialize)]
struct TgCallbackQuery {
    id: String,
    data: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: String,
    pub api_base_url: String,
}

impl TelegramConfig {
    pub fn from_env(bot_token_env: &str, chat_id_env: &str) -> Result<Self, String> {
        let bot_token = std::env::var(bot_token_env)
            .map_err(|_| format!("missing telegram bot token env var '{bot_token_env}'"))?;
        let chat_id = std::env::var(chat_id_env)
            .map_err(|_| format!("missing telegram chat id env var '{chat_id_env}'"))?;
        Ok(Self {
            bot_token,
            chat_id,
            api_base_url: "https://api.telegram.org".to_string(),
        })
    }
}

pub struct TelegramNotifier {
    config: TelegramConfig,
    client: reqwest::Client,
}

impl TelegramNotifier {
    pub fn new(config: TelegramConfig) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("build reqwest client: {e}"))?;
        Ok(Self { config, client })
    }

    pub fn escape_html(input: &str) -> String {
        input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    pub fn build_payload(&self, message: &NotificationMessage) -> serde_json::Value {
        let severity_badge = match message.severity {
            dd_domain::Severity::Critical => "🚨 CRITICAL",
            dd_domain::Severity::High => "🛡️ HIGH",
            dd_domain::Severity::Medium => "⚠️ MEDIUM",
            dd_domain::Severity::Low => "ℹ️ LOW",
        };

        let title = Self::escape_html(&message.title);
        let body = Self::escape_html(&message.body);
        let text = format!("<b>{severity_badge} — {title}</b>\n\n{body}");

        let mut payload = json!({
            "chat_id": self.config.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true
        });

        if !message.buttons.is_empty() {
            let row: Vec<serde_json::Value> = message
                .buttons
                .iter()
                .map(|b| {
                    json!({
                        "text": b.label,
                        "callback_data": b.callback_data
                    })
                })
                .collect();
            payload["reply_markup"] = json!({
                "inline_keyboard": [row]
            });
        }

        payload
    }

    pub async fn poll_callbacks_once(
        &self,
        offset: Option<i64>,
    ) -> PortResult<(Option<i64>, Vec<(String, TelegramCallbackAction)>)> {
        let mut url = format!(
            "{}/bot{}/getUpdates?timeout=1&allowed_updates=%5B%22callback_query%22%5D",
            self.config.api_base_url.trim_end_matches('/'),
            self.config.bot_token
        );
        if let Some(off) = offset {
            url.push_str(&format!("&offset={off}"));
        }

        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("telegram getUpdates failed: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("telegram getUpdates error {status}: {body}"));
        }

        let parsed: TgUpdatesResponse = resp
            .json()
            .await
            .map_err(|e| format!("telegram getUpdates invalid json: {e}"))?;

        if !parsed.ok {
            return Err("telegram getUpdates returned ok=false".to_string());
        }

        let mut next_offset = offset;
        let mut actions = Vec::new();
        for upd in parsed.result {
            next_offset = Some(upd.update_id + 1);
            if let Some(cq) = upd.callback_query {
                if let Some(action) = cq.data.as_deref().and_then(parse_callback_data) {
                    actions.push((cq.id, action));
                }
            }
        }
        Ok((next_offset, actions))
    }

    pub async fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: &str,
    ) -> PortResult<()> {
        let url = format!(
            "{}/bot{}/answerCallbackQuery",
            self.config.api_base_url.trim_end_matches('/'),
            self.config.bot_token
        );
        let payload = json!({
            "callback_query_id": callback_query_id,
            "text": text,
        });
        let resp = self
            .client
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("telegram answerCallbackQuery failed: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "telegram answerCallbackQuery error {status}: {body}"
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl Notifier for TelegramNotifier {
    fn name(&self) -> &str {
        "telegram"
    }

    async fn notify(&self, message: &NotificationMessage) -> PortResult<()> {
        let url = format!(
            "{}/bot{}/sendMessage",
            self.config.api_base_url.trim_end_matches('/'),
            self.config.bot_token
        );
        let payload = self.build_payload(message);
        let resp = self
            .client
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("telegram request failed: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("telegram API error {status}: {body}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dd_domain::ports::NotificationActionButton;
    use dd_domain::Severity;

    #[test]
    fn telegram_html_escapes_untrusted_text_and_includes_inline_buttons() {
        let notifier = TelegramNotifier::new(TelegramConfig {
            bot_token: "test-token".into(),
            chat_id: "12345".into(),
            api_base_url: "https://api.telegram.org".into(),
        })
        .unwrap();

        let msg = NotificationMessage {
            incident_id: None,
            severity: Severity::High,
            title: "Canary <script>alert(1)</script>".into(),
            body: "UA: a & b > c".into(),
            buttons: vec![
                NotificationActionButton {
                    label: "Revertir".into(),
                    callback_data: "revert:1".into(),
                },
                NotificationActionButton {
                    label: "Allowlist".into(),
                    callback_data: "allow:1".into(),
                },
            ],
        };

        let payload = notifier.build_payload(&msg);
        let text = payload["text"].as_str().unwrap();
        assert!(!text.contains("<script>"));
        assert!(text.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(text.contains("a &amp; b &gt; c"));
        assert_eq!(
            payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"],
            "revert:1"
        );
    }

    #[test]
    fn parses_telegram_callback_actions() {
        let id = Uuid::new_v4();
        assert_eq!(
            parse_callback_data(&format!("revert:{id}")),
            Some(TelegramCallbackAction::RevertMitigation(id))
        );
        assert_eq!(
            parse_callback_data(&format!("approve:{id}")),
            Some(TelegramCallbackAction::ApproveIncident(id))
        );
        assert_eq!(
            parse_callback_data(&format!("dossier:{id}")),
            Some(TelegramCallbackAction::ShowDossier(id))
        );
        assert_eq!(parse_callback_data("unknown:not-a-uuid"), None);
    }

    #[tokio::test]
    async fn polls_and_answers_telegram_callback_query() {
        use axum::extract::State;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let id = Uuid::new_v4();
        let answered = Arc::new(Mutex::new(Vec::<String>::new()));
        let answered_clone = answered.clone();

        let app = Router::new()
            .route(
                "/botsecret/getUpdates",
                get(move || {
                    let data = format!("revert:{id}");
                    async move {
                        Json(json!({
                            "ok": true,
                            "result": [{
                                "update_id": 77,
                                "callback_query": {
                                    "id": "cq-1",
                                    "data": data
                                }
                            }]
                        }))
                    }
                }),
            )
            .route(
                "/botsecret/answerCallbackQuery",
                post(
                    move |State(st): State<Arc<Mutex<Vec<String>>>>,
                          Json(body): Json<serde_json::Value>| async move {
                        st.lock()
                            .unwrap()
                            .push(body["callback_query_id"].as_str().unwrap().to_string());
                        Json(json!({ "ok": true }))
                    },
                ),
            )
            .with_state(answered_clone);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let notifier = TelegramNotifier::new(TelegramConfig {
            bot_token: "secret".into(),
            chat_id: "123".into(),
            api_base_url: format!("http://{addr}"),
        })
        .unwrap();

        let (next_off, actions) = notifier.poll_callbacks_once(None).await.unwrap();
        assert_eq!(next_off, Some(78));
        assert_eq!(
            actions,
            vec![("cq-1".into(), TelegramCallbackAction::RevertMitigation(id))]
        );

        notifier
            .answer_callback_query("cq-1", "Reverted")
            .await
            .unwrap();
        assert_eq!(*answered.lock().unwrap(), vec!["cq-1".to_string()]);
        handle.abort();
    }
}

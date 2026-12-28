use async_trait::async_trait;
use dd_domain::ports::{NotificationMessage, Notifier, PortResult};
use tracing::info;

#[derive(Debug, Default)]
pub struct ConsoleNotifier;

#[async_trait]
impl Notifier for ConsoleNotifier {
    fn name(&self) -> &str {
        "console"
    }

    async fn notify(&self, message: &NotificationMessage) -> PortResult<()> {
        info!(
            severity = %message.severity,
            incident_id = ?message.incident_id,
            title = %message.title,
            body = %message.body,
            "daredevil alert"
        );
        Ok(())
    }
}

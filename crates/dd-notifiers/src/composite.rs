use async_trait::async_trait;
use dd_domain::ports::{NotificationMessage, Notifier, PortResult};
use std::sync::Arc;
use tracing::warn;

#[derive(Default)]
pub struct CompositeNotifier {
    notifiers: Vec<Arc<dyn Notifier>>,
}

impl CompositeNotifier {
    pub fn new(notifiers: Vec<Arc<dyn Notifier>>) -> Self {
        Self { notifiers }
    }
}

#[async_trait]
impl Notifier for CompositeNotifier {
    fn name(&self) -> &str {
        "composite"
    }

    async fn notify(&self, message: &NotificationMessage) -> PortResult<()> {
        for notifier in &self.notifiers {
            if let Err(err) = notifier.notify(message).await {
                warn!(notifier = notifier.name(), error = %err, "notifier failed");
            }
        }
        Ok(())
    }
}

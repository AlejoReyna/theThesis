use async_trait::async_trait;
use dd_domain::ports::{Actuator, ActuatorOutcome, PortResult};
use dd_domain::ActionCommand;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub type RevertedList = Arc<Mutex<Vec<(String, Option<String>)>>>;

#[derive(Debug, Default, Clone)]
pub struct MockActuator {
    pub executed: Arc<Mutex<Vec<(ActionCommand, String)>>>,
    pub reverted: RevertedList,
}

impl MockActuator {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Actuator for MockActuator {
    fn name(&self) -> &str {
        "mock"
    }

    async fn execute(&self, command: &ActionCommand) -> PortResult<ActuatorOutcome> {
        let ext_ref = format!("mock-{}", Uuid::new_v4());
        self.executed
            .lock()
            .map_err(|_| "mock executed mutex poisoned".to_string())?
            .push((command.clone(), ext_ref.clone()));
        Ok(ActuatorOutcome::applied(Some(ext_ref)))
    }

    async fn revert(&self, target: &str, external_ref: Option<&str>) -> PortResult<()> {
        self.reverted
            .lock()
            .map_err(|_| "mock reverted mutex poisoned".to_string())?
            .push((target.to_string(), external_ref.map(ToString::to_string)));
        Ok(())
    }
}

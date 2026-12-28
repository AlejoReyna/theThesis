#![forbid(unsafe_code)]

pub mod budget;
pub mod dispatcher;
pub mod manifest;
pub mod runners;

pub use budget::{BudgetGuard, CircuitBreaker};
pub use dispatcher::{AgentDispatcher, DispatchReport};
pub use manifest::{load_manifests_dir, AgentManifest, LlmProvider, RunnerKind};
pub use runners::{CliAgentRunner, LlmApiRunner};

#![forbid(unsafe_code)]

pub mod actions;
pub mod error;
pub mod events;
pub mod http_canon;
pub mod incident;
pub mod policy;
pub mod ports;
pub mod tarpit;

pub use actions::{ActionCommand, ActionRisk, CapabilityToken, IncidentTarget};
pub use error::{DomainError, PolicyError};
pub use events::{SecurityEvent, Severity, Surface};
pub use http_canon::{canonicalize_http_path, canonicalize_http_target};
pub use incident::{Incident, IncidentDossier, IncidentState, Redactor, SanitizedEvidence};
pub use policy::{AutonomyMode, PolicyConfig, PolicyDecision, PolicyEngine};
pub use ports::ActuatorOutcome;
pub use tarpit::TarpitRegistry;

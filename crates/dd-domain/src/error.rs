use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid incident state transition from {from} to {to}")]
    InvalidTransition { from: String, to: String },

    #[error("invalid event data: {0}")]
    InvalidEvent(String),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("capability token expired")]
    TokenExpired,

    #[error("capability token scope mismatch: expected incident {expected}, got {actual}")]
    IncidentMismatch { expected: String, actual: String },

    #[error("tool '{0}' is not authorized by capability token")]
    ToolNotAllowed(String),

    #[error("target IP {0} is not the source of the incident bound to this capability token")]
    TargetNotAllowed(IpAddr),

    #[error("container '{0}' is not named in the incident bound to this capability token")]
    ContainerNotAllowed(String),

    #[error("capability token action quota exhausted ({used}/{max})")]
    ActionQuotaExceeded { used: u32, max: u32 },

    #[error("requested TTL {requested}s exceeds capability max TTL {max}s")]
    TtlExceedsLimit { requested: u64, max: u64 },
}

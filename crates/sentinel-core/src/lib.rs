//! Shared domain types and interfaces for Sentinel.

pub mod events;
pub mod traits;

pub use events::{Alert, ProcessContext, SecurityEvent, ThreatSeverity};
pub use traits::{ProcessController, TelemetryProvider};

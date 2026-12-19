//! Shared domain types and interfaces for Sentinel.

pub mod events;
pub mod ipc;
pub mod rules;
pub mod traits;
pub mod triage;

pub use events::{Alert, ProcessContext, SecurityEvent, ThreatSeverity};
pub use rules::{evaluate_egress, evaluate_event, BehaviorAnalyzer};
pub use traits::{ProcessController, TelemetryProvider};
pub use triage::TriageReport;

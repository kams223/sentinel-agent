//! Shared domain types and interfaces for Sentinel.

pub mod custom_rules;
pub use custom_rules::{CustomRuleEngine, CustomRulesStatus, RuleMatch};
pub mod events;
pub mod ipc;
pub mod license;
pub mod memory;
pub mod mitre;
pub use memory::{MemoryFinding, MemoryScanReport};
pub mod rules;
pub mod traits;
pub mod triage;

pub use events::{Alert, CanaryManifestEntry, ProcessContext, SecurityEvent, ThreatSeverity};
pub use rules::{
    evaluate_egress, evaluate_event, scan_text_for_prompt_injection, BehaviorAnalyzer,
    FileVelocityTracker,
};
pub use traits::{KernelProcessEvent, KernelTelemetryStatus, ProcessController, TelemetryProvider};
pub use triage::TriageReport;

pub mod inspector;
pub use inspector::*;

pub mod threat_intel;
pub use threat_intel::{install_local_threat_intel, ThreatIntelMatcher, INTEL_FINDING};

pub mod network_control;
pub use network_control::{AuditNetworkController, NetworkController, QuarantineState};

pub mod posture;
pub use posture::{evaluate_posture, PostureCheck, PostureSignals, SystemPostureReport};

pub mod reverser;
pub use reverser::{reverse_engineer_bytes, BinaryCapability, ReverseEngineeringReport};

pub mod enrichment;
pub use enrichment::{EnrichmentReport, IocType};

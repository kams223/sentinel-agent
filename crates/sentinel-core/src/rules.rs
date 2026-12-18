use crate::{SecurityEvent, ThreatSeverity};

pub fn evaluate_event(event: &SecurityEvent) -> Option<ThreatSeverity> {
    match event {
        SecurityEvent::CanaryTriggered { .. } => Some(ThreatSeverity::Critical),
        SecurityEvent::RapidEnumerationBurst { .. } => Some(ThreatSeverity::High),
        SecurityEvent::ProcessSpawned { .. } | SecurityEvent::SuspiciousEgress { .. } => None,
    }
}

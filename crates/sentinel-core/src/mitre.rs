use serde::{Deserialize, Serialize};

use crate::SecurityEvent;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreCoverageSummary {
    pub tactics: Vec<MitreTacticCoverage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreTacticCoverage {
    pub tactic: String,
    pub defenses: Vec<MitreDefense>,
    pub historical_hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreDefense {
    pub rule: String,
    pub technique_id: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MitreSignals {
    pub canaries: bool,
    pub downloads: bool,
    pub clipboard: bool,
    pub file_velocity: bool,
}

enum Tactic {
    Execution,
    Persistence,
    DefenseEvasion = 3,
    CredentialAccess,
    Discovery,
    CommandAndControl,
    Exfiltration,
    Impact,
}

impl MitreCoverageSummary {
    pub fn new(signals: MitreSignals) -> Self {
        let tactics = [
            (
                "Execution",
                vec![defense("Suspicious execution chains", Some("T1059"), true)],
            ),
            (
                "Persistence",
                vec![defense("Startup persistence watchdog", Some("T1547"), true)],
            ),
            ("Privilege Escalation", vec![]),
            (
                "Defense Evasion",
                vec![defense(
                    "Disguised download inspection",
                    Some("T1036"),
                    signals.downloads,
                )],
            ),
            (
                "Credential Access",
                vec![defense(
                    "Credential decoy tripwires",
                    None,
                    signals.canaries,
                )],
            ),
            (
                "Discovery",
                vec![defense("Rapid reconnaissance detection", None, true)],
            ),
            (
                "Command & Control",
                vec![defense("Suspicious outbound connections", None, true)],
            ),
            (
                "Exfiltration",
                vec![defense(
                    "Clipboard injection with sensitive targets",
                    None,
                    signals.clipboard,
                )],
            ),
            (
                "Impact",
                vec![
                    defense("Recovery tampering", Some("T1490"), true),
                    defense(
                        "High-velocity file modification",
                        None,
                        signals.file_velocity,
                    ),
                ],
            ),
        ]
        .into_iter()
        .map(|(tactic, defenses)| MitreTacticCoverage {
            tactic: tactic.into(),
            defenses,
            historical_hits: 0,
        })
        .collect();
        Self { tactics }
    }

    pub fn record_event(&mut self, event: &SecurityEvent) {
        let tactic = match event {
            SecurityEvent::SuspiciousExecutionChain { .. } => Tactic::Execution,
            SecurityEvent::PersistenceModified { .. } => Tactic::Persistence,
            SecurityEvent::MaliciousDownloadDetected { report }
                if report
                    .findings
                    .iter()
                    .any(|finding| finding == crate::inspector::DISGUISED_PE_FINDING) =>
            {
                Tactic::DefenseEvasion
            }
            SecurityEvent::CanaryTriggered { .. } => Tactic::CredentialAccess,
            SecurityEvent::RapidEnumerationBurst { .. } => Tactic::Discovery,
            SecurityEvent::SuspiciousEgress { .. } => Tactic::CommandAndControl,
            SecurityEvent::PromptInjectionDetected {
                matched_pattern, ..
            } if crate::rules::has_sensitive_prompt_target(matched_pattern) => Tactic::Exfiltration,
            SecurityEvent::RansomwareBehaviorDetected { .. } => Tactic::Impact,
            _ => return,
        };
        if let Some(coverage) = self.tactics.get_mut(tactic as usize) {
            coverage.historical_hits += 1;
        }
    }
}

fn defense(rule: &str, technique_id: Option<&str>, active: bool) -> MitreDefense {
    MitreDefense {
        rule: rule.into(),
        technique_id: technique_id.map(str::to_owned),
        active,
    }
}

pub fn technique_for_event(event: &SecurityEvent) -> Option<&'static str> {
    match event {
        SecurityEvent::SuspiciousExecutionChain { .. } => Some("T1059"),
        SecurityEvent::PersistenceModified { mechanism, .. } => Some(match mechanism.as_str() {
            "Windows Run registry" | "Windows Startup folder" => "T1547.001",
            "macOS LaunchAgents" => "T1543.001",
            "systemd user units" => "T1543.002",
            "Desktop autostart" => "T1547.013",
            _ => "T1547",
        }),
        SecurityEvent::RansomwareBehaviorDetected { indicator, .. }
            if indicator == "Recovery tampering" =>
        {
            Some("T1490")
        }
        _ => None,
    }
}

use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::{ProcessContext, SecurityEvent, ThreatSeverity};

const BURST_WINDOW: Duration = Duration::from_millis(2_000);
const BURST_THRESHOLD: u64 = 4;
const LOTL_PARENTS: &[&str] = &[
    "chrome", "msedge", "firefox", "brave", "acrobat", "acrord32", "winword", "excel", "outlook",
    "discord", "slack", "telegram",
];
const LOTL_CHILDREN: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "certutil",
    "bash",
    "sh",
    "zsh",
    "python",
    "python3",
    "curl",
    "wget",
];
const RECON_COMMANDS: &[&str] = &[
    "whoami",
    "hostname",
    "ipconfig",
    "ifconfig",
    "netstat",
    "systeminfo",
    "uname",
    "tasklist",
    "ps",
    "net",
    "nltest",
];

/// Correlates process observations in call order using a monotonic clock.
#[derive(Default)]
pub struct BehaviorAnalyzer {
    recon_spawns: VecDeque<(Instant, u32)>,
    recon_counts: HashMap<u32, u64>,
}

impl BehaviorAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inspect_process(
        &mut self,
        proc: &ProcessContext,
        parent_name: Option<&str>,
    ) -> Vec<SecurityEvent> {
        self.inspect_at(proc, parent_name, Instant::now())
    }

    fn inspect_at(
        &mut self,
        proc: &ProcessContext,
        parent_name: Option<&str>,
        now: Instant,
    ) -> Vec<SecurityEvent> {
        self.expire_recon(now);
        let mut events = Vec::new();
        if let Some(parent) = parent_name.filter(|name| matches_binary(name, LOTL_PARENTS)) {
            if matches_binary(&proc.name, LOTL_CHILDREN) {
                events.push(SecurityEvent::SuspiciousExecutionChain {
                    child: proc.clone(),
                    parent_name: parent.to_owned(),
                    reason: "Browser, document app, or chat app launched a shell, script host, or transfer tool".into(),
                });
            }
        }
        if let Some(ppid) = proc.ppid.filter(|pid| *pid != 0) {
            if matches_binary(&proc.name, RECON_COMMANDS) {
                self.recon_spawns.push_back((now, ppid));
                let count = self.recon_counts.entry(ppid).or_default();
                *count += 1;
                if *count >= BURST_THRESHOLD {
                    events.push(SecurityEvent::RapidEnumerationBurst {
                        process: proc.clone(),
                        entry_count: *count,
                    });
                }
            }
        }
        events
    }

    fn expire_recon(&mut self, now: Instant) {
        while let Some(&(time, ppid)) = self.recon_spawns.front() {
            if now.duration_since(time) <= BURST_WINDOW {
                break;
            }
            self.recon_spawns.pop_front();
            if let Entry::Occupied(mut count) = self.recon_counts.entry(ppid) {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove();
                }
            }
        }
    }
}

fn matches_binary(name: &str, candidates: &[&str]) -> bool {
    let name = match name.rsplit_once('.') {
        Some((basename, extension)) if extension.eq_ignore_ascii_case("exe") => basename,
        _ => name,
    };
    candidates
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

pub fn evaluate_event(event: &SecurityEvent) -> Option<ThreatSeverity> {
    match event {
        SecurityEvent::CanaryTriggered { .. } | SecurityEvent::RapidEnumerationBurst { .. } => {
            Some(ThreatSeverity::Critical)
        }
        SecurityEvent::SuspiciousExecutionChain { .. } => Some(ThreatSeverity::High),
        SecurityEvent::ProcessSpawned { .. } | SecurityEvent::SuspiciousEgress { .. } => None,
    }
}

#[cfg(test)]
mod tests;

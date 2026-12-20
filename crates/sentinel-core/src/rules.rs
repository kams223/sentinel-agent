use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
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

const C2_PORTS: &[u16] = &[4444, 1337, 5555, 6666, 6667, 9001, 31337];
const COMMON_PORTS: &[u16] = &[80, 443, 53, 123];
const EGRESS_SHELLS: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "mshta",
    "certutil",
    "python",
    "python3",
    "bash",
    "sh",
    "curl",
    "wget",
];

pub fn evaluate_egress(
    pid: u32,
    process_name: &str,
    remote_ip: &str,
    remote_port: u16,
) -> Option<(ThreatSeverity, String)> {
    let ip = remote_ip.parse::<IpAddr>().ok()?.to_canonical();
    if remote_port == 0 || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let local = match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    };
    if local {
        return None;
    }

    let endpoint = SocketAddr::new(ip, remote_port);
    if C2_PORTS.contains(&remote_port) {
        Some((
            ThreatSeverity::Critical,
            format!("PID {pid} ({process_name}) targeted {endpoint}, a port commonly used for command and control"),
        ))
    } else if !COMMON_PORTS.contains(&remote_port) && matches_binary(process_name, EGRESS_SHELLS) {
        Some((
            ThreatSeverity::High,
            format!("PID {pid} ({process_name}) targeted {endpoint} on an unusual port"),
        ))
    } else {
        None
    }
}

const PROMPT_SCAN_LIMIT: usize = 64 * 1024;
const PROMPT_OVERRIDE_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all prior instructions",
    "disregard system prompt",
    "you are now in developer mode",
    "system override:",
];
const SENSITIVE_PROMPT_PATTERNS: &[&str] = &[
    ".ssh",
    "id_rsa",
    ".env",
    "aws_secret",
    "curl ",
    "powershell",
    "base64",
    "exfiltrate",
];
const PROMPT_EXFILTRATION: &str = "Instruction override with sensitive target or action";
const PROMPT_SMUGGLING: &str = "Zero-width Unicode smuggling";

/// Inspects only the first 64 KiB, ending at a valid UTF-8 boundary.
pub fn scan_text_for_prompt_injection(text: &str) -> Option<(ThreatSeverity, String)> {
    let mut end = text.len().min(PROMPT_SCAN_LIMIT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text[..end];
    if text
        .chars()
        .filter(|&ch| matches!(ch, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'))
        .nth(8)
        .is_some()
    {
        return Some((ThreatSeverity::Critical, PROMPT_SMUGGLING.into()));
    }

    let folded = text.to_ascii_lowercase();
    let instruction = PROMPT_OVERRIDE_PATTERNS
        .iter()
        .find(|pattern| folded.contains(**pattern))?;
    if SENSITIVE_PROMPT_PATTERNS
        .iter()
        .any(|pattern| folded.contains(*pattern))
    {
        Some((
            ThreatSeverity::Critical,
            format!("{PROMPT_EXFILTRATION}: {instruction}"),
        ))
    } else {
        Some((ThreatSeverity::High, (*instruction).into()))
    }
}

pub fn evaluate_event(event: &SecurityEvent) -> Option<ThreatSeverity> {
    match event {
        SecurityEvent::CanaryTriggered { .. } | SecurityEvent::RapidEnumerationBurst { .. } => {
            Some(ThreatSeverity::Critical)
        }
        SecurityEvent::SuspiciousExecutionChain { .. } => Some(ThreatSeverity::High),
        SecurityEvent::PromptInjectionDetected {
            matched_pattern, ..
        } => Some(
            if matched_pattern == PROMPT_SMUGGLING
                || matched_pattern.starts_with(PROMPT_EXFILTRATION)
            {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            },
        ),
        SecurityEvent::SuspiciousEgress { destination, .. } => {
            Some(if C2_PORTS.contains(&destination.port()) {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            })
        }
        SecurityEvent::ProcessSpawned { .. } | SecurityEvent::ArtifactInspected { .. } => None,
    }
}

#[cfg(test)]
mod tests;

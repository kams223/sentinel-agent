use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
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
        if let Some(indicator) = recovery_tampering(proc) {
            events.push(SecurityEvent::RansomwareBehaviorDetected {
                pid: Some(proc.pid),
                indicator: "Recovery tampering".into(),
                details: indicator.into(),
            });
        }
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

fn recovery_tampering(proc: &ProcessContext) -> Option<&'static str> {
    let tool = |name| matches_binary(&proc.name, &[name]);
    let command: Vec<_> = proc
        .cmdline
        .iter()
        .flat_map(|arg| arg.split_ascii_whitespace())
        .map(|token| token.trim_matches(['"', '\'']))
        .collect();
    let has = |word| command.iter().any(|token| token.eq_ignore_ascii_case(word));
    if tool("vssadmin") && has("delete") {
        Some("Volume shadow-copy deletion command")
    } else if tool("wbadmin") && has("delete") {
        Some("Windows backup deletion command")
    } else if tool("bcdedit")
        && command.windows(2).any(|args| {
            args[0].eq_ignore_ascii_case("recoveryenabled") && args[1].eq_ignore_ascii_case("no")
        })
    {
        Some("Windows recovery disable command")
    } else if tool("wmic") && has("shadowcopy") && has("delete") {
        Some("WMI shadow-copy deletion command")
    } else if tool("tmutil") && has("deletelocalsnapshots") {
        Some("Time Machine local snapshot deletion command")
    } else if tool("rm") {
        let mut recursive = false;
        let mut force = false;
        let mut options = true;
        let mut protected_path = false;
        for token in proc.cmdline.iter().skip(1) {
            if options && token == "--" {
                options = false;
            } else if options && token.starts_with('-') {
                recursive |= matches!(token.as_str(), "--recursive")
                    || (!token.starts_with("--") && token.contains(['r', 'R']));
                force |= token == "--force" || (!token.starts_with("--") && token.contains('f'));
            } else {
                let path = Path::new(token);
                protected_path |= path.starts_with("/var/backups")
                    || path.starts_with("~/.ssh")
                    || ((path.starts_with("/home")
                        || path.starts_with("/Users")
                        || path.starts_with("/root"))
                        && path.components().any(|part| part.as_os_str() == ".ssh"));
            }
        }
        (recursive && force && protected_path)
            .then_some("Recursive forced removal of backups or SSH data")
    } else {
        None
    }
}

const FILE_WINDOW: Duration = Duration::from_secs(1);
const FILE_THRESHOLD: usize = 15;

/// Correlates distinct paths across watched roots, without inferring a writer PID.
#[derive(Default)]
pub struct FileVelocityTracker {
    recent: HashMap<PathBuf, Instant>,
    last_alert: Option<Instant>,
}

impl FileVelocityTracker {
    pub fn observe(&mut self, path: &Path) -> Option<SecurityEvent> {
        self.observe_at(path, Instant::now())
    }

    fn observe_at(&mut self, path: &Path, now: Instant) -> Option<SecurityEvent> {
        self.recent
            .retain(|_, time| now.duration_since(*time) <= FILE_WINDOW);
        if self.recent.len() == FILE_THRESHOLD && !self.recent.contains_key(path) {
            let oldest = self
                .recent
                .iter()
                .min_by_key(|(_, time)| *time)
                .map(|(path, _)| path.clone())?;
            self.recent.remove(&oldest);
        }
        self.recent.insert(path.into(), now);
        if self.recent.len() < FILE_THRESHOLD
            || self
                .last_alert
                .is_some_and(|last| now.duration_since(last) <= FILE_WINDOW)
        {
            return None;
        }
        self.last_alert = Some(now);
        Some(SecurityEvent::RansomwareBehaviorDetected {
            pid: None,
            indicator: "High-velocity file modification burst".into(),
            details: "At least 15 distinct files changed within one second".into(),
        })
    }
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
    if crate::threat_intel::local_intel(|intel| intel.matches_ip(ip)) {
        return Some((ThreatSeverity::Critical, crate::INTEL_FINDING.into()));
    }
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
pub(crate) fn has_sensitive_prompt_target(matched_pattern: &str) -> bool {
    matched_pattern.starts_with(PROMPT_EXFILTRATION)
}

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

fn high_risk_startup_target(command: &str) -> bool {
    let command = command.to_ascii_lowercase().replace('\\', "/");
    let interpreters = [
        "powershell",
        "pwsh",
        "cmd",
        "wscript",
        "mshta",
        "bash",
        "sh",
        "python",
        "python3",
        "curl",
        "rundll32",
        "regsvr32",
    ];
    command
        .split(|ch: char| {
            ch.is_whitespace() || matches!(ch, '"' | '\'' | ';' | '|' | '&' | '=' | '(' | ')')
        })
        .filter(|part| !part.is_empty())
        .any(|part| {
            let name = part
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .trim_start_matches(['-', '@', '+', '!', ':']);
            let versioned_python = name.strip_prefix("python").is_some_and(|suffix| {
                suffix.starts_with(|ch: char| ch.is_ascii_digit())
                    && suffix.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
            });
            versioned_python
                || matches_binary(name, &interpreters)
                || part.contains("/temp/")
                || part.contains("/appdata/")
                || part.contains("/tmp/")
                || part.ends_with("/temp")
                || part.ends_with("/appdata")
                || part.ends_with("/tmp")
                || part.starts_with("temp/")
                || part.starts_with("appdata/")
                || part.starts_with("%temp%")
                || part.starts_with("%tmp%")
                || part.starts_with("%appdata%")
                || part.starts_with("%localappdata%")
                || part.starts_with("$tmpdir")
        })
}

pub fn evaluate_event(event: &SecurityEvent) -> Option<ThreatSeverity> {
    match event {
        SecurityEvent::PersistenceModified { target_command, .. } => {
            Some(if high_risk_startup_target(target_command) {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            })
        }
        SecurityEvent::MaliciousDownloadDetected { report } => match report.verdict {
            crate::InspectionVerdict::Suspicious => Some(ThreatSeverity::High),
            crate::InspectionVerdict::Dangerous => Some(ThreatSeverity::Critical),
            crate::InspectionVerdict::Safe => None,
        },
        SecurityEvent::CanaryTriggered { .. }
        | SecurityEvent::RapidEnumerationBurst { .. }
        | SecurityEvent::RansomwareBehaviorDetected { .. } => Some(ThreatSeverity::Critical),
        SecurityEvent::SuspiciousExecutionChain { .. } => Some(ThreatSeverity::High),
        SecurityEvent::PromptInjectionDetected {
            matched_pattern, ..
        } => Some(
            if matched_pattern == PROMPT_SMUGGLING || has_sensitive_prompt_target(matched_pattern) {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            },
        ),
        SecurityEvent::SuspiciousEgress {
            destination,
            reason,
            ..
        } => Some(
            if C2_PORTS.contains(&destination.port())
                || reason.as_deref() == Some(crate::INTEL_FINDING)
                || crate::threat_intel::local_intel(|intel| intel.matches_ip(destination.ip()))
            {
                ThreatSeverity::Critical
            } else {
                ThreatSeverity::High
            },
        ),
        SecurityEvent::CustomRuleMatched { rule, .. } => Some(rule.severity),
        SecurityEvent::ProcessSpawned { .. } | SecurityEvent::ArtifactInspected { .. } => None,
    }
}

#[cfg(test)]
mod tests;

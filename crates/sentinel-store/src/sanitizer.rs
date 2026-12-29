use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use sentinel_core::{Alert, ProcessContext, SecurityEvent};

const REDACTED: &str = "[REDACTED]";
const SECRET_NAME: &str = r"[a-z0-9_-]*(?:aws[_-]secret|password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)[a-z0-9_-]*";

static ASSIGNMENT: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(\b{SECRET_NAME}["']?[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;]+)"#
    ))
});
static SECRET_OPTION: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)^--?{SECRET_NAME}$")));
static TOKEN: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r"(?is)\bbearer[ \t]+[a-z0-9._~+/-]+=*|\b(?:ghp_|github_pat_|sk[-_])[a-z0-9_-]+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
    )
});

static HOME: LazyLock<Option<Regex>> =
    LazyLock::new(|| dirs::home_dir().and_then(|path| home_pattern(&path).ok().flatten()));

/// Returns a redacted copy suitable for telemetry. Keeps the original intact.
pub fn sanitize_alert(alert: &Alert) -> Alert {
    sanitize_with_home(alert, HOME.as_ref())
}

pub(crate) fn sanitize_triage_report(report: &mut sentinel_core::TriageReport) {
    for value in [
        &mut report.attack_pattern,
        &mut report.plain_english_summary,
        &mut report.recommended_action,
    ] {
        *value = sanitize_text(value, HOME.as_ref());
    }
}

fn sanitize_with_home(alert: &Alert, home: Option<&Regex>) -> Alert {
    let clean = |value: &str| sanitize_text(value, home);
    let clean_path = |path: &Path| PathBuf::from(clean(&path.to_string_lossy()));
    let clean_process = |process: &mut ProcessContext| {
        process.name = clean(&process.name);
        let mut redact_next = false;
        for arg in &mut process.cmdline {
            let sensitive_option = SECRET_OPTION
                .as_ref()
                .is_ok_and(|pattern| pattern.is_match(arg));
            *arg = if redact_next {
                REDACTED.into()
            } else {
                clean(arg)
            };
            redact_next = sensitive_option;
        }
        process.exe_path = process.exe_path.as_deref().map(clean_path);
    };

    let clean_rule = |rule: &mut sentinel_core::RuleMatch| {
        rule.author = clean(&rule.author);
        rule.description = clean(&rule.description);
    };
    let mut sanitized = alert.clone();
    if let Some(report) = &mut sanitized.memory_scan {
        report.unavailable_reason = report.unavailable_reason.as_deref().map(clean);
        for rule in &mut report.custom_rules {
            clean_rule(rule);
        }
        for finding in &mut report.findings {
            finding.region_base = "[REDACTED]".into();
            finding.indicator = clean(&finding.indicator);
            // Remote triage needs the indicator category, not excerpts or addresses.
            finding.excerpt = "[REDACTED]".into();
        }
    }
    sanitized.id = clean(&sanitized.id);
    sanitized.title = clean(&sanitized.title);
    sanitized.action_taken = sanitized.action_taken.as_deref().map(clean);
    match &mut sanitized.event {
        SecurityEvent::CustomRuleMatched {
            rule, process_name, ..
        } => {
            clean_rule(rule);
            *process_name = clean(process_name);
        }
        SecurityEvent::ArtifactInspected { report }
        | SecurityEvent::MaliciousDownloadDetected { report } => {
            for rule in &mut report.custom_rules {
                clean_rule(rule);
            }
            report.target = REDACTED.into();
            report.sha256 = None;
            report.ai_summary = None;
            if let Some(binary) = &mut report.reverse_engineering {
                // Keep known capabilities and imports without exporting raw embedded strings.
                binary.extracted_iocs.clear();
                binary.sections.clear();
                for import in &mut binary.suspicious_imports {
                    *import = clean(import);
                }
            }
            for finding in &mut report.findings {
                *finding = clean(finding);
            }
        }
        SecurityEvent::PromptInjectionDetected {
            source,
            matched_pattern,
            excerpt,
            ..
        } => {
            *source = clean(source);
            *matched_pattern = clean(matched_pattern);
            // Clipboard content can contain arbitrary secrets that regexes cannot recognize.
            *excerpt = REDACTED.into();
        }
        SecurityEvent::ProcessSpawned { process }
        | SecurityEvent::RapidEnumerationBurst { process, .. } => clean_process(process),
        SecurityEvent::SuspiciousEgress {
            process, reason, ..
        } => {
            clean_process(process);
            *reason = reason.as_deref().map(clean);
        }
        SecurityEvent::SuspiciousExecutionChain {
            child,
            parent_name,
            reason,
        } => {
            clean_process(child);
            *parent_name = clean(parent_name);
            *reason = clean(reason);
        }
        SecurityEvent::PersistenceModified {
            mechanism,
            entry_name,
            target_command,
            ..
        } => {
            *mechanism = clean(mechanism);
            *entry_name = clean(entry_name);
            *target_command = REDACTED.into();
        }
        SecurityEvent::RansomwareBehaviorDetected {
            indicator, details, ..
        } => {
            *indicator = clean(indicator);
            *details = clean(details);
        }
        SecurityEvent::CanaryTriggered { process, path, .. } => {
            *path = clean_path(path);
            if let Some(process) = process {
                clean_process(process);
            }
        }
    }
    sanitized
}

fn home_pattern(path: &Path) -> Result<Option<Regex>, regex::Error> {
    let home = path.to_string_lossy();
    if home.is_empty() || path.parent().is_none() {
        return Ok(None);
    }
    let pattern = if cfg!(windows) {
        let home = home.strip_prefix(r"\\?\").unwrap_or(&home);
        let segments = home
            .split(['\\', '/'])
            .map(regex::escape)
            .collect::<Vec<_>>();
        format!(r"(?:\\\\\?\\)?{}", segments.join(r"[\\/]"))
    } else {
        regex::escape(&home)
    };
    RegexBuilder::new(&pattern)
        .case_insensitive(cfg!(windows))
        .build()
        .map(Some)
}

fn sanitize_text(value: &str, home: Option<&Regex>) -> String {
    let (Ok(tokens), Ok(assignments)) = (&*TOKEN, &*ASSIGNMENT) else {
        return REDACTED.into();
    };
    let value = tokens.replace_all(value, REDACTED);
    let value = assignments.replace_all(&value, "${1}[REDACTED]");
    match home {
        Some(home) => home.replace_all(&value, "~").into_owned(),
        None => value.into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use anyhow::{Context, Result};
    use sentinel_core::ThreatSeverity;

    use super::*;

    #[test]
    fn removes_the_entire_prompt_injection_excerpt() {
        let alert = Alert {
            id: "clipboard-test".into(),
            timestamp: UNIX_EPOCH,
            severity: ThreatSeverity::High,
            title: "Prompt injection detected".into(),
            event: SecurityEvent::PromptInjectionDetected {
                source: "Clipboard".into(),
                matched_pattern: "ignore previous instructions".into(),
                excerpt: "Arbitrary copied account and message text".into(),
                pid: None,
            },
            action_taken: None,
            memory_scan: None,
        };
        assert!(matches!(
            sanitize_alert(&alert).event,
            SecurityEvent::PromptInjectionDetected { source, matched_pattern, excerpt, pid: None }
                if source == "Clipboard" && matched_pattern == "ignore previous instructions"
                    && excerpt == REDACTED
        ));
    }

    #[test]
    fn redacts_home_paths_and_secrets_in_nested_telemetry() -> Result<()> {
        let home = dirs::home_dir().context("test needs a home directory")?;
        let alert = Alert {
            id: "example-id".into(),
            timestamp: UNIX_EPOCH,
            severity: ThreatSeverity::Critical,
            title: "AWS_SECRET_ACCESS_KEY='sensitive words'".into(),
            event: SecurityEvent::CanaryTriggered {
                locker_pid: None,
                path: home.join(".env.production.1f4b"),
                process: Some(ProcessContext {
                    pid: 42,
                    ppid: None,
                    name: "Bearer bearer-secret".into(),
                    cmdline: vec![
                        "--api-key".into(),
                        "separate-secret".into(),
                        "ghp_githubsecret".into(),
                        "sk-modelsecret".into(),
                        "ordinary-argument".into(),
                    ],
                    exe_path: Some(home.join("bin").join("sample")),
                    is_signed: None,
                }),
            },
            action_taken: Some("DB_PASSWORD=\"embedded secret\"".into()),
            memory_scan: None,
        };

        let sanitized = sanitize_alert(&alert);
        let serialized = serde_json::to_string(&sanitized)?;
        for secret in [
            "sensitive words",
            "bearer-secret",
            "separate-secret",
            "githubsecret",
            "modelsecret",
            "embedded secret",
        ] {
            assert!(!serialized.contains(secret), "leaked {secret}");
        }
        assert!(serialized.contains("ordinary-argument"));
        assert!(serialized.contains(REDACTED));
        assert!(matches!(
            sanitized.event,
            SecurityEvent::CanaryTriggered { path, process: Some(process), .. }
                if path.starts_with("~")
                    && process.pid == 42
                    && process.exe_path.as_ref().is_some_and(|path| path.starts_with("~"))
        ));
        assert!(alert.title.contains("sensitive words"));
        Ok(())
    }
}

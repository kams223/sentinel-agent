use std::collections::HashSet;
use std::sync::{Arc, LazyLock, RwLock};

use anyhow::{bail, ensure, Context, Result};
use regex::bytes::RegexSet;
use serde::{Deserialize, Serialize};

use crate::{ProcessContext, ThreatSeverity};

pub const MAX_CUSTOM_RULES: usize = 64;
pub const MAX_RULE_FILE_BYTES: usize = 64 * 1024;
const MAX_PATTERNS: usize = 8;
const MAX_PATTERN_BYTES: usize = 128;
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomRulesStatus {
    pub active_rules: usize,
    pub skipped_rules: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub name: String,
    pub author: String,
    pub description: String,
    pub severity: ThreatSeverity,
}

impl RuleMatch {
    pub fn summary(&self) -> String {
        format!(
            "Custom rule {} ({:?}) · {} · {}",
            self.name, self.severity, self.author, self.description
        )
    }

    pub fn risk_score(&self) -> u8 {
        match self.severity {
            ThreatSeverity::Info => 10,
            ThreatSeverity::Low => 25,
            ThreatSeverity::High => 60,
            ThreatSeverity::Critical => 85,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Target {
    #[default]
    Any,
    Bytes,
    Process,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Condition {
    #[default]
    Any,
    All,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSource {
    name: String,
    #[serde(default)]
    author: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_severity")]
    severity: String,
    #[serde(default)]
    target: Target,
    #[serde(default)]
    process_name: Option<String>,
    #[serde(default)]
    strings: Vec<String>,
    #[serde(default)]
    hex: Vec<String>,
    #[serde(default)]
    condition: Condition,
}

fn default_severity() -> String {
    "high".into()
}

#[derive(Default)]
pub struct CustomRuleEngine {
    rules: Vec<CompiledRule>,
    patterns: Option<RegexSet>,
}

struct CompiledRule {
    metadata: RuleMatch,
    target: Target,
    process_name: Option<String>,
    condition: Condition,
    patterns: std::ops::Range<usize>,
}

impl CustomRuleEngine {
    /// Invalid sources are skipped independently and described in the returned diagnostics.
    pub fn from_sources<'a>(
        sources: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<(Self, Vec<String>)> {
        let mut rules = Vec::new();
        let mut diagnostics = Vec::new();
        let mut expressions = Vec::new();
        let mut names = HashSet::new();
        for (filename, source) in sources {
            if source.len() > MAX_RULE_FILE_BYTES {
                diagnostics.push(format!("{filename}: rule file exceeds 64 KiB"));
                continue;
            }
            let parsed = if filename.to_ascii_lowercase().ends_with(".json") {
                parse_json(source)
            } else {
                yara::parse(source)
            };
            for parsed in parsed {
                if rules.len() == MAX_CUSTOM_RULES {
                    diagnostics.push(format!(
                        "Only the first {MAX_CUSTOM_RULES} valid rules are active"
                    ));
                    return Self::compile(rules, expressions, diagnostics);
                }
                match parsed.and_then(|source| source.compile(expressions.len())) {
                    Ok((rule, patterns)) if names.insert(rule.metadata.name.clone()) => {
                        rules.push(rule);
                        expressions.extend(patterns);
                    }
                    Ok((rule, _)) => diagnostics
                        .push(format!("{filename}: duplicate rule {}", rule.metadata.name)),
                    Err(error) => diagnostics.push(format!("{filename}: {error}")),
                }
            }
        }
        Self::compile(rules, expressions, diagnostics)
    }

    fn compile(
        rules: Vec<CompiledRule>,
        regex: Vec<String>,
        diagnostics: Vec<String>,
    ) -> Result<(Self, Vec<String>)> {
        let patterns = if regex.is_empty() {
            None
        } else {
            Some(RegexSet::new(regex)?)
        };
        Ok((Self { rules, patterns }, diagnostics))
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.scan(&data[..data.len().min(MAX_SCAN_BYTES)], None)
    }

    pub fn scan_process(&self, proc: &ProcessContext) -> Vec<RuleMatch> {
        if !self.rules.iter().any(|rule| rule.target != Target::Bytes) {
            return Vec::new();
        }
        let mut line = Vec::new();
        for argument in &proc.cmdline {
            let remaining = (64_usize * 1024).saturating_sub(line.len());
            if remaining == 0 {
                break;
            }
            if !line.is_empty() {
                line.push(b' ');
            }
            let available = (64_usize * 1024).saturating_sub(line.len());
            line.extend_from_slice(&argument.as_bytes()[..argument.len().min(available)]);
        }
        self.scan(&line, Some(&proc.name))
    }

    fn scan(&self, data: &[u8], process: Option<&str>) -> Vec<RuleMatch> {
        let Some(patterns) = &self.patterns else {
            return Vec::new();
        };
        let matches = patterns.matches(data);
        self.rules
            .iter()
            .filter(|rule| {
                let target_matches = match (rule.target, process) {
                    (Target::Any, _) | (Target::Bytes, None) | (Target::Process, Some(_)) => true,
                    _ => false,
                };
                let name_matches = rule.process_name.as_deref().is_none_or(|name| {
                    process.is_some_and(|process| process.eq_ignore_ascii_case(name))
                });
                target_matches
                    && name_matches
                    && match rule.condition {
                        Condition::Any => rule.patterns.clone().any(|index| matches.matched(index)),
                        Condition::All => rule.patterns.clone().all(|index| matches.matched(index)),
                    }
            })
            .map(|rule| rule.metadata.clone())
            .collect()
    }
}

fn parse_json(source: &str) -> Vec<Result<RuleSource>> {
    match serde_json::from_str::<serde_json::Value>(source) {
        Ok(serde_json::Value::Array(rules)) => rules
            .into_iter()
            .map(|rule| serde_json::from_value(rule).context("invalid JSON rule fields"))
            .collect(),
        Ok(rule) => vec![serde_json::from_value(rule).context("invalid JSON rule fields")],
        Err(_) => vec![Err(anyhow::anyhow!("invalid JSON rule document"))],
    }
}

impl RuleSource {
    fn compile(self, start: usize) -> Result<(CompiledRule, Vec<String>)> {
        ensure!(valid_identifier(&self.name), "invalid rule identifier");
        ensure!(
            self.author.len() <= 120
                && self.description.len() <= 400
                && !self
                    .author
                    .chars()
                    .chain(self.description.chars())
                    .any(char::is_control),
            "invalid rule metadata"
        );
        ensure!(
            self.process_name
                .as_ref()
                .is_none_or(|name| self.target != Target::Bytes
                    && !name.is_empty()
                    && name.len() <= 128
                    && !name.chars().any(char::is_control)),
            "invalid process name filter"
        );
        let count = self.strings.len() + self.hex.len();
        ensure!(
            (1..=MAX_PATTERNS).contains(&count),
            "rule must have 1–{MAX_PATTERNS} patterns"
        );
        let severity = match self.severity.to_ascii_lowercase().as_str() {
            "info" => ThreatSeverity::Info,
            "low" => ThreatSeverity::Low,
            "high" => ThreatSeverity::High,
            "critical" => ThreatSeverity::Critical,
            _ => bail!("invalid rule severity"),
        };
        let mut patterns = Vec::with_capacity(count);
        for literal in self.strings {
            ensure!(
                (1..=MAX_PATTERN_BYTES).contains(&literal.len()),
                "invalid text pattern length"
            );
            patterns.push(byte_pattern(literal.as_bytes().iter().copied().map(Some)));
        }
        for pattern in self.hex {
            let bytes: Vec<_> = pattern
                .split_ascii_whitespace()
                .map(|pair| {
                    if pair == "??" {
                        return Ok(None);
                    }
                    ensure!(
                        pair.len() == 2 && pair.bytes().all(|byte| byte.is_ascii_hexdigit()),
                        "invalid hex byte"
                    );
                    Ok(Some(u8::from_str_radix(pair, 16)?))
                })
                .collect::<Result<_>>()?;
            ensure!(
                (1..=MAX_PATTERN_BYTES).contains(&bytes.len()) && bytes.iter().any(Option::is_some),
                "invalid hex pattern length or a pattern with only wildcards"
            );
            patterns.push(byte_pattern(bytes.into_iter()));
        }
        Ok((
            CompiledRule {
                metadata: RuleMatch {
                    name: self.name,
                    author: self.author,
                    description: self.description,
                    severity,
                },
                target: self.target,
                process_name: self.process_name,
                condition: self.condition,
                patterns: start..start + count,
            },
            patterns,
        ))
    }
}

fn byte_pattern(bytes: impl Iterator<Item = Option<u8>>) -> String {
    use std::fmt::Write;
    let mut pattern = String::from("(?s-u:");
    for byte in bytes {
        if let Some(byte) = byte {
            let _ = write!(pattern, "\\x{byte:02x}");
        } else {
            pattern.push('.');
        }
    }
    pattern.push(')');
    pattern
}

fn valid_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

static ACTIVE: LazyLock<RwLock<Arc<CustomRuleEngine>>> =
    LazyLock::new(|| RwLock::new(Arc::default()));

pub fn active_custom_rules() -> Arc<CustomRuleEngine> {
    ACTIVE
        .read()
        .map(|engine| Arc::clone(&engine))
        .unwrap_or_default()
}

pub fn install_custom_rules(engine: CustomRuleEngine) {
    if let Ok(mut active) = ACTIVE.write() {
        *active = Arc::new(engine);
    }
}

mod yara;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_yara_strings_and_hex_with_any_and_all() -> Result<()> {
        let source = r#"
            // Two rules in one file.
            rule one {
                meta: author = "Analyst" severity = "critical"
                strings: $header = { 4D 5A ?? 00 } $note = "note marker"
                condition: any of them
            }
            rule two {
                strings: $header = { 4D 5A FF 00 } $note = "note marker"
                condition: all of them
            }
        "#;
        let (engine, diagnostics) = CustomRuleEngine::from_sources([("rules.yar", source)])?;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let header = b"MZ\xff\0";
        let first = engine.scan_bytes(header);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].name, "one");
        assert_eq!(first[0].severity, ThreatSeverity::Critical);
        assert_eq!(first[0].author, "Analyst");
        assert_eq!(engine.scan_bytes(b"note marker").len(), 1);
        let both = engine.scan_bytes(b"MZ\xff\0 note marker");
        assert_eq!(
            both.iter()
                .map(|rule| rule.name.as_str())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
        assert!(engine.scan_bytes(b"unrelated input").is_empty());
        Ok(())
    }

    #[test]
    fn json_process_rule_matches_command_line_for_named_process() -> Result<()> {
        let source = r#"{
            "name":"fixture_worker",
            "target":"process",
            "process_name":"worker.exe",
            "strings":["--task audit","--debug"],
            "condition":"all",
            "severity":"low"
        }"#;
        let (engine, diagnostics) = CustomRuleEngine::from_sources([("worker.json", source)])?;
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let mut process = ProcessContext {
            pid: 42,
            ppid: None,
            name: "Worker.EXE".into(),
            cmdline: vec!["--task".into(), "audit".into(), "--debug".into()],
            exe_path: None,
            is_signed: None,
        };
        assert_eq!(
            engine.scan_process(&process)[0].severity,
            ThreatSeverity::Low
        );
        assert!(engine.scan_bytes(b"--task audit --debug").is_empty());
        process.name = "unrelated.exe".into();
        assert!(engine.scan_process(&process).is_empty());
        Ok(())
    }

    #[test]
    fn skips_malformed_and_duplicate_rules_without_hiding_valid_rules() -> Result<()> {
        let yara = r#"
            rule malformed { strings: $a = { ZZ } condition: any of them }
            rule valid { strings: $a = "verified marker" condition: all of them }
        "#;
        let json = r#"[
            {"name":"empty","strings":[]},
            {"name":"valid","strings":["duplicate"]},
            {"name":"good_json","strings":["other marker"]}
        ]"#;
        let (engine, diagnostics) = CustomRuleEngine::from_sources([
            ("fixtures.yar", yara),
            ("fixtures.json", json),
            ("invalid.json", "{"),
        ])?;
        assert_eq!(diagnostics.len(), 4, "{diagnostics:?}");
        assert_eq!(engine.len(), 2);
        assert_eq!(engine.scan_bytes(b"verified marker other marker").len(), 2);
        assert!(engine.scan_bytes(b"duplicate").is_empty());
        Ok(())
    }
}

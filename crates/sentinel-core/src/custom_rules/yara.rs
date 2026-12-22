use std::collections::HashSet;
use std::sync::LazyLock;

use anyhow::{bail, ensure, Context, Result};
use regex::Regex;

use super::{default_severity, valid_identifier, Condition, RuleSource, Target};

static TOKEN: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r#"\A(?:(?P<skip>\s+|//[^\n]*|/\*(?s:.*?)\*/)|(?P<token>"(?:\\.|[^"\\])*"|\$[A-Za-z_][A-Za-z0-9_]*|[A-Za-z0-9_?]+|[{}:=]))"#,
    )
});

pub(super) fn parse(source: &str) -> Vec<Result<RuleSource>> {
    match tokenize(source) {
        Ok(tokens) => {
            let mut results = Vec::new();
            let mut rest = tokens.as_slice();
            while !rest.is_empty() {
                let next = rest
                    .iter()
                    .enumerate()
                    .skip(1)
                    .find(|(_, token)| **token == "rule")
                    .map_or(rest.len(), |(index, _)| index);
                let (rule, remaining) = rest.split_at(next);
                results.push(parse_rule(rule));
                rest = remaining;
            }
            if results.is_empty() {
                results.push(Err(anyhow::anyhow!("no YARA-style rules found")));
            }
            results
        }
        Err(error) => vec![Err(error)],
    }
}

fn tokenize(mut source: &str) -> Result<Vec<&str>> {
    let lexer = TOKEN.as_ref().map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut tokens = Vec::new();
    while !source.is_empty() {
        let captures = lexer
            .captures(source)
            .context("unsupported YARA-style syntax")?;
        let consumed = captures.get(0).context("missing YARA token")?.end();
        if let Some(token) = captures.name("token") {
            tokens.push(token.as_str());
        }
        source = &source[consumed..];
    }
    Ok(tokens)
}

fn parse_rule(tokens: &[&str]) -> Result<RuleSource> {
    let mut tokens = tokens.iter().copied().peekable();
    expect(&mut tokens, "rule")?;
    let name = tokens
        .next()
        .filter(|name| valid_identifier(name))
        .context("invalid YARA rule name")?;
    expect(&mut tokens, "{")?;
    let mut rule = RuleSource {
        name: name.into(),
        author: String::new(),
        description: String::new(),
        severity: default_severity(),
        target: Target::Any,
        process_name: None,
        strings: Vec::new(),
        hex: Vec::new(),
        condition: Condition::Any,
    };
    if tokens.peek() == Some(&"meta") {
        tokens.next();
        expect(&mut tokens, ":")?;
        while let Some(key) = tokens.next_if(|token| *token != "strings") {
            ensure!(valid_identifier(key), "invalid YARA metadata key");
            expect(&mut tokens, "=")?;
            let value = tokens.next().context("missing YARA metadata value")?;
            match key {
                "author" => rule.author = text(value)?,
                "description" => rule.description = text(value)?,
                "severity" => rule.severity = text(value)?,
                "target" => {
                    rule.target = match text(value)?.as_str() {
                        "any" => Target::Any,
                        "bytes" => Target::Bytes,
                        "process" => Target::Process,
                        _ => bail!("invalid YARA target"),
                    }
                }
                "process_name" => rule.process_name = Some(text(value)?),
                _ => {
                    ensure!(
                        value.starts_with('"')
                            || matches!(value, "true" | "false")
                            || value.parse::<i64>().is_ok(),
                        "unsupported YARA metadata value"
                    );
                }
            }
        }
    }
    expect(&mut tokens, "strings")?;
    expect(&mut tokens, ":")?;
    let mut ids = HashSet::new();
    while let Some(id) = tokens.next_if(|token| *token != "condition") {
        ensure!(
            id.strip_prefix('$').is_some_and(valid_identifier) && ids.insert(id),
            "invalid or duplicate YARA string identifier"
        );
        expect(&mut tokens, "=")?;
        let value = tokens.next().context("missing YARA string pattern")?;
        if value == "{" {
            let mut bytes = Vec::new();
            while let Some(pair) = tokens.next_if(|token| *token != "}") {
                bytes.push(pair);
            }
            expect(&mut tokens, "}")?;
            rule.hex.push(bytes.join(" "));
        } else {
            rule.strings.push(text(value)?);
        }
    }
    expect(&mut tokens, "condition")?;
    expect(&mut tokens, ":")?;
    rule.condition = match tokens.next() {
        Some("any") => Condition::Any,
        Some("all") => Condition::All,
        _ => bail!("only any of them and all of them are supported"),
    };
    expect(&mut tokens, "of")?;
    expect(&mut tokens, "them")?;
    expect(&mut tokens, "}")?;
    ensure!(tokens.next().is_none(), "unexpected token after YARA rule");
    Ok(rule)
}

fn expect<'a>(tokens: &mut impl Iterator<Item = &'a str>, expected: &str) -> Result<()> {
    ensure!(tokens.next() == Some(expected), "expected {expected}");
    Ok(())
}

fn text(value: &str) -> Result<String> {
    serde_json::from_str(value).context("expected a double-quoted string with supported escapes")
}

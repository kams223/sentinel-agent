use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use anyhow::{ensure, Context, Result};
use sentinel_core::custom_rules::{
    install_custom_rules, CustomRuleEngine, CustomRulesStatus, MAX_CUSTOM_RULES,
    MAX_RULE_FILE_BYTES,
};
use tokio::sync::Mutex;

static RULES: LazyLock<Mutex<RuleState>> = LazyLock::new(|| Mutex::new(RuleState::default()));

#[derive(Default)]
struct RuleState {
    fingerprint: Option<Vec<FileStamp>>,
    status: CustomRulesStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    path: PathBuf,
    modified: Option<SystemTime>,
    length: u64,
}

const EXAMPLE: &str = r#"rule example_ransom_note {
    meta:
        author = "Sentinel"
        description = "Detects an example ransom-note phrase in file or memory samples"
        severity = "high"
        target = "bytes"
    strings:
        $note = "YOUR FILES ARE ENCRYPTED"
    condition:
        any of them
}
"#;

pub async fn status() -> CustomRulesStatus {
    RULES.lock().await.status.clone()
}

pub async fn reload(force: bool) -> Result<CustomRulesStatus> {
    let mut state = RULES.lock().await;
    let previous = if force {
        None
    } else {
        state.fingerprint.clone()
    };
    let seed = state.fingerprint.is_none();
    let result = tokio::task::spawn_blocking(move || load(previous.as_deref(), seed)).await?;
    if let Some((fingerprint, engine, status)) = result? {
        install_custom_rules(engine);
        state.fingerprint = Some(fingerprint);
        state.status = status;
    }
    Ok(state.status.clone())
}

pub async fn watch() {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    let mut previous_error = None;
    loop {
        interval.tick().await;
        let error = reload(false).await.err().map(|error| format!("{error:#}"));
        if let Some(error) = error.as_ref().filter(|_| error != previous_error) {
            eprintln!("warning: custom rule set retained: {error}");
        }
        previous_error = error;
    }
}

fn load(
    previous: Option<&[FileStamp]>,
    seed: bool,
) -> Result<Option<(Vec<FileStamp>, CustomRuleEngine, CustomRulesStatus)>> {
    let home = dirs::home_dir().context("no home directory for custom analyst rules")?;
    load_directory(&home.join(".sentinel").join("rules"), previous, seed)
}

fn load_directory(
    directory: &Path,
    previous: Option<&[FileStamp]>,
    seed: bool,
) -> Result<Option<(Vec<FileStamp>, CustomRuleEngine, CustomRulesStatus)>> {
    fs::create_dir_all(directory)?;
    ensure!(
        fs::symlink_metadata(directory)?.is_dir(),
        "custom rule directory is not a regular directory"
    );
    if seed {
        seed_if_empty(directory)?;
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let supported = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ["json", "yar", "yara"]
                    .iter()
                    .any(|supported| ext.eq_ignore_ascii_case(supported))
            });
        if !supported || !entry.file_type()?.is_file() {
            continue;
        }
        let metadata = entry.metadata()?;
        files.push(FileStamp {
            path,
            modified: metadata.modified().ok(),
            length: metadata.len(),
        });
    }
    files.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    let excess = files.len().saturating_sub(MAX_CUSTOM_RULES);
    files.truncate(MAX_CUSTOM_RULES);
    if previous == Some(files.as_slice()) {
        return Ok(None);
    }

    let mut sources = Vec::new();
    let mut diagnostics = Vec::new();
    for stamp in &files {
        let name = stamp
            .path
            .file_name()
            .context("invalid rule file name")?
            .to_string_lossy();
        match read_rule(&stamp.path) {
            Ok(source) => sources.push((name.into_owned(), source)),
            Err(error) => diagnostics.push(format!("{name}: {error}")),
        }
    }
    let (engine, parse_errors) = CustomRuleEngine::from_sources(
        sources
            .iter()
            .map(|(name, source)| (name.as_str(), source.as_str())),
    )?;
    diagnostics.extend(parse_errors);
    if excess > 0 {
        diagnostics.push(format!("{excess} rule files exceeded the file limit"));
    }
    let status = CustomRulesStatus {
        active_rules: engine.len(),
        skipped_rules: diagnostics.len(),
    };
    for error in diagnostics {
        eprintln!("warning: skipped custom rule: {error:?}");
    }
    Ok(Some((files, engine, status)))
}

fn seed_if_empty(directory: &Path) -> Result<()> {
    if fs::read_dir(directory)?.next().transpose()?.is_some() {
        return Ok(());
    }
    let path = directory.join("example_ransom_note.yar");
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => file.write_all(EXAMPLE.as_bytes())?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn read_rule(path: &Path) -> Result<String> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected a regular rule file"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_RULE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_RULE_FILE_BYTES,
        "rule file exceeds 64 KiB"
    );
    let source = String::from_utf8(bytes).context("rule file must use UTF-8")?;
    Ok(source
        .strip_prefix('\u{feff}')
        .unwrap_or(&source)
        .to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_once_and_reloads_when_a_rule_changes_or_is_removed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let folder = directory.path();
        let (baseline, engine, _) =
            load_directory(folder, None, true)?.context("missing baseline")?;
        assert_eq!(engine.len(), 1);
        assert_eq!(engine.scan_bytes(b"YOUR FILES ARE ENCRYPTED").len(), 1);
        assert!(load_directory(folder, Some(&baseline), false)?.is_none());

        let rule_path = folder.join("example_ransom_note.yar");
        fs::write(
            &rule_path,
            r#"rule edited { strings: $a = "edited marker" condition: all of them }"#,
        )?;
        let (edited, engine, status) =
            load_directory(folder, Some(&baseline), false)?.context("missing edit")?;
        assert_eq!(status.active_rules, 1);
        assert_eq!(engine.scan_bytes(b"edited marker")[0].name, "edited");
        fs::remove_file(rule_path)?;
        let (_, engine, _) =
            load_directory(folder, Some(&edited), false)?.context("missing removal")?;
        assert!(engine.is_empty());
        assert!(fs::read_dir(folder)?.next().is_none());
        Ok(())
    }
}

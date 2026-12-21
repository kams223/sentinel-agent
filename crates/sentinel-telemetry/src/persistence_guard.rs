use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use sentinel_core::{SecurityEvent, TelemetryProvider};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::task;
use tokio::time::{self, MissedTickBehavior};

const POLL_INTERVAL: Duration = Duration::from_secs(3);
const MAX_ENTRY_BYTES: u64 = 256 * 1024;
type Entries = BTreeMap<String, String>;
type Source = (&'static str, io::Result<Entries>);

#[derive(Default)]
pub struct PersistenceGuardMonitor;

#[async_trait]
impl TelemetryProvider for PersistenceGuardMonitor {
    async fn start_stream(&self, tx: mpsc::Sender<SecurityEvent>) -> Result<()> {
        let mut baseline = BTreeMap::new();
        let mut unavailable = HashSet::new();
        let mut ticks = time::interval(POLL_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticks.tick() => {}
            }
            for (mechanism, current) in task::spawn_blocking(snapshot).await? {
                match current {
                    Ok(current) => {
                        unavailable.remove(mechanism);
                        if let Some(previous) = baseline.get(mechanism) {
                            for event in changes(mechanism, previous, &current) {
                                if tx.send(event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        baseline.insert(mechanism, current);
                    }
                    Err(error) if unavailable.insert(mechanism) => {
                        eprintln!("warning: could not snapshot {mechanism}: {error}");
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

fn changes(mechanism: &str, previous: &Entries, current: &Entries) -> Vec<SecurityEvent> {
    current
        .iter()
        .filter(|(name, target)| previous.get(*name) != Some(*target))
        .map(|(name, target)| SecurityEvent::PersistenceModified {
            mechanism: mechanism.into(),
            entry_name: name.clone(),
            target_command: target.clone(),
            pid: None,
        })
        .collect()
}

#[cfg(windows)]
fn snapshot() -> Vec<Source> {
    let mut sources = vec![(
        "Windows Run registry",
        sentinel_os_windows::startup_registry_commands(),
    )];
    if let Some(data) = dirs::config_dir() {
        let folder = data.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        sources.push((
            "Windows Startup folder",
            snapshot_dir(&folder, Folder::Startup),
        ));
    }
    sources
}

#[cfg(target_os = "macos")]
fn snapshot() -> Vec<Source> {
    dirs::home_dir()
        .into_iter()
        .map(|home| {
            (
                "macOS LaunchAgents",
                snapshot_dir(&home.join("Library/LaunchAgents"), Folder::LaunchAgents),
            )
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn snapshot() -> Vec<Source> {
    dirs::config_dir()
        .into_iter()
        .flat_map(|config| {
            [
                (
                    "systemd user units",
                    snapshot_dir(&config.join("systemd/user"), Folder::Systemd),
                ),
                (
                    "Desktop autostart",
                    snapshot_dir(&config.join("autostart"), Folder::Autostart),
                ),
            ]
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Folder {
    #[cfg(windows)]
    Startup,
    #[cfg(target_os = "macos")]
    LaunchAgents,
    #[cfg(target_os = "linux")]
    Systemd,
    #[cfg(target_os = "linux")]
    Autostart,
}

fn snapshot_dir(root: &Path, folder: Folder) -> io::Result<Entries> {
    let mut entries = Entries::new();
    read_dir(root, root, folder, true, &mut entries)?;
    Ok(entries)
}

fn read_dir(
    root: &Path,
    path: &Path,
    folder: Folder,
    allow_children: bool,
    entries: &mut Entries,
) -> io::Result<()> {
    let children = match fs::read_dir(path) {
        Ok(children) => children,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for child in children {
        let child = child?;
        let path = child.path();
        let file_type = match child.file_type() {
            Ok(kind) => kind,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let extension = path
            .extension()
            .and_then(|suffix| suffix.to_str())
            .unwrap_or_default();
        if file_type.is_dir() {
            if allow_children && folder.child_directory(extension) {
                read_dir(root, &path, folder, false, entries)?;
            }
            continue;
        }
        if !folder.accepts(extension) {
            continue;
        }
        let name = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let command = if file_type.is_symlink() {
            fs::read_link(&path).map(|target| target.to_string_lossy().into_owned())
        } else if file_type.is_file() {
            read_entry(&path, folder, extension)
        } else {
            continue;
        };
        match command {
            Ok(command) => {
                entries.insert(name, command);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl Folder {
    fn child_directory(self, extension: &str) -> bool {
        #[cfg(target_os = "linux")]
        return matches!(self, Self::Systemd) && matches!(extension, "d" | "wants" | "requires");
        #[cfg(not(target_os = "linux"))]
        {
            let _ = extension;
            false
        }
    }

    fn accepts(self, extension: &str) -> bool {
        match self {
            #[cfg(windows)]
            Self::Startup => !extension.eq_ignore_ascii_case("ini"),
            #[cfg(target_os = "macos")]
            Self::LaunchAgents => extension == "plist",
            #[cfg(target_os = "linux")]
            Self::Autostart => extension == "desktop",
            #[cfg(target_os = "linux")]
            Self::Systemd => matches!(
                extension,
                "service"
                    | "timer"
                    | "socket"
                    | "path"
                    | "target"
                    | "mount"
                    | "automount"
                    | "slice"
                    | "conf"
            ),
        }
    }
}

fn read_entry(path: &Path, folder: Folder, _extension: &str) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let oversized = bytes.len() as u64 > MAX_ENTRY_BYTES;
    let command = if oversized {
        None
    } else {
        match folder {
            #[cfg(windows)]
            Folder::Startup if _extension.eq_ignore_ascii_case("lnk") => {
                sentinel_os_windows::startup_shortcut_command(&bytes)
            }
            #[cfg(windows)]
            Folder::Startup if _extension.eq_ignore_ascii_case("url") => Some(commands_from_text(
                &String::from_utf8_lossy(&bytes),
                &["URL"],
            )),
            #[cfg(windows)]
            Folder::Startup => None,
            #[cfg(target_os = "macos")]
            Folder::LaunchAgents => launch_agent_command(&bytes),
            #[cfg(target_os = "linux")]
            Folder::Autostart => Some(commands_from_text(
                &String::from_utf8_lossy(&bytes),
                &["Exec", "Hidden"],
            )),
            #[cfg(target_os = "linux")]
            Folder::Systemd => Some(commands_from_text(
                &String::from_utf8_lossy(&bytes),
                &[
                    "ExecStart",
                    "ExecStartPre",
                    "ExecStartPost",
                    "ExecCondition",
                    "ExecStop",
                    "ExecStopPost",
                    "Unit",
                    "Service",
                ],
            )),
        }
    };
    Ok(command.unwrap_or_else(|| {
        // Keep a stable revision if an entry has no readable target.
        let filename = path.file_name().unwrap_or_default().to_string_lossy();
        #[cfg(windows)]
        let filename = if matches!(
            _extension.to_ascii_lowercase().as_str(),
            "exe" | "com" | "bat" | "cmd" | "vbs" | "js" | "ps1" | "scr"
        ) {
            path.to_string_lossy()
        } else {
            filename
        };
        let hash_scope = if oversized { "prefix" } else { "content" };
        format!(
            "{filename} ({hash_scope} SHA-256 {:x})",
            Sha256::digest(&bytes)
        )
    }))
}

#[cfg(any(windows, target_os = "linux", test))]
fn commands_from_text(text: &str, keys: &[&str]) -> String {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    joined
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            keys.contains(&key.trim()).then(|| value.trim())
        })
        .collect::<Vec<_>>()
        .join(" ; ")
}

#[cfg(target_os = "macos")]
fn launch_agent_command(bytes: &[u8]) -> Option<String> {
    let plist = plist::Value::from_reader(std::io::Cursor::new(bytes)).ok()?;
    let dictionary = plist.as_dictionary()?;
    let mut command = Vec::new();
    if let Some(program) = dictionary.get("Program").and_then(plist::Value::as_string) {
        command.push(program);
    }
    if let Some(arguments) = dictionary
        .get("ProgramArguments")
        .and_then(plist::Value::as_array)
    {
        command.extend(arguments.iter().filter_map(plist::Value::as_string));
    }
    Some(
        command
            .into_iter()
            .map(|arg| format!("\"{arg}\""))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_new_and_changed_startup_targets_without_replaying_baseline() {
        let old = Entries::from([
            ("existing".into(), "/usr/bin/editor".into()),
            ("removed".into(), "old".into()),
        ]);
        assert!(changes("Test startup", &old, &old).is_empty());
        let mut current = old.clone();
        current.insert("new".into(), "/usr/bin/example".into());
        current.remove("removed");
        assert!(matches!(&changes("Test startup", &old, &current)[..],
            [SecurityEvent::PersistenceModified { entry_name, target_command, pid: None, .. }]
            if entry_name == "new" && target_command == "/usr/bin/example"));
        current.insert("existing".into(), "/usr/bin/updated".into());
        assert_eq!(changes("Test startup", &old, &current).len(), 2);
    }

    #[test]
    fn compares_command_fields_across_continuations() {
        let content = "[Service]\nDescription=Example\nExecStart=/usr/bin/example \\\n --flag\n";
        assert_eq!(
            commands_from_text(content, &["ExecStart"]),
            "/usr/bin/example   --flag"
        );
    }
}

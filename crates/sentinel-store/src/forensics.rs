use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result};
use sentinel_core::{SecurityEvent, SystemPostureReport, ThreatSeverity};
use tempfile::{tempfile, NamedTempFile};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zip::{write::SimpleFileOptions, ZipWriter};

use crate::sanitizer::sanitize_triage_report;
use crate::{sanitize_alert, AlertStore};

/// Writes an atomic ZIP containing a single consistent SQLite alert snapshot.
pub fn export_incident_bundle(
    store: &AlertStore,
    posture: &SystemPostureReport,
    output_dir: &Path,
) -> Result<PathBuf> {
    fs::create_dir_all(output_dir)?;
    let output_dir = output_dir.canonicalize()?;
    let now = OffsetDateTime::now_utc();
    let destination = output_dir.join(format!(
        "sentinel-incident-{}.zip",
        now.unix_timestamp_nanos()
    ));

    let mut json = tempfile()?;
    let mut timeline = tempfile()?;
    writeln!(json, "[")?;
    let mut counts = [0_u64; 4];
    let mut first = true;

    store.visit_alerts_with_triage(-1, |mut entry| {
        entry.alert = sanitize_alert(&entry.alert);
        if let Some(triage) = &mut entry.triage_report {
            sanitize_triage_report(triage);
        }

        let (severity, index) = match entry.alert.severity {
            ThreatSeverity::Critical => ("Critical", 0),
            ThreatSeverity::High => ("High", 1),
            ThreatSeverity::Low => ("Low", 2),
            ThreatSeverity::Info => ("Info", 3),
        };
        counts[index] += 1;
        if !first {
            writeln!(json, ",")?;
        }
        first = false;
        serde_json::to_writer(&mut json, &entry)?;

        let elapsed = entry.alert.timestamp.duration_since(UNIX_EPOCH)?;
        let timestamp =
            OffsetDateTime::from_unix_timestamp_nanos(i128::try_from(elapsed.as_nanos())?)?
                .format(&Rfc3339)?;
        let alert = &entry.alert;
        let action = alert
            .action_taken
            .as_deref()
            .unwrap_or("No action recorded");
        writeln!(
            timeline,
            "### {timestamp} · {severity}\n\n{}\n\n- ATT&CK context: {}\n- Recorded action: {}",
            markdown_text(&alert.title),
            attack_context(&alert.event),
            markdown_text(action)
        )?;
        if let Some(triage) = &entry.triage_report {
            writeln!(
                timeline,
                "- AI recommendation: {}",
                markdown_text(&triage.recommended_action)
            )?;
        }
        writeln!(timeline)?;
        Ok(())
    })?;
    writeln!(json, "\n]")?;

    let mut temporary = NamedTempFile::new_in(&output_dir)?;
    let mut zip = ZipWriter::new(temporary.as_file_mut());
    let options = SimpleFileOptions::default()
        .large_file(true)
        .unix_permissions(0o600);
    zip.start_file("incident_report.md", options)?;
    writeln!(
        zip,
        "# Sentinel incident report\n\nExported {}\n\n## Executive summary\n\nPosture score {}/100 (grade {}).\n\nAlerts in the local snapshot: {} Critical, {} High, {} Low, {} Info.\n\nATT&CK tags indicate possible behavioral context. AI recommendations require human review.\n\n## Timeline\n\nNewest alerts first.\n",
        now.format(&Rfc3339)?, posture.score, markdown_text(&posture.grade),
        counts[0], counts[1], counts[2], counts[3]
    )?;
    if first {
        writeln!(zip, "No alerts were recorded.")?;
    }
    copy_from_start(&mut timeline, &mut zip)?;
    zip.start_file("alerts_sanitized.json", options)?;
    copy_from_start(&mut json, &mut zip)?;
    zip.start_file("system_posture.json", options)?;
    serde_json::to_writer_pretty(&mut zip, posture)?;
    zip.finish()?.sync_all()?;
    temporary
        .persist_noclobber(&destination)
        .context("could not publish forensic archive")?;
    Ok(destination)
}

fn copy_from_start(input: &mut File, output: &mut impl Write) -> io::Result<()> {
    input.rewind()?;
    io::copy(input, output)?;
    Ok(())
}

fn markdown_text(input: &str) -> String {
    let mut escaped = String::new();
    for ch in input.chars() {
        if ch.is_control() {
            escaped.push(' ');
        } else if ch.is_ascii_punctuation() {
            use std::fmt::Write;
            let _ = write!(escaped, "&#{};", u32::from(ch));
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

fn attack_context(event: &SecurityEvent) -> &'static str {
    match event {
        SecurityEvent::PersistenceModified { mechanism, .. } => match mechanism.as_str() {
            "Windows Run registry" | "Windows Startup folder" => {
                "T1547.001 (Registry Run Keys / Startup Folder)"
            }
            "macOS LaunchAgents" => "T1543.001 (Launch Agent)",
            "systemd user units" => "T1543.002 (Systemd Service)",
            "Desktop autostart" => "T1547.013 (XDG Autostart Entries)",
            _ => "T1547 (Boot or Logon Autostart Execution)",
        },
        SecurityEvent::RansomwareBehaviorDetected { indicator, .. }
            if indicator == "Recovery tampering" =>
        {
            "T1490 (Inhibit System Recovery)"
        }
        SecurityEvent::RansomwareBehaviorDetected { .. } => {
            "T1486 (Data Encrypted for Impact, hypothesis)"
        }
        SecurityEvent::SuspiciousExecutionChain { .. } => {
            "T1059 (Command and Scripting Interpreter, possible)"
        }
        SecurityEvent::RapidEnumerationBurst { .. } => "TA0007 (Discovery)",
        SecurityEvent::SuspiciousEgress { .. } => "TA0011 (Command and Control, possible)",
        SecurityEvent::MaliciousDownloadDetected { .. } => {
            "T1204.002 (Malicious File, execution unconfirmed)"
        }
        _ => "No ATT&CK tag assigned",
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::time::SystemTime;

    use sentinel_core::{evaluate_posture, Alert, PostureSignals, TriageReport};

    use super::*;

    #[test]
    fn exports_sanitized_incident_zip_with_timeline_and_posture() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = AlertStore::open(":memory:")?;
        let alert = Alert {
            id: "example".into(),
            timestamp: SystemTime::now(),
            severity: ThreatSeverity::Critical,
            title: "Startup change".into(),
            event: SecurityEvent::PersistenceModified {
                mechanism: "Startup".into(),
                entry_name: "Fixture".into(),
                target_command: "fixture --token private-example".into(),
                pid: None,
            },
            action_taken: Some("pid_unavailable".into()),
            memory_scan: None,
        };
        store.insert_alert(&alert)?;
        store.save_triage_report(
            &alert.id,
            &TriageReport {
                risk_score: 80,
                attack_pattern: "Startup".into(),
                plain_english_summary: "Bearer offline_test_secret".into(),
                recommended_action: "Review the startup entry.".into(),
            },
        )?;
        let posture = evaluate_posture(&PostureSignals {
            canaries: true,
            ..Default::default()
        });
        let path = export_incident_bundle(&store, &posture, folder.path())?;
        assert_eq!(path.extension().and_then(|ext| ext.to_str()), Some("zip"));
        let mut archive = zip::ZipArchive::new(File::open(path)?)?;
        assert_eq!(archive.len(), 3);
        let mut markdown = String::new();
        archive
            .by_name("incident_report.md")?
            .read_to_string(&mut markdown)?;
        assert!(markdown.contains("T1547") && markdown.contains("1 Critical"));
        let alerts: serde_json::Value =
            serde_json::from_reader(archive.by_name("alerts_sanitized.json")?)?;
        let text = alerts.to_string();
        assert!(
            text.contains("REDACTED")
                && !text.contains("offline_test_secret")
                && !text.contains("private-example")
        );
        assert_eq!(alerts[0]["triage_report"]["risk_score"], 80);
        let posture: SystemPostureReport =
            serde_json::from_reader(archive.by_name("system_posture.json")?)?;
        assert_eq!(posture.score, 20);
        Ok(())
    }
}

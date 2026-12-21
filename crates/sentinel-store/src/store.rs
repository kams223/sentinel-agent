use std::path::Path;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection};
use sentinel_core::ipc::AlertWithTriage;
use sentinel_core::{Alert, TriageReport};

/// Synchronous SQLite access. Async callers should use a blocking task.
pub struct AlertStore {
    connection: Mutex<Connection>,
}

impl AlertStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let connection = Connection::open(path)
            .with_context(|| format!("could not open alert database {}", path.display()))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY NOT NULL,
                timestamp_seconds INTEGER NOT NULL,
                timestamp_nanos INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS alerts_recent
                ON alerts (timestamp_seconds DESC, timestamp_nanos DESC, id DESC);
            CREATE TABLE IF NOT EXISTS triage_reports (
                alert_id TEXT PRIMARY KEY NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
                payload TEXT NOT NULL
            );",
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn insert_alert(&self, alert: &Alert) -> Result<()> {
        let elapsed = alert.timestamp.duration_since(UNIX_EPOCH)?;
        let seconds =
            i64::try_from(elapsed.as_secs()).context("alert timestamp exceeds SQLite range")?;
        let payload = serde_json::to_string(alert)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        connection.execute(
            "INSERT INTO alerts (id, timestamp_seconds, timestamp_nanos, payload)
             VALUES (?1, ?2, ?3, ?4)",
            params![alert.id, seconds, elapsed.subsec_nanos(), payload],
        )?;
        Ok(())
    }

    pub fn get_recent_alerts(&self, limit: usize) -> Result<Vec<Alert>> {
        Ok(self
            .get_recent_alerts_with_triage(limit)?
            .into_iter()
            .map(|entry| entry.alert)
            .collect())
    }

    pub fn get_recent_alerts_with_triage(&self, limit: usize) -> Result<Vec<AlertWithTriage>> {
        let limit = i64::try_from(limit).context("alert limit exceeds SQLite range")?;
        let mut alerts = Vec::new();
        self.visit_alerts_with_triage(limit, |entry| {
            alerts.push(entry);
            Ok(())
        })?;
        Ok(alerts)
    }

    pub(crate) fn visit_alerts_with_triage(
        &self,
        limit: i64,
        mut visit: impl FnMut(AlertWithTriage) -> Result<()>,
    ) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let mut query = connection.prepare_cached(
            "SELECT alerts.payload, triage_reports.payload FROM alerts
             LEFT JOIN triage_reports ON triage_reports.alert_id = alerts.id
             ORDER BY alerts.timestamp_seconds DESC, alerts.timestamp_nanos DESC, alerts.id DESC
             LIMIT ?1",
        )?;
        let mut rows = query.query([limit])?;
        while let Some(row) = rows.next()? {
            let payload: String = row.get(0)?;
            let report: Option<String> = row.get(1)?;
            visit(AlertWithTriage {
                alert: serde_json::from_str(&payload)?,
                triage_report: report.as_deref().map(serde_json::from_str).transpose()?,
            })?;
        }
        Ok(())
    }

    pub fn count_alerts(&self) -> Result<u64> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let count: i64 =
            connection.query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0))?;
        Ok(u64::try_from(count)?)
    }

    pub fn save_triage_report(&self, alert_id: &str, report: &TriageReport) -> Result<()> {
        let payload = serde_json::to_string(report)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        connection.execute(
            "INSERT INTO triage_reports (alert_id, payload) VALUES (?1, ?2)
             ON CONFLICT (alert_id) DO UPDATE SET payload = excluded.payload",
            params![alert_id, payload],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sentinel_core::{SecurityEvent, ThreatSeverity};

    use super::*;

    #[test]
    fn round_trips_alerts_across_reopen_in_timestamp_order() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("sentinel.db");
        let older = Alert {
            id: "older".into(),
            timestamp: UNIX_EPOCH + Duration::new(100, 1_000),
            severity: ThreatSeverity::Critical,
            title: "Canary triggered".into(),
            event: SecurityEvent::CanaryTriggered {
                locker_pid: None,
                process: None,
                path: "canary_sandbox/.canary_env".into(),
            },
            action_taken: Some("audit_only".into()),
        };
        let mut newer = older.clone();
        newer.id = "newer".into();
        newer.timestamp += Duration::from_millis(1);
        let mut report = TriageReport {
            risk_score: 80,
            attack_pattern: "Credential discovery".into(),
            plain_english_summary: "A canary file was opened.".into(),
            recommended_action: "Review local process history.".into(),
        };
        {
            let store = AlertStore::open(&path)?;
            store.insert_alert(&newer)?;
            store.insert_alert(&older)?;
            assert!(store.save_triage_report("missing", &report).is_err());
            store.save_triage_report(&newer.id, &report)?;
            report.risk_score = 90;
            store.save_triage_report(&newer.id, &report)?;
        }

        let store = AlertStore::open(&path)?;
        assert!(store.get_recent_alerts(0)?.is_empty());
        assert_eq!(store.get_recent_alerts(1)?[0].id, newer.id);
        let alerts = store.get_recent_alerts(10)?;
        let stored_report: String = Connection::open(&path)?.query_row(
            "SELECT payload FROM triage_reports WHERE alert_id = ?1",
            [&newer.id],
            |row| row.get(0),
        )?;
        assert_eq!(stored_report, serde_json::to_string(&report)?);
        assert_eq!(
            serde_json::to_value(alerts)?,
            serde_json::to_value([newer, older])?
        );
        Ok(())
    }
}

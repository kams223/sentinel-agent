use std::path::Path;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection};
use sentinel_core::Alert;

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
            "CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY NOT NULL,
                timestamp_seconds INTEGER NOT NULL,
                timestamp_nanos INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS alerts_recent
                ON alerts (timestamp_seconds DESC, timestamp_nanos DESC, id DESC);",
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
        let limit = i64::try_from(limit).context("alert limit exceeds SQLite range")?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let mut query = connection.prepare_cached(
            "SELECT payload FROM alerts
             ORDER BY timestamp_seconds DESC, timestamp_nanos DESC, id DESC
             LIMIT ?1",
        )?;
        let mut rows = query.query([limit])?;
        let mut alerts = Vec::new();
        while let Some(row) = rows.next()? {
            let payload: String = row.get(0)?;
            alerts.push(serde_json::from_str(&payload)?);
        }
        Ok(alerts)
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
                process: None,
                path: "canary_sandbox/.canary_env".into(),
            },
            action_taken: Some("audit_only".into()),
        };
        let mut newer = older.clone();
        newer.id = "newer".into();
        newer.timestamp += Duration::from_millis(1);
        {
            let store = AlertStore::open(&path)?;
            store.insert_alert(&newer)?;
            store.insert_alert(&older)?;
        }

        let store = AlertStore::open(&path)?;
        assert!(store.get_recent_alerts(0)?.is_empty());
        assert_eq!(store.get_recent_alerts(1)?[0].id, newer.id);
        let alerts = store.get_recent_alerts(10)?;
        assert_eq!(
            serde_json::to_value(alerts)?,
            serde_json::to_value([newer, older])?
        );
        Ok(())
    }
}

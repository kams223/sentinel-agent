use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use sentinel_core::ipc::AlertWithTriage;
use sentinel_core::{Alert, EnrichmentReport, IocType, TriageReport};

const ENRICHMENT_TTL_SECONDS: i64 = 24 * 60 * 60;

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
            );
            CREATE TABLE IF NOT EXISTS canary_manifest (
                id TEXT PRIMARY KEY NOT NULL,
                file_path TEXT UNIQUE NOT NULL,
                lure_category TEXT NOT NULL,
                sha256_baseline TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ioc_enrichments (
                ioc_type TEXT NOT NULL,
                ioc TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (ioc_type, ioc)
            );
            CREATE INDEX IF NOT EXISTS ioc_enrichments_expiry ON ioc_enrichments (expires_at);",
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn canary_manifest(&self) -> Result<Vec<sentinel_core::CanaryManifestEntry>> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let mut query = connection.prepare(
            "SELECT id, file_path, lure_category, sha256_baseline, created_at FROM canary_manifest ORDER BY id",
        )?;
        let rows = query.query_map([], |row| {
            Ok(sentinel_core::CanaryManifestEntry {
                id: row.get(0)?,
                file_path: std::path::PathBuf::from(row.get::<_, String>(1)?),
                lure_category: row.get(2)?,
                sha256_baseline: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn seed_canary_manifest(
        &self,
        entries: &[sentinel_core::CanaryManifestEntry],
    ) -> Result<bool> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let populated: bool =
            tx.query_row("SELECT EXISTS(SELECT 1 FROM canary_manifest)", [], |row| {
                row.get(0)
            })?;
        if populated {
            return Ok(false);
        }
        for entry in entries {
            let path = entry
                .file_path
                .to_str()
                .context("decoy path is not valid UTF-8")?;
            tx.execute("INSERT INTO canary_manifest (id, file_path, lure_category, sha256_baseline, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5)",
                params![entry.id, path, entry.lure_category, entry.sha256_baseline, entry.created_at],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn database_path(&self) -> Result<String> {
        self.connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?
            .path()
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .context("Hunting requires a file-backed alert database")
    }

    pub fn get_ioc_enrichment(&self, ioc: &str, kind: IocType) -> Result<Option<EnrichmentReport>> {
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let payload: Option<String> = connection.query_row(
            "SELECT payload FROM ioc_enrichments WHERE ioc_type = ?1 AND ioc = ?2 AND expires_at > ?3",
            params![kind.as_str(), ioc, now], |row| row.get(0),
        ).optional()?;
        Ok(payload.as_deref().map(serde_json::from_str).transpose()?)
    }

    pub fn cache_ioc_enrichment(&self, report: &EnrichmentReport) -> Result<()> {
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let expires = now
            .checked_add(ENRICHMENT_TTL_SECONDS)
            .context("cache expiration overflow")?;
        let payload = serde_json::to_string(report)?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        let transaction = connection.transaction()?;
        transaction.execute("DELETE FROM ioc_enrichments WHERE expires_at <= ?1", [now])?;
        transaction.execute(
            "INSERT INTO ioc_enrichments (ioc_type, ioc, expires_at, payload) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (ioc_type, ioc) DO UPDATE SET expires_at = excluded.expires_at, payload = excluded.payload",
            params![report.ioc_type.as_str(), report.ioc, expires, payload],
        )?;
        transaction.commit()?;
        Ok(())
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

    pub fn get_mitre_coverage(
        &self,
        signals: sentinel_core::mitre::MitreSignals,
    ) -> Result<sentinel_core::mitre::MitreCoverageSummary> {
        let mut summary = sentinel_core::mitre::MitreCoverageSummary::new(signals);
        let reader = Connection::open_with_flags(
            self.database_path()?,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let mut statement =
            reader.prepare("SELECT json_extract(payload, '$.event') FROM alerts")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let event = serde_json::from_str(&row.get::<_, String>(0)?)?;
            summary.record_event(&event);
        }
        Ok(summary)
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

    pub fn save_memory_scan(
        &self,
        alert_id: &str,
        report: &sentinel_core::MemoryScanReport,
        severity: sentinel_core::ThreatSeverity,
    ) -> Result<()> {
        let report = serde_json::to_string(report)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("alert database lock poisoned"))?;
        connection.execute(
            "UPDATE alerts SET payload = json_set(payload, '$.memory_scan', json(?1), '$.severity', json(?2)) WHERE id = ?3",
            params![report, serde_json::to_string(&severity)?, alert_id],
        )?;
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
    fn expired_enrichment_is_not_returned() -> Result<()> {
        let store = AlertStore::open(":memory:")?;
        let report = EnrichmentReport {
            ioc: "8.8.8.8".into(),
            ioc_type: IocType::Ipv4,
            malicious_votes: 0,
            total_engines: 1,
            reputation_label: "Fixture".into(),
            sources_queried: vec!["VirusTotal".into()],
            tags: vec![],
            ai_assessment: None,
        };
        store.cache_ioc_enrichment(&report)?;
        assert!(store
            .get_ioc_enrichment(&report.ioc, report.ioc_type)?
            .is_some());
        store
            .connection
            .lock()
            .unwrap()
            .execute("UPDATE ioc_enrichments SET expires_at = 0", [])?;
        assert!(store
            .get_ioc_enrichment(&report.ioc, report.ioc_type)?
            .is_none());
        Ok(())
    }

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
                path: "canary_sandbox/.env.production.1f4b".into(),
            },
            action_taken: Some("audit_only".into()),
            memory_scan: None,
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

use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use rusqlite::functions::FunctionFlags;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use sentinel_core::{Alert, TriageReport};
use serde_json::{json, Map, Value};

use crate::sanitizer::sanitize_triage_report;
use crate::{sanitize_alert, AlertStore};

const MAX_ROWS: usize = 50;
const MAX_BYTES: usize = 128 * 1024;

/// SQL displayed in the audit trail, including the enforced outer row cap.
pub fn bounded_hunt_sql(sql: &str) -> Result<String> {
    let sql = sql.trim();
    let verb = sql
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
        .next();
    ensure!(
        sql.len() <= 4096
            && !sql.contains([';', '\0'])
            && verb.is_some_and(
                |verb| verb.eq_ignore_ascii_case("select") || verb.eq_ignore_ascii_case("with")
            ),
        "Hunts require one SELECT or WITH statement without semicolons"
    );
    Ok(format!("SELECT * FROM (\n{sql}\n) LIMIT {MAX_ROWS}"))
}

impl AlertStore {
    pub fn execute_readonly_hunt_query(&self, sql: &str) -> Result<Value> {
        let sql = bounded_hunt_sql(sql)?;
        let mut conn =
            Connection::open_with_flags(self.database_path()?, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_millis(250))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        conn.progress_handler(500, Some(move || Instant::now() >= deadline))?;
        register_sanitizers(&conn)?;
        // Model SQL can only see the sanitized snapshot, including inside CTEs and predicates.
        conn.execute_batch(
            "PRAGMA trusted_schema = OFF;
             CREATE TEMP TABLE sentinel_hunt_rows (
                 id TEXT, timestamp INTEGER, severity TEXT, title TEXT,
                 event_json TEXT, action_taken TEXT, triage_json TEXT
             ) STRICT;
             WITH sanitized AS MATERIALIZED (
                 SELECT a.timestamp_seconds AS timestamp, hunt_alert(a.payload) AS alert,
                        hunt_triage(t.payload) AS triage
                 FROM main.alerts a LEFT JOIN main.triage_reports t ON t.alert_id = a.id
             )
             INSERT INTO temp.sentinel_hunt_rows
             SELECT json_extract(alert, '$.id'), timestamp, json_extract(alert, '$.severity'),
                    json_extract(alert, '$.title'), json_extract(alert, '$.event'),
                    json_extract(alert, '$.action_taken'), triage
             FROM sanitized;
             CREATE TEMP VIEW alerts AS SELECT * FROM temp.sentinel_hunt_rows;
             PRAGMA query_only = ON;",
        )
        .context("Could not prepare sanitized hunt snapshot within the hunt budget")?;
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1024 * 1024)?;
        conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, 24)?;
        conn.authorizer(Some(authorize))?;

        let mut statement = conn.prepare(&sql).context("Hunt SQL failed validation")?;
        ensure!(statement.readonly(), "Hunt must be read-only");
        let columns: Vec<String> = statement.column_names().map(str::to_owned).collect();
        let mut rows = statement.query([])?;
        let mut result = Vec::new();
        let mut size = 0;
        while let Some(row) = rows.next().context("Hunt exceeded its budget or failed")? {
            ensure!(Instant::now() < deadline, "Hunt exceeded its time budget");
            let mut object = Map::new();
            for (index, column) in columns.iter().enumerate() {
                let value = match row.get_ref(index)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(value) => json!(value),
                    ValueRef::Real(value) => json!(value),
                    ValueRef::Text(value) => json!(std::str::from_utf8(value)?),
                    ValueRef::Blob(_) => bail!("Hunts cannot return binary values"),
                };
                object.insert(column.to_owned(), value);
            }
            size += serde_json::to_vec(&object)?.len() + 1;
            ensure!(
                size <= MAX_BYTES,
                "Hunt results are too large. Narrow the query."
            );
            result.push(Value::Object(object));
        }
        Ok(Value::Array(result))
    }
}

fn register_sanitizers(conn: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS;
    let convert = |error: serde_json::Error| rusqlite::Error::UserFunctionError(Box::new(error));
    conn.create_scalar_function("hunt_alert", 1, flags, move |ctx| {
        let alert: Alert = serde_json::from_str(&ctx.get::<String>(0)?).map_err(convert)?;
        serde_json::to_string(&sanitize_alert(&alert)).map_err(convert)
    })?;
    conn.create_scalar_function("hunt_triage", 1, flags, move |ctx| {
        ctx.get::<Option<String>>(0)?
            .map(|payload| {
                let mut report: TriageReport = serde_json::from_str(&payload).map_err(convert)?;
                sanitize_triage_report(&mut report);
                serde_json::to_string(&report).map_err(convert)
            })
            .transpose()
    })?;
    Ok(())
}

fn authorize(context: AuthContext<'_>) -> Authorization {
    let allowed = match context.action {
        AuthAction::Select => true,
        AuthAction::Read {
            table_name: "alerts" | "sentinel_hunt_rows",
            ..
        } if context.database_name == Some("temp") => true,
        // SQLite omits the schema on its implicit table read for COUNT(*).
        AuthAction::Read {
            table_name: "sentinel_hunt_rows",
            column_name: "",
        } if context.database_name.is_none() => true,
        AuthAction::Function { function_name } => matches!(
            function_name,
            "count"
                | "min"
                | "max"
                | "sum"
                | "avg"
                | "coalesce"
                | "ifnull"
                | "lower"
                | "upper"
                | "like"
                | "glob"
                | "date"
                | "datetime"
                | "strftime"
                | "unixepoch"
                | "json_extract"
                | "json_type"
                | "json_array_length"
                | "length"
                | "instr"
        ),
        _ => false,
    };
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use sentinel_core::{SecurityEvent, ThreatSeverity};

    use super::*;

    #[test]
    fn rejects_writes_pragma_stacked_queries_and_raw_reads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = AlertStore::open(dir.path().join("hunt.db"))?;
        for sql in [
            "INSERT INTO alerts VALUES (1)",
            "DROP TABLE alerts",
            "PRAGMA table_info(alerts)",
            "SELECT 1; DROP TABLE alerts",
            "WITH sample AS (SELECT 1) DELETE FROM alerts",
            "SELECT payload FROM main.alerts",
            "SELECT count(*) FROM main.alerts",
            "WITH alerts AS (SELECT payload FROM main.alerts) SELECT * FROM alerts",
            "SELECT sql FROM sqlite_schema",
            "SELECT * FROM pragma_table_info('alerts')",
            "SELECT load_extension('example')",
        ] {
            assert!(store.execute_readonly_hunt_query(sql).is_err(), "{sql}");
        }
        assert_eq!(store.count_alerts()?, 0);
        Ok(())
    }

    #[test]
    fn selects_sanitized_rows_and_caps_results() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hunt.db");
        let store = AlertStore::open(&path)?;
        let mut alert = Alert {
            id: String::new(),
            timestamp: UNIX_EPOCH + Duration::from_secs(1234),
            severity: ThreatSeverity::Critical,
            title: "Detected Bearer sensitive-secret".into(),
            event: SecurityEvent::PromptInjectionDetected {
                source: "clipboard".into(),
                matched_pattern: "override".into(),
                excerpt: "private clipboard text".into(),
                pid: Some(123),
            },
            action_taken: Some("API_KEY=privatevalue".into()),
            memory_scan: None,
        };
        for id in 0..55 {
            alert.id = format!("hunt-{id:02}");
            store.insert_alert(&alert)?;
        }
        store.save_triage_report(
            "hunt-00",
            &TriageReport {
                risk_score: 90,
                attack_pattern: "override".into(),
                plain_english_summary: "sk-testsecret".into(),
                recommended_action: "review".into(),
            },
        )?;
        let rows = store.execute_readonly_hunt_query(
            "WITH hits AS (SELECT * FROM alerts WHERE severity = 'Critical')
             SELECT *, json_extract(event_json, '$.PromptInjectionDetected.pid') AS pid
             FROM hits ORDER BY id",
        )?;
        assert_eq!(rows.as_array().map(Vec::len), Some(50));
        assert_eq!(rows[0]["id"], "hunt-00");
        assert_eq!(rows[0]["pid"], 123);
        assert_eq!(rows[0]["timestamp"], 1234);
        assert_eq!(rows[0]["title"], "Detected [REDACTED]");
        let text = rows.to_string();
        for secret in [
            "sensitive-secret",
            "private clipboard text",
            "privatevalue",
            "sk-testsecret",
        ] {
            assert!(!text.contains(secret), "leaked {secret}");
        }
        let aggregate =
            store.execute_readonly_hunt_query("SELECT count(*) AS total FROM alerts")?;
        assert_eq!(aggregate[0]["total"], 55);
        let limited = store.execute_readonly_hunt_query("SELECT id FROM alerts LIMIT 2")?;
        assert_eq!(limited.as_array().map(Vec::len), Some(2));
        Ok(())
    }
}

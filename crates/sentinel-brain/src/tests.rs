use std::time::UNIX_EPOCH;

use sentinel_core::{SecurityEvent, ThreatSeverity};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::*;

fn alert() -> Alert {
    Alert {
        id: "test-alert".into(),
        timestamp: UNIX_EPOCH,
        severity: ThreatSeverity::Critical,
        title: "Canary touched".into(),
        event: SecurityEvent::CanaryTriggered {
            locker_pid: None,
            process: None,
            path: "~/canary/.env.production.1f4b".into(),
        },
        action_taken: Some("audit_only".into()),
        memory_scan: None,
    }
}

fn config(listener: &TcpListener) -> Result<BrainConfig> {
    Ok(BrainConfig {
        base_url: format!("http://{}/v1/", listener.local_addr()?),
        api_key: "mock-only-key".into(),
        ..BrainConfig::default()
    })
}

#[tokio::test]
async fn parses_plain_and_fenced_reports_from_chat_completions() -> Result<()> {
    let report = json!({
        "risk_score": 85,
        "attack_pattern": "Credential discovery",
        "plain_english_summary": "A decoy file was opened.",
        "recommended_action": "Review local process history.",
    });

    for content in [report.to_string(), format!("```json\r\n{report}\r\n```")] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let analyzer = ForensicAnalyzer::with_timeout(config(&listener)?, Duration::from_secs(3))?;
        let server = tokio::spawn(serve_completion(listener, content));

        let actual = analyzer.analyze(&alert()).await;
        let server_result = timeout(Duration::from_secs(4), server)
            .await
            .context("mock server did not finish")?
            .context("mock server task failed")?;
        let request = server_result?;
        let evidence = request["messages"][1]["content"]
            .as_str()
            .context("missing evidence")?;
        let submitted: Alert = serde_json::from_str(evidence)?;
        assert_eq!(submitted.id, "test-alert");

        assert_eq!(serde_json::to_value(actual?)?, report);
    }
    Ok(())
}

async fn serve_completion(listener: TcpListener, content: String) -> Result<serde_json::Value> {
    serve_next_completion(&listener, content).await
}

async fn serve_next_completion(
    listener: &TcpListener,
    content: String,
) -> Result<serde_json::Value> {
    let (stream, _) = listener.accept().await?;
    let mut stream = BufReader::new(stream);
    let mut request = String::new();
    stream.read_line(&mut request).await?;
    assert_eq!(request.trim_end(), "POST /v1/chat/completions HTTP/1.1");

    let mut length = None;
    let mut authorization = None;
    loop {
        let mut header = String::new();
        ensure!(
            stream.read_line(&mut header).await? != 0,
            "truncated request"
        );
        if header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse()?);
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_owned());
            }
        }
    }
    assert_eq!(authorization.as_deref(), Some("Bearer mock-only-key"));
    let mut body = vec![0; length.context("missing content length")?];
    stream.read_exact(&mut body).await?;
    let request: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(request["model"], BrainConfig::default().model);
    assert_eq!(request["messages"][0]["role"], "system");
    let body = json!({"choices": [{"message": {"content": content}}]}).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    stream.get_mut().write_all(response.as_bytes()).await?;
    Ok(request)
}

#[tokio::test]
async fn chat_sends_sanitized_context_and_warm_up_uses_one_token() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let analyzer = ForensicAnalyzer::with_timeout(config(&listener)?, Duration::from_secs(3))?;
    let mut evidence = alert();
    evidence.title = "Canary touched with API_TOKEN=private-test-token".into();
    let answer = "A canary file was touched. The daemon is in audit-only mode.";
    let fenced = format!("```text\n{answer}\n```");
    let server = tokio::spawn(async move {
        let plan = json!({"sql": "SELECT id, title, timestamp FROM alerts"}).to_string();
        let planning_request = serve_next_completion(&listener, plan).await?;
        assert!(planning_request["messages"][0]["content"]
            .as_str()
            .is_some_and(|prompt| prompt.contains("event_json")));
        serve_next_completion(&listener, fenced).await
    });
    let dir = tempfile::tempdir()?;
    let store = std::sync::Arc::new(sentinel_store::AlertStore::open(
        dir.path().join("chat.db"),
    )?);
    store.insert_alert(&evidence)?;
    let reply = analyzer
        .chat_with_context("What happened?", &[evidence], "audit_only", store, None)
        .await?;
    let request = timeout(Duration::from_secs(4), server).await???;
    let content = request["messages"][1]["content"]
        .as_str()
        .context("missing chat context")?;
    let context: serde_json::Value = serde_json::from_str(content)?;
    assert!(!content.contains("private-test-token"));
    assert_eq!(context["daemon_mode"], "audit_only");
    assert_eq!(context["question"], "What happened?");
    assert_eq!(context["recent_alerts"][0]["id"], "test-alert");
    assert_eq!(context["hunt_rows"][0]["id"], "test-alert");
    assert_eq!(context["hunt_status"], "completed");
    assert_eq!(reply.matched_rows, 1);
    assert_eq!(
        reply.executed_sql.as_deref(),
        Some("SELECT * FROM (\nSELECT id, title, timestamp FROM alerts\n) LIMIT 50")
    );
    assert_eq!(
        reply.answer,
        format!("Sentinel is in Audit Only mode. {answer}")
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let analyzer = ForensicAnalyzer::with_timeout(config(&listener)?, Duration::from_secs(3))?;
    let server = tokio::spawn(serve_completion(listener, "OK".into()));
    analyzer.warm_up().await?;
    let request = timeout(Duration::from_secs(4), server).await???;
    assert_eq!(request["max_tokens"], 1);
    assert!(!request.to_string().contains("recent_alerts"));
    Ok(())
}

#[tokio::test]
async fn stalled_server_returns_a_timeout_error() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let analyzer = ForensicAnalyzer::new(BrainConfig {
        timeout: Duration::from_millis(200),
        ..config(&listener)?
    })?;
    let server = tokio::spawn(async move {
        let _connection = listener.accept().await?;
        std::future::pending::<Result<()>>().await
    });

    let result = timeout(Duration::from_secs(3), analyzer.analyze(&alert())).await;
    server.abort();
    let error = result?.expect_err("stalled server should time out");
    assert!(error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(reqwest::Error::is_timeout));
    Ok(())
}

#[tokio::test]
async fn offline_server_returns_a_network_error() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let analyzer = ForensicAnalyzer::with_timeout(config(&listener)?, Duration::from_secs(2))?;
    drop(listener);

    let error = analyzer
        .analyze(&alert())
        .await
        .expect_err("server should be offline");
    assert!(
        error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|cause| cause.is_connect() || cause.is_timeout()),
        "unexpected offline error: {error:#}"
    );
    Ok(())
}

#[test]
fn rejects_out_of_range_risk_score() {
    let report = json!({
        "risk_score": 101,
        "attack_pattern": "Credential discovery",
        "plain_english_summary": "A decoy file was opened.",
        "recommended_action": "Review local process history.",
    });
    assert!(parse_report(&report.to_string()).is_err());
}

#[tokio::test]
async fn artifact_advice_uses_findings_without_sending_the_target() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let analyzer = ForensicAnalyzer::with_timeout(config(&listener)?, Duration::from_secs(3))?;
    let server = tokio::spawn(serve_completion(
        listener,
        "```text\nVerify the sender before proceeding. The destination looks deceptive.\n```"
            .into(),
    ));
    let mut report = sentinel_core::inspect_url("https://private-token@127.0.0.1/document");
    report.reverse_engineering = Some(sentinel_core::ReverseEngineeringReport {
        binary_format: "PE".into(),
        architecture: "x86-64".into(),
        entry_point: 4096,
        sections: vec!["fixture-private-section".into()],
        suspicious_imports: vec!["VirtualAllocEx".into()],
        detected_capabilities: vec![sentinel_core::BinaryCapability::ProcessInjection],
        extracted_iocs: vec!["https://private-indicator.example/path".into()],
    });
    let summary = analyzer.summarize_artifact(&report).await?;
    let request = timeout(Duration::from_secs(4), server).await???;
    let evidence = request["messages"][1]["content"]
        .as_str()
        .context("missing inspection evidence")?;
    let details: serde_json::Value = serde_json::from_str(evidence)?;
    assert_eq!(details["verdict"], "dangerous");
    assert_eq!(details["findings"].as_array().map(Vec::len), Some(2));
    assert!(!evidence.contains("private-token"));
    assert!(!evidence.contains("127.0.0.1"));
    assert_eq!(
        details["reverse_engineering"]["detected_capabilities"][0],
        "process_injection"
    );
    assert_eq!(details["reverse_engineering"]["ioc_count"], 1);
    assert!(!evidence.contains("fixture-private-section"));
    assert!(!evidence.contains("private-indicator.example"));
    assert_eq!(
        summary,
        "Verify the sender before proceeding. The destination looks deceptive."
    );
    Ok(())
}

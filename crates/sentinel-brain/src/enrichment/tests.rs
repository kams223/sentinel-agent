use super::*;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

async fn mock(
    expected: &'static str,
    header: Option<&'static str>,
    body: &'static str,
) -> Result<(Url, task::JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = Url::parse(&format!("http://{}/", listener.local_addr()?))?;
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await?;
        assert!(line.starts_with(expected), "unexpected request: {line}");
        let mut headers = String::new();
        loop {
            line.clear();
            if socket.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
            headers.push_str(&line.to_ascii_lowercase());
        }
        if let Some(header) = header {
            assert!(headers.contains(header));
        } else {
            assert!(!headers.contains("x-otx-api-key"));
        }
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        socket.get_mut().write_all(response.as_bytes()).await?;
        Ok(())
    });
    Ok((base, task))
}

#[tokio::test]
async fn parses_provider_reputation_and_uses_sqlite_cache_after_servers_close() -> Result<()> {
    let (vt, vt_task) = mock(
        "GET /ip_addresses/8.8.8.8 ", Some("x-apikey: vt-fixture"),
        r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":42,"harmless":20,"undetected":10},"tags":["botnet"]}}}"#,
    ).await?;
    let (abuse, abuse_task) = mock(
        "GET /check?ipAddress=8.8.8.8&maxAgeInDays=90 ",
        Some("key: abuse-fixture"),
        r#"{"data":{"abuseConfidenceScore":90,"totalReports":5}}"#,
    )
    .await?;
    let (otx, otx_task) = mock(
        "GET /IPv4/8.8.8.8/general ",
        None,
        r#"{"pulse_info":{"count":1,"pulses":[{"tags":["fixture-pulse"]}]}}"#,
    )
    .await?;
    let mut enricher = ThreatEnricher::new(EnrichmentConfig {
        vt_api_key: Some("vt-fixture".into()),
        abuseipdb_key: Some("abuse-fixture".into()),
        ..Default::default()
    })?;
    enricher.vt = vt;
    enricher.abuse = abuse;
    enricher.otx = otx;
    let store = Arc::new(AlertStore::open(":memory:")?);
    let first = enricher
        .enrich_cached(&store, None, "8.8.8.8", IocType::Ipv4)
        .await?;
    for task in [vt_task, abuse_task, otx_task] {
        time::timeout(Duration::from_secs(3), task).await???;
    }
    assert_eq!((first.malicious_votes, first.total_engines), (42, 72));
    assert_eq!(first.sources_queried, [LOCAL, VT, ABUSE, OTX]);
    assert!(first.tags.contains(&"botnet".to_owned()));
    assert!(first.tags.contains(&"AbuseIPDB confidence: 90%".to_owned()));
    assert!(first.tags.contains(&"fixture-pulse".to_owned()));

    // Each listener served one request and is closed. A cache miss could not return this report.
    let cached = enricher
        .enrich_cached(&store, None, " 8.8.8.8 ", IocType::Ipv4)
        .await?;
    assert_eq!(serde_json::to_value(cached)?, serde_json::to_value(first)?);
    Ok(())
}

#[tokio::test]
async fn no_keys_use_local_intelligence_and_validate_indicators() -> Result<()> {
    let enricher = ThreatEnricher::new(EnrichmentConfig::default())?;
    let result = enricher
        .enrich("PHISHING.SENTINEL-TEST.INVALID.", IocType::Domain)
        .await?;
    assert_eq!(result.sources_queried, [LOCAL]);
    assert!(result
        .reputation_label
        .contains("Matched local threat intelligence"));
    assert!(result.reputation_label.contains("OTX_API_KEY"));
    assert!(enricher
        .enrich("https://user@example.com/path", IocType::Domain)
        .await
        .is_err());
    assert!(enricher.enrich("::1", IocType::Ipv4).await.is_err());
    Ok(())
}

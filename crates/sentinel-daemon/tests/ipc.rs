use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use sentinel_core::{Alert, ProcessController, SecurityEvent, ThreatSeverity, TriageReport};
use sentinel_daemon::ipc::{IpcServer, ManagedProcesses};
use sentinel_store::AlertStore;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_util::codec::{Framed, LinesCodec};

type Calls = Arc<Mutex<Vec<(&'static str, u32)>>>;

struct TestController(Calls);

impl ProcessController for TestController {
    fn suspend_process(&self, pid: u32) -> Result<()> {
        self.0.lock().unwrap().push(("suspend", pid));
        Ok(())
    }

    fn resume_process(&self, pid: u32) -> Result<()> {
        self.0.lock().unwrap().push(("resume", pid));
        Ok(())
    }

    fn kill_process(&self, pid: u32) -> Result<()> {
        self.0.lock().unwrap().push(("kill", pid));
        Ok(())
    }
}

#[tokio::test]
async fn local_client_queries_alerts_and_controls_only_managed_pids() -> Result<()> {
    let directory = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(unix)]
    let socket_path = directory.path().join("test.sock");
    #[cfg(unix)]
    let endpoint = socket_path
        .to_str()
        .context("test socket path must be UTF-8")?;
    #[cfg(windows)]
    let name = format!(r"\\.\pipe\sentinel-test-{}", uuid::Uuid::new_v4());
    #[cfg(windows)]
    let endpoint = name.as_str();

    let db_path = directory.path().join("sentinel.db");
    let store = tokio::task::spawn_blocking(move || -> Result<AlertStore> {
        let store = AlertStore::open(db_path)?;
        store.insert_alert(&Alert {
            id: "alert-1".into(),
            timestamp: UNIX_EPOCH,
            severity: ThreatSeverity::Critical,
            title: "Canary triggered".into(),
            event: SecurityEvent::CanaryTriggered {
                locker_pid: None,
                process: None,
                path: ".env.production.1f4b".into(),
            },
            action_taken: None,
            memory_scan: None,
        })?;
        store.save_triage_report(
            "alert-1",
            &TriageReport {
                risk_score: 80,
                attack_pattern: "Credential discovery".into(),
                plain_english_summary: "A decoy was touched.".into(),
                recommended_action: "Review process history.".into(),
            },
        )?;
        Ok(store)
    })
    .await??;

    let calls = Calls::default();
    let processes = Arc::new(ManagedProcesses::new(Box::new(TestController(Arc::clone(
        &calls,
    )))));
    let (pid, kill_pid) = match std::process::id() {
        1234 | 1235 => (1236, 1237),
        _ => (1234, 1235),
    };
    processes.suspend(pid)?;
    processes.suspend(pid)?;
    processes.suspend(kill_pid)?;
    let audit_only = Arc::new(AtomicBool::new(true));
    let server = IpcServer::bind(
        endpoint,
        sentinel_daemon::ipc::IpcServices {
            store: Arc::new(store),
            processes,
            audit_only: Arc::clone(&audit_only),
            analyzer: None,
            network: Arc::new(sentinel_core::AuditNetworkController),
            posture: Arc::new(sentinel_daemon::posture::PostureMonitor::default()),
            telemetry: tokio::sync::watch::channel(sentinel_core::KernelTelemetryStatus {
                backend_name: "User-Space Poll".into(),
                is_kernel_mode: false,
                fallback_reason: Some("fixture access denied".into()),
            })
            .1,
        },
    )
    .await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&socket_path)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(directory.path())?.permissions().mode() & 0o777,
            0o700
        );
    }
    let server = tokio::spawn(server.run());
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(endpoint).await?;
    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(endpoint)?;
    let mut client = Framed::new(stream, LinesCodec::new());

    let block = exchange(&mut client, json!({"cmd":"block_ip","ip":"198.51.100.10"})).await?;
    assert_eq!(block["type"], "network_status");
    assert_eq!(block["dry_run"], true);
    assert_eq!(block["blocked_ips"], json!([]));
    let quarantine = exchange(&mut client, json!({"cmd":"set_quarantine","enabled":true})).await?;
    assert_eq!(quarantine["dry_run"], true);
    assert_eq!(quarantine["quarantine"], "off");

    let posture = exchange(&mut client, json!({"cmd":"get_posture_report"})).await?;
    assert_eq!(posture["type"], "posture_report");
    assert_eq!(posture["checks"][0]["passed"], false);

    let coverage = exchange(&mut client, json!({"cmd":"get_mitre_coverage"})).await?;
    assert_eq!(coverage["type"], "mitre_coverage");
    let tactics = coverage["tactics"].as_array().context("missing tactics")?;
    assert_eq!(tactics.len(), 9);
    assert!(tactics.iter().any(|tactic| {
        tactic["tactic"] == "Credential Access" && tactic["historical_hits"] == 1
    }));

    let initial = exchange(&mut client, json!({"cmd":"ping"})).await?;
    assert_eq!(initial["mode"], "audit_only");
    let license = exchange(&mut client, json!({"cmd":"get_license_status"})).await?;
    assert_eq!(license["type"], "license_status");
    assert_eq!(license["tier"], initial["license"]["tier"]);
    let invalid = exchange(
        &mut client,
        json!({"cmd":"activate_license","key":"invalid"}),
    )
    .await?;
    assert_eq!(invalid["type"], "error");
    let pong = exchange(&mut client, json!({"cmd":"set_mode","audit_only":false})).await?;
    assert!(!audit_only.load(Ordering::SeqCst));
    assert_eq!(
        pong,
        json!({
            "type": "pong",
            "status": "running",
            "mode": "active_defense",
            "license": initial["license"],
            "telemetry": {
                "backend_name": "User-Space Poll",
                "is_kernel_mode": false,
                "fallback_reason": "fixture access denied"
            },
            "stats": {
                "total_alerts": 1,
                "suspended_pids": [pid, kill_pid],
                "resumed_processes": 0,
                "terminated_processes": 0,
            }
        })
    );

    let recent = exchange(&mut client, json!({"cmd":"get_recent_alerts","limit":20})).await?;
    let chat = exchange(
        &mut client,
        json!({"cmd":"ask_sentinel","question":"What just triggered?"}),
    )
    .await?;
    assert_eq!(
        chat,
        json!({"type":"error","message":"Ask Sentinel is disabled"})
    );
    assert_eq!(recent["type"], "recent_alerts");
    assert_eq!(recent["alerts"][0]["alert"]["id"], "alert-1");
    assert_eq!(recent["alerts"][0]["triage_report"]["risk_score"], 80);

    let unmanaged = exchange(&mut client, json!({"cmd":"kill_pid","pid":0})).await?;
    assert_eq!(unmanaged["type"], "error");
    let audit = exchange(&mut client, json!({"cmd":"set_mode","audit_only":true})).await?;
    assert_eq!(audit["mode"], "audit_only");
    assert!(audit_only.load(Ordering::SeqCst));
    let scan = exchange(&mut client, json!({"cmd":"scan_process_memory","pid":pid})).await?;
    assert_eq!(scan["type"], "memory_scan_result");
    assert_eq!(scan["pid"], pid);
    let unmanaged_scan =
        exchange(&mut client, json!({"cmd":"scan_process_memory","pid":0})).await?;
    assert_eq!(unmanaged_scan["type"], "error");

    let resumed = exchange(&mut client, json!({"cmd":"resume_pid","pid":pid})).await?;
    assert_eq!(resumed, json!({"type":"process_resumed","pid":pid}));
    let killed = exchange(&mut client, json!({"cmd":"kill_pid","pid":kill_pid})).await?;
    assert_eq!(killed, json!({"type":"process_killed","pid":kill_pid}));
    let after_actions = exchange(&mut client, json!({"cmd":"ping"})).await?;
    assert_eq!(
        after_actions["stats"],
        json!({
            "total_alerts": 1,
            "suspended_pids": [],
            "resumed_processes": 1,
            "terminated_processes": 1,
        })
    );
    assert_eq!(
        *calls.lock().unwrap(),
        [
            ("suspend", pid),
            ("suspend", kill_pid),
            ("resume", pid),
            ("kill", kill_pid)
        ]
    );

    let inspection = exchange(
        &mut client,
        json!({"cmd":"inspect_target","target":"https://example.com:secret@127.0.0.1","is_file":false}),
    ).await?;
    assert_eq!(inspection["type"], "artifact_report_result");
    assert_eq!(inspection["verdict"], "dangerous");
    assert!(inspection["ai_summary"].is_null());
    let recent = exchange(&mut client, json!({"cmd":"get_recent_alerts","limit":20})).await?;
    let artifact = &recent["alerts"][0]["alert"]["event"]["ArtifactInspected"]["report"];
    assert_eq!(artifact["target"], "[REDACTED]");
    assert_eq!(artifact["verdict"], "dangerous");

    let fixture = directory.path().join("report.pdf.exe");
    std::fs::write(&fixture, b"MZ\0\0")?;
    let file_report = exchange(
        &mut client,
        json!({"cmd":"inspect_target","target":fixture,"is_file":true}),
    )
    .await?;
    assert_eq!(file_report["verdict"], "dangerous");
    assert_eq!(file_report["artifact_type"], "file");
    assert_eq!(file_report["sha256"].as_str().map(str::len), Some(64));

    // An ELF header is enough to verify the new metadata crosses the local IPC boundary.
    let mut elf = [0_u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16] = 2;
    elf[18] = 62;
    elf[20] = 1;
    elf[52] = 64;
    let fixture = directory.path().join("header.elf");
    std::fs::write(&fixture, elf)?;
    let binary_report = exchange(
        &mut client,
        json!({"cmd":"inspect_target","target":fixture,"is_file":true}),
    )
    .await?;
    assert_eq!(binary_report["reverse_engineering"]["binary_format"], "ELF");
    assert_eq!(
        binary_report["reverse_engineering"]["architecture"],
        "x86-64"
    );
    assert_eq!(
        binary_report["reverse_engineering"]["detected_capabilities"],
        json!([])
    );

    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    #[cfg(unix)]
    assert!(!socket_path.exists());
    Ok(())
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Framed<S, LinesCodec>,
    request: Value,
) -> Result<Value> {
    timeout(Duration::from_secs(5), async {
        client.send(request.to_string()).await?;
        let line = client.next().await.context("IPC connection closed")??;
        Ok(serde_json::from_str(&line)?)
    })
    .await?
}

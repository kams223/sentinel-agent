use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use sentinel_core::{SecurityEvent, TelemetryProvider};
use sentinel_telemetry::ProcessTelemetryMonitor;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::time::timeout;

#[tokio::test(flavor = "current_thread")]
async fn live_recon_burst_reaches_telemetry_stream() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let executable = std::env::current_exe()?;
    let fixture = directory
        .path()
        .join(format!("whoami{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(&executable, &fixture)?;

    let (tx, mut rx) = mpsc::channel(128);
    let monitor = ProcessTelemetryMonitor {
        verbose_spawns: true,
        ..ProcessTelemetryMonitor::default()
    };
    let monitor_task = tokio::spawn(async move { monitor.start_stream(tx).await });

    // Observe a probe first so the burst is launched after the initial baseline.
    timeout(Duration::from_secs(10), async {
        loop {
            let mut probe = spawn_fixture(&executable)?;
            let pid = probe.id();
            let observed = timeout(Duration::from_millis(750), async {
                while let Some(event) = rx.recv().await {
                    if matches!(event, SecurityEvent::ProcessSpawned { process } if Some(process.pid) == pid) {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                anyhow::bail!("process telemetry channel closed")
            })
            .await;
            probe.kill().await?;
            if let Ok(result) = observed {
                return result;
            }
        }
    })
    .await
    .context("monitor did not observe its readiness probe")??;

    let mut launches = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let fixture = fixture.clone();
        launches.spawn_blocking(move || spawn_fixture(&fixture));
    }
    let mut children = Vec::new();
    while let Some(launch) = launches.join_next().await {
        children.push(launch??);
    }
    let burst = timeout(Duration::from_secs(5), async {
        while let Some(event) = rx.recv().await {
            if let SecurityEvent::RapidEnumerationBurst {
                process,
                entry_count,
            } = event
            {
                if process.ppid == Some(std::process::id()) {
                    return Ok::<_, anyhow::Error>((process, entry_count));
                }
            }
        }
        anyhow::bail!("process telemetry channel closed")
    })
    .await
    .context("live process monitor did not report a recon burst")??;
    assert!(children.iter().any(|child| child.id() == Some(burst.0.pid)));
    assert_eq!(burst.1, 4);
    for mut child in children {
        child.kill().await?;
    }
    drop(rx);
    timeout(Duration::from_secs(5), monitor_task).await???;
    Ok(())
}

fn spawn_fixture(executable: &Path) -> Result<Child> {
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", "hold_snapshot_process"])
        .kill_on_drop(true)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    Ok(command.spawn()?)
}

#[test]
#[ignore = "launched as a child by the live telemetry test"]
fn hold_snapshot_process() -> Result<()> {
    #[cfg(windows)]
    let whoami =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").context("missing SystemRoot")?)
            .join("System32")
            .join("whoami.exe");
    #[cfg(unix)]
    let whoami = Path::new("/usr/bin/whoami");
    let result = std::process::Command::new(whoami).output()?;
    ensure!(result.status.success(), "whoami fixture command failed");
    // Keep the named fixture visible to a polling monitor after whoami exits.
    std::thread::sleep(Duration::from_secs(15));
    Ok(())
}

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

mod service;
use sentinel_brain::{BrainConfig, ForensicAnalyzer};
use sentinel_canary::CanaryManager;
use sentinel_core::{evaluate_event, Alert, SecurityEvent, TelemetryProvider, ThreatSeverity};
use sentinel_daemon::ipc::{default_endpoint, IpcServer, ManagedProcesses, ManagedSuspension};
use sentinel_daemon::posture::PostureMonitor;
use sentinel_store::{sanitize_alert, AlertStore};
use sentinel_telemetry::{
    ClipboardGuardMonitor, DownloadsGuardMonitor, EventDrivenProcessMonitor,
    NetworkTelemetryMonitor, PersistenceGuardMonitor, ProcessTelemetryMonitor,
    DEFAULT_POLL_INTERVAL,
};
use serde::Serialize;
use tokio::{signal, sync::mpsc, task};
use uuid::Uuid;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sentinel_core::{NetworkController, ProcessController};

#[cfg(target_os = "linux")]
pub fn create_process_controller() -> Box<dyn ProcessController> {
    Box::new(sentinel_os_linux::UnixProcessController)
}

#[cfg(target_os = "macos")]
pub fn create_process_controller() -> Box<dyn ProcessController> {
    Box::new(sentinel_os_macos::UnixProcessController)
}

#[cfg(target_os = "windows")]
pub fn create_process_controller() -> Box<dyn ProcessController> {
    Box::new(sentinel_os_windows::WindowsProcessController)
}

fn create_network_controller() -> Arc<dyn NetworkController> {
    #[cfg(target_os = "windows")]
    return Arc::new(sentinel_os_windows::WindowsNetworkController);
    #[cfg(target_os = "linux")]
    return Arc::new(sentinel_os_linux::LinuxNetworkController);
    #[cfg(target_os = "macos")]
    return Arc::new(sentinel_os_macos::MacosNetworkController);
}

#[derive(Parser)]
#[command(about = "Watch Sentinel's local canary files and record security alerts")]
struct Args {
    /// Disable prompt-injection detection for clipboard text.
    #[arg(long)]
    disable_clipboard_guard: bool,

    /// Record alerts without suspending processes (default).
    #[arg(long, conflicts_with = "active_defense")]
    audit_only: bool,

    /// Suspend attributed processes for high or critical alerts.
    #[arg(long)]
    active_defense: bool,

    /// Place first-run decoys only in this sandbox instead of user directories.
    #[arg(long)]
    canary_dir: Option<PathBuf>,

    #[arg(long, default_value = "sentinel.db")]
    db_path: PathBuf,

    /// Watch write velocity in existing Desktop and Documents directories.
    #[arg(long)]
    protect_user_dirs: bool,

    /// Watch this directory instead of the daemon account's Downloads directory.
    #[arg(long)]
    downloads_dir: Option<PathBuf>,

    /// Disable automatic static inspection of completed downloads.
    #[arg(long)]
    disable_downloads_guard: bool,

    /// Interval between fallback process snapshots in milliseconds.
    #[arg(long, default_value_t = DEFAULT_POLL_INTERVAL.as_millis() as u64, value_parser = clap::value_parser!(u64).range(1..))]
    process_poll_ms: u64,

    #[command(subcommand)]
    command: Option<ServiceCommand>,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Verify and save an offline Pro or Enterprise license.
    ActivateLicense { key: String },
    /// Show the effective tier and machine ID.
    LicenseStatus,
    /// List recorded decoys as newline-delimited JSON.
    ListDecoys,
    /// Acknowledge a missing decoy and recreate it at the recorded path.
    RestoreDecoy { id: String },
    /// Register and start the native background service.
    InstallService,
    /// Stop and unregister the native background service.
    UninstallService,
    /// Show the native service manager's status.
    ServiceStatus,
    #[cfg(windows)]
    #[command(hide = true)]
    RunService,
}

fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Some(ServiceCommand::ActivateLicense { key }) => {
            print_license_status(&sentinel_daemon::license::LocalLicense::load().activate(&key)?)
        }
        Some(ServiceCommand::LicenseStatus) => {
            print_license_status(&sentinel_daemon::license::LocalLicense::load().status())
        }
        Some(ServiceCommand::ListDecoys) => {
            for entry in open_alert_store(&args.db_path)?.canary_manifest()? {
                print_json_line(&entry)?;
            }
            Ok(())
        }
        Some(ServiceCommand::RestoreDecoy { id }) => runtime()?.block_on(async move {
            let entries =
                task::spawn_blocking(move || open_alert_store(&args.db_path)?.canary_manifest())
                    .await??;
            let entry = entries
                .iter()
                .find(|entry| entry.id == id)
                .context("unknown decoy ID")?;
            CanaryManager::create_missing(entry).await
        }),
        Some(ServiceCommand::InstallService) => service::install(),
        Some(ServiceCommand::UninstallService) => service::uninstall(),
        Some(ServiceCommand::ServiceStatus) => service::status(),
        #[cfg(windows)]
        Some(ServiceCommand::RunService) => sentinel_os_windows::service::dispatch(|stop| {
            runtime()?.block_on(run_daemon(Args::try_parse()?, async move {
                stop.await.context("service shutdown channel closed")
            }))
        }),
        None => runtime()?.block_on(run_daemon(args, foreground_shutdown())),
    }
}

fn print_license_status(status: &sentinel_core::license::LicenseStatus) -> Result<()> {
    use time::format_description::well_known::Rfc3339;
    let expiration = match status.exp {
        Some(exp) => {
            time::OffsetDateTime::from_unix_timestamp(i64::try_from(exp)?)?.format(&Rfc3339)?
        }
        None if status.sub.is_some() => "Perpetual".into(),
        None => "—".into(),
    };
    println!("Tier: {:?}", status.tier);
    println!("Subscriber: {}", status.sub.as_deref().unwrap_or("—"));
    println!(
        "Seats: {}",
        status
            .seats
            .map_or_else(|| "—".into(), |seats| seats.to_string())
    );
    println!("Expiration: {expiration}");
    println!(
        "Machine ID: {}",
        status.machine_id.as_deref().unwrap_or("Unavailable")
    );
    Ok(())
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

async fn foreground_shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())
            .context("could not listen for SIGTERM")?;
        tokio::select! {
            result = signal::ctrl_c() => result.context("could not listen for Ctrl+C"),
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(windows)]
    signal::ctrl_c()
        .await
        .context("could not listen for Ctrl+C")
}

async fn run_daemon(
    args: Args,
    shutdown: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    refresh_threat_intel().await;
    if let Err(error) = sentinel_daemon::custom_rules::reload(true).await {
        eprintln!("warning: could not load custom analyst rules: {error:#}");
    }
    let audit_only = Arc::new(AtomicBool::new(args.audit_only || !args.active_defense));
    let analyzer = match BrainConfig::from_env() {
        Ok(config) if config.enabled => match ForensicAnalyzer::new(config) {
            Ok(analyzer) => Some(Arc::new(analyzer)),
            Err(error) => {
                eprintln!("warning: AI triage unavailable: {error:#}");
                None
            }
        },
        Ok(_) => None,
        Err(error) => {
            eprintln!("warning: AI triage unavailable: {error:#}");
            None
        }
    };
    let store = Arc::new(task::spawn_blocking(move || open_alert_store(&args.db_path)).await??);
    let processes = Arc::new(ManagedProcesses::new(create_process_controller()));
    let posture = Arc::new(PostureMonitor::default());
    let (telemetry_status, telemetry) = tokio::sync::watch::channel(Default::default());
    let ipc = IpcServer::bind(
        &default_endpoint()?,
        sentinel_daemon::ipc::IpcServices {
            store: Arc::clone(&store),
            processes: Arc::clone(&processes),
            audit_only: Arc::clone(&audit_only),
            analyzer: analyzer.clone(),
            network: create_network_controller(),
            posture: Arc::clone(&posture),
            telemetry,
        },
    )
    .await
    .context("could not bind local IPC endpoint")?;
    let canaries = load_canaries(Arc::clone(&store), args.canary_dir).await?;
    let (tx, rx) = mpsc::channel(128);
    let velocity_roots = if args.protect_user_dirs {
        user_velocity_roots().await
    } else {
        Vec::new()
    };
    let _watcher = canaries.watch_with_velocity(&velocity_roots, tx.clone())?;
    posture.set_canary_paths(canaries.hashes().keys().cloned().collect());
    posture
        .file_velocity
        .store(!velocity_roots.is_empty(), Ordering::Relaxed);
    let polling_monitor = ProcessTelemetryMonitor {
        poll_interval: Duration::from_millis(args.process_poll_ms),
        ..ProcessTelemetryMonitor::default()
    };
    let monitor = EventDrivenProcessMonitor::new(polling_monitor, telemetry_status);
    let network_monitor = NetworkTelemetryMonitor;
    let clipboard_guard = ClipboardGuardMonitor;
    let downloads_guard = DownloadsGuardMonitor {
        directory: args.downloads_dir,
    };
    let persistence_guard = PersistenceGuardMonitor;
    let downloads_tx = tx.clone();
    let persistence_tx = tx.clone();
    let process_tx = tx.clone();
    let network_tx = tx.clone();
    if let Some(analyzer) = &analyzer {
        let analyzer = Arc::clone(analyzer);
        tokio::spawn(async move {
            if let Err(error) = analyzer.warm_up().await {
                eprintln!("warning: AI model warm-up failed: {error:#}");
            }
        });
    }
    tokio::select! {
        result = shutdown => result,
        _ = maintain_threat_intel() => Ok(()),
        _ = sentinel_daemon::custom_rules::watch() => Ok(()),
        _ = posture.monitor_os() => Ok(()),
        result = ipc.run() => result.context("local IPC server failed"),
        result = monitor.start_stream(process_tx) => result.context("process telemetry monitor failed"),
        result = network_monitor.start_stream(network_tx) => result.context("network telemetry monitor failed"),
        result = persistence_guard.start_stream(persistence_tx) => result.context("startup persistence guard failed"),
        _ = run_downloads_guard(downloads_guard, downloads_tx, &posture.downloads_guard), if !args.disable_downloads_guard => Ok(()),
        result = clipboard_guard.start_with_health(tx, &posture.clipboard_guard), if !args.disable_clipboard_guard => result.context("clipboard guard failed"),
        result = run_telemetry(rx, store, analyzer, processes, audit_only) => result,
    }
}

async fn refresh_threat_intel() {
    match task::spawn_blocking(sentinel_store::load_local_threat_intel).await {
        Ok(Ok(matcher)) => sentinel_core::install_local_threat_intel(matcher),
        Ok(Err(error)) => eprintln!("warning: local threat intelligence cache retained: {error:#}"),
        Err(error) => eprintln!("warning: local threat intelligence task failed: {error}"),
    }
}

async fn maintain_threat_intel() {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        refresh_threat_intel().await;
    }
}

async fn run_downloads_guard(
    monitor: DownloadsGuardMonitor,
    tx: mpsc::Sender<SecurityEvent>,
    active: &AtomicBool,
) {
    if let Err(error) = monitor.start_with_health(tx, active).await {
        eprintln!("warning: Downloads guard unavailable: {error:#}");
    }
    // Optional Downloads coverage must not interrupt the other monitors.
    std::future::pending::<()>().await;
}

fn open_alert_store(path: &std::path::Path) -> Result<AlertStore> {
    #[cfg(target_os = "linux")]
    sentinel_os_linux::restrict_database_file(path)?;
    #[cfg(target_os = "macos")]
    sentinel_os_macos::restrict_database_file(path)?;
    AlertStore::open(path)
}

async fn load_canaries(store: Arc<AlertStore>, sandbox: Option<PathBuf>) -> Result<CanaryManager> {
    let database = Arc::clone(&store);
    let mut entries = task::spawn_blocking(move || database.canary_manifest()).await??;
    if entries.is_empty() {
        let roots = if let Some(path) = sandbox {
            tokio::fs::create_dir_all(&path).await?;
            std::array::from_fn(|_| path.clone())
        } else {
            let home = dirs::home_dir().context("no home directory for decoy deployment")?;
            let documents = existing_directory(dirs::document_dir(), &home).await;
            let desktop = existing_directory(dirs::desktop_dir(), &documents).await;
            let aws = existing_directory(Some(home.join(".aws")), &documents).await;
            let ssh = existing_directory(Some(home.join(".ssh")), &documents).await;
            [aws, ssh, documents.clone(), desktop, documents]
        };
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let planned = CanaryManager::plan(&roots, i64::try_from(now)?).await?;
        let database = Arc::clone(&store);
        let (seeded, planned) = task::spawn_blocking(move || {
            let seeded = database.seed_canary_manifest(&planned)?;
            anyhow::Ok((seeded, planned))
        })
        .await??;
        if seeded {
            for entry in &planned {
                if let Err(error) = CanaryManager::create_missing(entry).await {
                    eprintln!(
                        "warning: decoy {} requires acknowledgment and restoration: {error:#}",
                        entry.id
                    );
                }
            }
            entries = planned;
        } else {
            entries = task::spawn_blocking(move || store.canary_manifest()).await??;
        }
    }
    Ok(CanaryManager::from_manifest(&entries))
}

async fn existing_directory(path: Option<PathBuf>, fallback: &std::path::Path) -> PathBuf {
    if let Some(path) = path {
        if tokio::fs::symlink_metadata(&path)
            .await
            .is_ok_and(|metadata| metadata.is_dir())
        {
            return path;
        }
    }
    fallback.to_path_buf()
}

async fn user_velocity_roots() -> Vec<PathBuf> {
    let home = dirs::home_dir().and_then(|home| home.canonicalize().ok());
    let mut roots = Vec::new();
    for path in [dirs::desktop_dir(), dirs::document_dir()]
        .into_iter()
        .flatten()
    {
        if let Ok(path) = tokio::fs::canonicalize(path).await {
            if path.parent().is_some()
                && home.as_ref() != Some(&path)
                && path.is_dir()
                && !roots.contains(&path)
            {
                roots.push(path);
            }
        }
    }
    roots
}

async fn run_telemetry(
    mut rx: mpsc::Receiver<SecurityEvent>,
    store: Arc<AlertStore>,
    analyzer: Option<Arc<ForensicAnalyzer>>,
    processes: Arc<ManagedProcesses>,
    audit_only: Arc<AtomicBool>,
) -> Result<()> {
    let locker_slots = Arc::new(tokio::sync::Semaphore::new(1));
    while let Some(event) = rx.recv().await {
        let Some(severity) = evaluate_event(&event) else {
            continue;
        };
        let analyst_rule = matches!(&event, SecurityEvent::CustomRuleMatched { .. });
        if !analyst_rule && severity < ThreatSeverity::High {
            continue;
        }

        let (title, pid) = match &event {
            SecurityEvent::MaliciousDownloadDetected { report } => {
                let title = if report.verdict == sentinel_core::InspectionVerdict::Dangerous {
                    "Dangerous download detected"
                } else {
                    "Suspicious download detected"
                };
                (title.into(), None)
            }
            SecurityEvent::CustomRuleMatched { rule, .. } => {
                (format!("Custom rule matched: {}", rule.name), None)
            }
            SecurityEvent::PersistenceModified { pid, .. } => {
                ("Startup entry changed".into(), *pid)
            }
            SecurityEvent::RansomwareBehaviorDetected { pid, .. } => {
                ("Ransomware behavior detected".into(), *pid)
            }
            SecurityEvent::CanaryTriggered { process, .. } => (
                "Canary triggered".into(),
                process.as_ref().map(|process| process.pid),
            ),
            SecurityEvent::RapidEnumerationBurst { process, .. } => {
                ("Rapid enumeration burst".into(), Some(process.pid))
            }
            SecurityEvent::SuspiciousExecutionChain { child, .. } => {
                ("Suspicious execution chain".into(), Some(child.pid))
            }
            SecurityEvent::SuspiciousEgress {
                process,
                destination,
                ..
            } => {
                let title = format!("Suspicious outbound TCP activity to {destination}");
                (title, Some(process.pid))
            }
            SecurityEvent::ProcessSpawned { .. } | SecurityEvent::ArtifactInspected { .. } => {
                continue
            }
            SecurityEvent::PromptInjectionDetected { pid, .. } => {
                ("Prompt injection detected".into(), *pid)
            }
        };
        let (action_taken, suspension) =
            match (analyst_rule, audit_only.load(Ordering::SeqCst), pid) {
                (true, _, _) => ("custom_rule_alert_only".into(), None),
                (false, true, _) => ("audit_only".into(), None),
                (false, false, None) => ("pid_unavailable".into(), None),
                (false, false, Some(pid)) => match processes.suspend(pid) {
                    Ok(target) => ("suspended".into(), Some((Arc::clone(&processes), target))),
                    Err(error) => (format!("suspend_failed: {error:#}"), None),
                },
            };
        let mut alert = Alert {
            id: Uuid::new_v4().to_string(),
            timestamp: SystemTime::now(),
            severity,
            title,
            event,
            action_taken: Some(action_taken),
            memory_scan: None,
        };
        if let SecurityEvent::CanaryTriggered {
            process: None,
            path,
            ..
        } = &alert.event
        {
            if let Ok(permit) = Arc::clone(&locker_slots).try_acquire_owned() {
                let (path, processes) = (path.clone(), Arc::clone(&processes));
                let store = Arc::clone(&store);
                let analyzer = analyzer.clone();
                tokio::spawn(async move {
                    let lookup = task::spawn_blocking(move || {
                        let _permit = permit;
                        processes.find_file_locker_pid(&path)
                    });
                    if let Ok(Ok(pid)) =
                        tokio::time::timeout(Duration::from_millis(200), lookup).await
                    {
                        if let SecurityEvent::CanaryTriggered { locker_pid, .. } = &mut alert.event
                        {
                            *locker_pid = pid;
                        }
                    }
                    if let Err(error) = persist_alert(alert, store, analyzer.as_ref(), None).await {
                        eprintln!("warning: could not record canary alert: {error:#}");
                    }
                });
                continue;
            }
        }
        persist_alert(alert, Arc::clone(&store), analyzer.as_ref(), suspension).await?;
    }
    Ok(())
}

async fn persist_alert(
    alert: Alert,
    store: Arc<AlertStore>,
    analyzer: Option<&Arc<ForensicAnalyzer>>,
    suspension: Option<(Arc<ManagedProcesses>, Arc<ManagedSuspension>)>,
) -> Result<()> {
    let alert_store = Arc::clone(&store);
    let mut sanitized = task::spawn_blocking(move || -> Result<Alert> {
        let sanitized = sanitize_alert(&alert);
        // Never persist clipboard excerpts, even in the local alert database.
        if matches!(&alert.event, SecurityEvent::PromptInjectionDetected { .. }) {
            alert_store.insert_alert(&sanitized)?;
        } else {
            alert_store.insert_alert(&alert)?;
        }
        print_json_line(&sanitized)?;
        Ok(sanitized)
    })
    .await??;
    let analyzer = analyzer
        .filter(|_| sanitized.severity >= ThreatSeverity::High)
        .cloned();
    if suspension.is_some() || analyzer.is_some() {
        tokio::spawn(async move {
            if let Some((processes, target)) = suspension {
                match processes.scan_memory(target).await {
                    Ok(report) => {
                        let alert_id = sanitized.id.clone();
                        let alert_store = Arc::clone(&store);
                        let severity = report
                            .custom_rules
                            .iter()
                            .map(|rule| rule.severity)
                            .max()
                            .unwrap_or(sanitized.severity)
                            .max(sanitized.severity);
                        sanitized.severity = severity;
                        sanitized.memory_scan = Some(report.clone());
                        sanitized = sanitize_alert(&sanitized);
                        match task::spawn_blocking(move || {
                            alert_store.save_memory_scan(&alert_id, &report, severity)
                        })
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                eprintln!("warning: could not store memory inspection: {error:#}")
                            }
                            Err(error) => {
                                eprintln!("warning: memory persistence worker failed: {error}")
                            }
                        }
                    }
                    Err(error) => eprintln!("warning: memory inspection unavailable: {error:#}"),
                }
            }
            if let Some(analyzer) = analyzer {
                if let Err(error) = triage_alert(&analyzer, store, &sanitized).await {
                    eprintln!(
                        "warning: AI triage failed for alert {}: {error:#}",
                        sanitized.id
                    );
                }
            }
        });
    }
    Ok(())
}

async fn triage_alert(
    analyzer: &ForensicAnalyzer,
    store: Arc<AlertStore>,
    sanitized: &Alert,
) -> Result<()> {
    let report = analyzer.analyze(sanitized).await?;
    let alert_id = sanitized.id.clone();
    task::spawn_blocking(move || -> Result<()> {
        store.save_triage_report(&alert_id, &report)?;
        print_json_line(&serde_json::json!({
            "type": "triage_report",
            "alert_id": alert_id,
            "report": report,
        }))
    })
    .await?
}

fn print_json_line(value: &impl Serialize) -> Result<()> {
    let line = serde_json::to_string(value)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

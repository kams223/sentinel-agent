use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, ensure, Context, Result};
use futures_util::{SinkExt, StreamExt};
use sentinel_brain::{EnrichmentConfig, ForensicAnalyzer, ThreatEnricher};
use sentinel_core::ipc::{
    DaemonMode, DaemonStats, IpcRequest, IpcResponse, NetworkStatus, MAX_CHAT_QUESTION_BYTES,
};
use sentinel_core::{
    inspect_file, inspect_url, Alert, AuditNetworkController, InspectionVerdict,
    KernelTelemetryStatus, NetworkController, ProcessController, QuarantineState, SecurityEvent,
    ThreatSeverity, MAX_INSPECTION_TARGET_BYTES,
};
use sentinel_store::{export_incident_bundle, AlertStore};

use crate::posture::PostureMonitor;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::{self, JoinSet};
use tokio_util::codec::{Framed, LinesCodec};

#[cfg(windows)]
pub const DEFAULT_ENDPOINT: &str = r"\\.\pipe\sentinel-agent";
#[cfg(target_os = "linux")]
use sentinel_os_linux as unix_adapter;
#[cfg(target_os = "macos")]
use sentinel_os_macos as unix_adapter;

pub fn default_endpoint() -> std::io::Result<String> {
    #[cfg(windows)]
    return Ok(DEFAULT_ENDPOINT.into());
    #[cfg(unix)]
    unix_adapter::local_socket_path(dirs::home_dir(), true)?
        .into_os_string()
        .into_string()
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "IPC socket path must be UTF-8",
            )
        })
}

pub struct ManagedProcesses {
    controller: Box<dyn ProcessController>,
    state: Mutex<ProcessState>,
    scan_slots: Arc<tokio::sync::Semaphore>,
}

#[derive(Default)]
struct ProcessState {
    suspended: HashMap<u32, Arc<ManagedSuspension>>,
    resumed: u64,
    terminated: u64,
}

pub struct ManagedSuspension {
    pid: u32,
    identity: Option<u64>,
    active: Mutex<bool>,
}

impl ManagedProcesses {
    pub fn new(controller: Box<dyn ProcessController>) -> Self {
        Self {
            controller,
            state: Mutex::new(ProcessState::default()),
            scan_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }

    pub fn find_file_locker_pid(&self, path: &Path) -> Option<u32> {
        self.controller.find_file_locker_pid(path)
    }

    pub fn suspend(&self, pid: u32) -> Result<Arc<ManagedSuspension>> {
        ensure!(
            pid != 0 && pid != std::process::id(),
            "invalid suspension target"
        );
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?;
        use std::collections::hash_map::Entry;
        match state.suspended.entry(pid) {
            Entry::Occupied(entry) => Ok(Arc::clone(entry.get())),
            Entry::Vacant(entry) => {
                let identity = self.controller.memory_process_identity(pid).ok().flatten();
                self.controller.suspend_process(pid)?;
                Ok(Arc::clone(entry.insert(Arc::new(ManagedSuspension {
                    pid,
                    identity,
                    active: Mutex::new(true),
                }))))
            }
        }
    }

    fn suspension(&self, pid: u32) -> Result<Arc<ManagedSuspension>> {
        self.state
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?
            .suspended
            .get(&pid)
            .cloned()
            .with_context(|| format!("PID {pid} is not suspended by Sentinel"))
    }

    pub async fn scan_memory(
        self: Arc<Self>,
        target: Arc<ManagedSuspension>,
    ) -> Result<sentinel_core::MemoryScanReport> {
        let permit = Arc::clone(&self.scan_slots).acquire_owned().await?;
        task::spawn_blocking(move || {
            let _permit = permit;
            let active = target
                .active
                .lock()
                .map_err(|_| anyhow!("process state unavailable"))?;
            let pid = target.pid;
            ensure!(*active, "PID {pid} is no longer suspended by Sentinel");
            self.controller.scan_suspended_memory(pid, target.identity)
        })
        .await?
    }

    fn release(&self, pid: u32, kill: bool) -> Result<()> {
        let target = self.suspension(pid)?;
        let mut active = target
            .active
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?;
        ensure!(*active, "PID {pid} is no longer suspended by Sentinel");
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?;
        if kill {
            self.controller.kill_process(pid)?;
            state.terminated += 1;
        } else {
            self.controller.resume_process(pid)?;
            state.resumed += 1;
        }
        state.suspended.remove(&pid);
        *active = false;
        Ok(())
    }

    fn stats(&self, total_alerts: u64) -> Result<DaemonStats> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?;
        let mut suspended_pids: Vec<_> = state.suspended.keys().copied().collect();
        suspended_pids.sort_unstable();
        Ok(DaemonStats {
            total_alerts,
            suspended_pids,
            resumed_processes: state.resumed,
            terminated_processes: state.terminated,
        })
    }
}

pub struct IpcServer {
    listener: platform::Listener,
    state: Arc<State>,
}

struct State {
    license: Arc<Mutex<crate::license::LocalLicense>>,
    store: Arc<AlertStore>,
    processes: Arc<ManagedProcesses>,
    audit_only: Arc<AtomicBool>,
    analyzer: Option<Arc<ForensicAnalyzer>>,
    enricher: Option<ThreatEnricher>,
    inspections: tokio::sync::Semaphore,
    hunts: tokio::sync::Semaphore,
    memory_scans: tokio::sync::Semaphore,
    network: Arc<dyn NetworkController>,
    network_gate: tokio::sync::Mutex<()>,
    network_status: tokio::sync::Mutex<NetworkStatus>,
    posture: Arc<PostureMonitor>,
    telemetry: tokio::sync::watch::Receiver<KernelTelemetryStatus>,
    export_slot: tokio::sync::Semaphore,
}

pub struct IpcServices {
    pub store: Arc<AlertStore>,
    pub processes: Arc<ManagedProcesses>,
    pub audit_only: Arc<AtomicBool>,
    pub analyzer: Option<Arc<ForensicAnalyzer>>,
    pub network: Arc<dyn NetworkController>,
    pub posture: Arc<PostureMonitor>,
    pub telemetry: tokio::sync::watch::Receiver<KernelTelemetryStatus>,
}

impl IpcServer {
    pub async fn bind(endpoint: &str, services: IpcServices) -> Result<Self> {
        let IpcServices {
            store,
            processes,
            audit_only,
            analyzer,
            network,
            posture,
            telemetry,
        } = services;
        let listener = platform::Listener::bind(endpoint).await?;
        let license = task::spawn_blocking(crate::license::LocalLicense::load).await?;
        let enricher = match ThreatEnricher::new(EnrichmentConfig::from_env()) {
            Ok(client) => Some(client),
            Err(error) => {
                eprintln!("warning: threat intelligence enrichment unavailable: {error:#}");
                None
            }
        };
        let probe = Arc::clone(&network);
        let quarantine =
            task::spawn_blocking(move || probe.host_quarantine_state().unwrap_or_default()).await?;
        Ok(Self {
            listener,
            state: Arc::new(State {
                license: Arc::new(Mutex::new(license)),
                store,
                processes,
                audit_only,
                analyzer,
                enricher,
                inspections: tokio::sync::Semaphore::new(2),
                hunts: tokio::sync::Semaphore::new(1),
                memory_scans: tokio::sync::Semaphore::new(1),
                network,
                posture,
                telemetry,
                export_slot: tokio::sync::Semaphore::new(1),
                network_gate: tokio::sync::Mutex::new(()),
                network_status: tokio::sync::Mutex::new(NetworkStatus {
                    quarantine,
                    ..NetworkStatus::default()
                }),
            }),
        })
    }

    pub async fn run(mut self) -> Result<()> {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                result = self.listener.accept() => {
                    if let Some(stream) = result? {
                        let state = Arc::clone(&self.state);
                        clients.spawn(async move { serve_client(stream, state).await });
                    }
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
    }
}

async fn serve_client(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<State>,
) -> Result<()> {
    let mut lines = Framed::new(stream, LinesCodec::new_with_max_length(32 * 1024));
    while let Some(line) = lines.next().await {
        let response = match line {
            Ok(line) => match serde_json::from_str(&line) {
                Ok(request) => match dispatch(request, &state).await {
                    Ok(response) => response,
                    Err(error) => IpcResponse::Error {
                        message: error.to_string(),
                    },
                },
                Err(_) => IpcResponse::Error {
                    message: "invalid IPC request".into(),
                },
            },
            Err(_) => break,
        };
        lines.send(serde_json::to_string(&response)?).await?;
    }
    Ok(())
}

async fn license_status(state: &State) -> Result<sentinel_core::license::LicenseStatus> {
    let license = Arc::clone(&state.license);
    task::spawn_blocking(move || {
        Ok(license
            .lock()
            .map_err(|_| anyhow::anyhow!("license state unavailable"))?
            .status())
    })
    .await?
}

async fn dispatch(request: IpcRequest, state: &State) -> Result<IpcResponse> {
    match request {
        IpcRequest::EnrichIoc { ioc, ioc_type } => {
            let report = state
                .enricher
                .as_ref()
                .context("Threat intelligence enrichment unavailable")?
                .enrich_cached(&state.store, state.analyzer.as_deref(), &ioc, ioc_type)
                .await?;
            Ok(IpcResponse::EnrichmentResult(report))
        }
        IpcRequest::GetMitreCoverage => {
            let store = Arc::clone(&state.store);
            let signals = state.posture.mitre_signals();
            let coverage =
                task::spawn_blocking(move || store.get_mitre_coverage(signals)).await??;
            Ok(IpcResponse::MitreCoverage(coverage))
        }
        IpcRequest::GetCustomRulesStatus => Ok(IpcResponse::CustomRulesStatus(
            crate::custom_rules::status().await,
        )),
        IpcRequest::ReloadCustomRules => Ok(IpcResponse::CustomRulesStatus(
            crate::custom_rules::reload(true).await?,
        )),
        IpcRequest::GetLicenseStatus => {
            Ok(IpcResponse::LicenseStatus(license_status(state).await?))
        }
        IpcRequest::ActivateLicense { key } => {
            let license = Arc::clone(&state.license);
            let status = task::spawn_blocking(move || {
                license
                    .lock()
                    .map_err(|_| anyhow::anyhow!("license state unavailable"))?
                    .activate(&key)
            })
            .await??;
            Ok(IpcResponse::LicenseStatus(status))
        }
        IpcRequest::GetPostureReport => Ok(IpcResponse::PostureReport {
            posture: state
                .posture
                .snapshot(state.audit_only.load(Ordering::SeqCst))
                .await,
            license: license_status(state).await?,
        }),
        IpcRequest::ExportForensicBundle => {
            let _permit = state
                .export_slot
                .try_acquire()
                .context("a forensic export is already running")?;
            let posture = state
                .posture
                .snapshot(state.audit_only.load(Ordering::SeqCst))
                .await;
            let store = Arc::clone(&state.store);
            let path = task::spawn_blocking(move || {
                let directory = dirs::download_dir()
                    .or_else(dirs::home_dir)
                    .context("no export destination is available for this account")?
                    .join("Sentinel Reports");
                export_incident_bundle(&store, &posture, &directory)
            })
            .await??;
            Ok(IpcResponse::ForensicBundleExported {
                path: path.to_string_lossy().into_owned(),
            })
        }
        IpcRequest::GetNetworkStatus => Ok(IpcResponse::NetworkStatus(
            network_status(state, false).await,
        )),
        IpcRequest::BlockIp { .. } | IpcRequest::SetQuarantine { .. } => {
            change_network(state, request).await
        }
        IpcRequest::Ping | IpcRequest::SetMode { .. } => {
            let store = Arc::clone(&state.store);
            let processes = Arc::clone(&state.processes);
            let stats =
                task::spawn_blocking(move || processes.stats(store.count_alerts()?)).await??;
            if let IpcRequest::SetMode { audit_only } = request {
                let _gate = state
                    .network_gate
                    .try_lock()
                    .context("a network containment change is already running")?;
                let previous = state.audit_only.swap(audit_only, Ordering::SeqCst);
                if previous != audit_only {
                    eprintln!(
                        "protection mode changed from {} to {}",
                        mode_name(previous),
                        mode_name(audit_only)
                    );
                }
            }
            Ok(IpcResponse::Pong {
                status: "running".into(),
                mode: if state.audit_only.load(Ordering::SeqCst) {
                    DaemonMode::AuditOnly
                } else {
                    DaemonMode::ActiveDefense
                },
                stats: Some(stats),
                license: license_status(state).await?,
                telemetry: state.telemetry.borrow().clone(),
            })
        }
        IpcRequest::GetRecentAlerts { limit } => {
            ensure!(limit <= 1000, "limit must be at most 1000");
            let store = Arc::clone(&state.store);
            let alerts =
                task::spawn_blocking(move || store.get_recent_alerts_with_triage(limit)).await??;
            Ok(IpcResponse::RecentAlerts { alerts })
        }
        IpcRequest::AskSentinel { question } => {
            let question = question.trim();
            ensure!(
                !question.is_empty()
                    && question.len() <= MAX_CHAT_QUESTION_BYTES
                    && !question.chars().any(char::is_control),
                "Enter a question of up to {MAX_CHAT_QUESTION_BYTES} bytes on one line"
            );
            let analyzer = state
                .analyzer
                .as_ref()
                .context("Ask Sentinel is disabled")?;
            let _permit = state
                .hunts
                .try_acquire()
                .context("Another hunt is already running")?;
            let store = Arc::clone(&state.store);
            let signals = state.posture.mitre_signals();
            let (alerts, coverage) = task::spawn_blocking(move || {
                let alerts = store.get_recent_alerts(10)?;
                let coverage = store.get_mitre_coverage(signals).ok();
                anyhow::Ok((alerts, coverage))
            })
            .await??;
            let mode = mode_name(state.audit_only.load(Ordering::SeqCst));
            let reply = analyzer
                .chat_with_context(
                    question,
                    &alerts,
                    mode,
                    Arc::clone(&state.store),
                    coverage.as_ref(),
                )
                .await?;
            Ok(IpcResponse::ChatReply {
                answer: reply.answer,
                executed_sql: reply.executed_sql,
                matched_rows: reply.matched_rows,
            })
        }
        IpcRequest::InspectTarget { target, is_file } => {
            inspect_target(target, is_file, state).await
        }
        IpcRequest::ScanProcessMemory { pid } => {
            let _permit = state
                .memory_scans
                .try_acquire()
                .context("A memory inspection is already running")?;
            let processes = Arc::clone(&state.processes);
            let target = processes.suspension(pid)?;
            let report = processes.scan_memory(target).await?;
            Ok(IpcResponse::MemoryScanResult(report))
        }
        IpcRequest::ResumePid { pid } | IpcRequest::KillPid { pid } => {
            let kill = matches!(request, IpcRequest::KillPid { .. });
            let processes = Arc::clone(&state.processes);
            task::spawn_blocking(move || processes.release(pid, kill)).await??;
            if kill {
                Ok(IpcResponse::ProcessKilled { pid })
            } else {
                Ok(IpcResponse::ProcessResumed { pid })
            }
        }
    }
}

async fn network_status(state: &State, dry_run: bool) -> NetworkStatus {
    let mut status = state.network_status.lock().await.clone();
    status.audit_only = state.audit_only.load(Ordering::SeqCst);
    status.dry_run = dry_run;
    status
}

async fn change_network(state: &State, request: IpcRequest) -> Result<IpcResponse> {
    let _gate = state
        .network_gate
        .try_lock()
        .context("a network containment change is already running")?;
    let audit = state.audit_only.load(Ordering::SeqCst);
    let network: Arc<dyn NetworkController> = if audit {
        Arc::new(AuditNetworkController)
    } else {
        Arc::clone(&state.network)
    };
    match request {
        IpcRequest::BlockIp { ip } => {
            let ip = sentinel_core::network_control::remote_block_address(&ip)?.to_string();
            let requested = ip.clone();
            task::spawn_blocking(move || network.block_remote_ip(&requested)).await??;
            if !audit {
                let mut status = state.network_status.lock().await;
                if !status.blocked_ips.contains(&ip) {
                    status.blocked_ips.push(ip);
                    status.blocked_ips.sort_unstable();
                }
            }
        }
        IpcRequest::SetQuarantine { enabled } => {
            let (result, observed) = task::spawn_blocking(move || {
                let result = network.set_host_quarantine(enabled);
                let observed = if audit {
                    None
                } else {
                    Some(network.host_quarantine_state().unwrap_or_default())
                };
                (result, observed)
            })
            .await?;
            if let Some(observed) = observed {
                state.network_status.lock().await.quarantine = observed;
            }
            result?;
            if !audit {
                let expected = if enabled {
                    QuarantineState::Active
                } else {
                    QuarantineState::Off
                };
                ensure!(
                    observed == Some(expected),
                    "could not verify host quarantine state"
                );
            }
        }
        _ => return Err(anyhow!("invalid network operation")),
    }
    Ok(IpcResponse::NetworkStatus(
        network_status(state, audit).await,
    ))
}

async fn inspect_target(target: String, is_file: bool, state: &State) -> Result<IpcResponse> {
    ensure!(
        !target.trim().is_empty()
            && target.len() <= MAX_INSPECTION_TARGET_BYTES
            && !target.chars().any(char::is_control),
        "Enter a valid URL or local file path"
    );
    let permit = state
        .inspections
        .try_acquire()
        .context("Sentinel is already inspecting two artifacts")?;
    let mut report = if is_file {
        let path = Path::new(&target);
        ensure!(path.is_absolute(), "Select an absolute local file path");
        #[cfg(windows)]
        ensure!(
            matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
                if matches!(prefix.kind(), std::path::Prefix::Disk(_)))
                && !target[2..].contains(':'),
            "Select a regular file on a local drive"
        );
        task::spawn_blocking(move || inspect_file(Path::new(&target))).await??
    } else {
        inspect_url(&target)
    };

    if report.verdict == InspectionVerdict::Dangerous || !report.custom_rules.is_empty() {
        let severity = report
            .custom_rules
            .iter()
            .map(|rule| rule.severity)
            .max()
            .unwrap_or(ThreatSeverity::High);
        let store = Arc::clone(&state.store);
        let mut evidence = report.clone();
        evidence.target = "[REDACTED]".into();
        let alert = Alert {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: SystemTime::now(),
            severity: if report.verdict == InspectionVerdict::Dangerous {
                severity.max(ThreatSeverity::High)
            } else {
                severity
            },
            title: if report.custom_rules.is_empty() {
                "High-risk artifact inspected".into()
            } else {
                "Custom rule matched inspected artifact".into()
            },
            event: SecurityEvent::ArtifactInspected { report: evidence },
            action_taken: Some("static_inspection_only".into()),
            memory_scan: None,
        };
        task::spawn_blocking(move || store.insert_alert(&alert)).await??;
    }
    if let Some(analyzer) = &state.analyzer {
        match tokio::time::timeout(
            Duration::from_secs(10),
            analyzer.summarize_artifact(&report),
        )
        .await
        {
            Ok(Ok(summary)) => report.ai_summary = Some(summary),
            Ok(Err(error)) => eprintln!("warning: artifact AI advice unavailable: {error:#}"),
            Err(_) => eprintln!("warning: artifact AI advice timed out"),
        }
    }
    drop(permit);
    Ok(IpcResponse::ArtifactReportResult(report))
}

fn mode_name(audit_only: bool) -> &'static str {
    if audit_only {
        "audit_only"
    } else {
        "active_defense"
    }
}

#[cfg(windows)]
mod platform {
    use std::io;
    use tokio::net::windows::named_pipe::NamedPipeServer;

    pub(super) struct Listener {
        name: String,
        pending: NamedPipeServer,
    }

    impl Listener {
        pub(super) async fn bind(name: &str) -> io::Result<Self> {
            Ok(Self {
                name: name.into(),
                pending: create_pipe(name, true)?,
            })
        }

        pub(super) async fn accept(&mut self) -> io::Result<Option<NamedPipeServer>> {
            self.pending.connect().await?;
            let next = create_pipe(&self.name, false)?;
            Ok(Some(std::mem::replace(&mut self.pending, next)))
        }
    }

    fn create_pipe(name: &str, first: bool) -> io::Result<NamedPipeServer> {
        sentinel_os_windows::create_private_pipe(name, first)
    }
}

#[cfg(unix)]
mod platform {
    use std::fs::{self, Metadata, Permissions};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    use super::unix_adapter;

    pub(super) struct Listener {
        socket: UnixListener,
        path: PathBuf,
        metadata: Metadata,
    }

    impl Listener {
        pub(super) async fn bind(path: &str) -> io::Result<Self> {
            let path = PathBuf::from(path);
            let parent = path.parent().ok_or_else(in_use)?;
            unix_adapter::check_private_runtime(parent)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata)
                    if metadata.file_type().is_socket()
                        && metadata.uid() == unix_adapter::effective_uid() =>
                {
                    match UnixStream::connect(&path).await {
                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                            if same_socket(&path, &metadata) {
                                fs::remove_file(&path)?;
                            }
                        }
                        Err(error) => return Err(error),
                        Ok(_) => return Err(in_use()),
                    }
                }
                Ok(_) => return Err(in_use()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            let socket = UnixListener::bind(&path)?;
            let metadata = fs::symlink_metadata(&path)?;
            let listener = Self {
                socket,
                path,
                metadata,
            };
            fs::set_permissions(&listener.path, Permissions::from_mode(0o600))?;
            Ok(listener)
        }

        pub(super) async fn accept(&mut self) -> io::Result<Option<UnixStream>> {
            let (stream, _) = self.socket.accept().await?;
            let same_user = stream
                .peer_cred()
                .is_ok_and(|peer| peer.uid() == unix_adapter::effective_uid());
            Ok(same_user.then_some(stream))
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            if same_socket(&self.path, &self.metadata) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    fn same_socket(path: &Path, original: &Metadata) -> bool {
        fs::symlink_metadata(path).is_ok_and(|current| {
            current.file_type().is_socket()
                && current.dev() == original.dev()
                && current.ino() == original.ino()
        })
    }

    fn in_use() -> io::Error {
        io::Error::new(io::ErrorKind::AddrInUse, "IPC endpoint is already in use")
    }
}

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, ensure, Result};
use futures_util::{SinkExt, StreamExt};
use sentinel_core::ipc::{DaemonMode, IpcRequest, IpcResponse};
use sentinel_core::ProcessController;
use sentinel_store::AlertStore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::{self, JoinSet};
use tokio_util::codec::{Framed, LinesCodec};

#[cfg(windows)]
pub const DEFAULT_ENDPOINT: &str = r"\\.\pipe\sentinel-agent";
#[cfg(unix)]
pub const DEFAULT_ENDPOINT: &str = "/tmp/sentinel-agent.sock";

pub struct ManagedProcesses {
    controller: Box<dyn ProcessController>,
    suspended: Mutex<HashSet<u32>>,
}

impl ManagedProcesses {
    pub fn new(controller: Box<dyn ProcessController>) -> Self {
        Self {
            controller,
            suspended: Mutex::new(HashSet::new()),
        }
    }

    pub fn suspend(&self, pid: u32) -> Result<()> {
        ensure!(
            pid != 0 && pid != std::process::id(),
            "invalid suspension target"
        );
        let mut suspended = self
            .suspended
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?;
        if !suspended.contains(&pid) {
            self.controller.suspend_process(pid)?;
            suspended.insert(pid);
        }
        Ok(())
    }

    fn release(&self, pid: u32, kill: bool) -> Result<()> {
        let mut suspended = self
            .suspended
            .lock()
            .map_err(|_| anyhow!("process state unavailable"))?;
        ensure!(
            suspended.contains(&pid),
            "PID {pid} is not suspended by Sentinel"
        );
        if kill {
            self.controller.kill_process(pid)?;
        } else {
            self.controller.resume_process(pid)?;
        }
        suspended.remove(&pid);
        Ok(())
    }
}

pub struct IpcServer {
    listener: platform::Listener,
    state: Arc<State>,
}

struct State {
    store: Arc<AlertStore>,
    processes: Arc<ManagedProcesses>,
    audit_only: bool,
}

impl IpcServer {
    pub async fn bind(
        endpoint: &str,
        store: Arc<AlertStore>,
        processes: Arc<ManagedProcesses>,
        audit_only: bool,
    ) -> Result<Self> {
        Ok(Self {
            listener: platform::Listener::bind(endpoint).await?,
            state: Arc::new(State {
                store,
                processes,
                audit_only,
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
    let mut lines = Framed::new(stream, LinesCodec::new_with_max_length(4096));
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

async fn dispatch(request: IpcRequest, state: &State) -> Result<IpcResponse> {
    match request {
        IpcRequest::Ping => Ok(IpcResponse::Pong {
            status: "running".into(),
            mode: if state.audit_only {
                DaemonMode::AuditOnly
            } else {
                DaemonMode::ActiveDefense
            },
        }),
        IpcRequest::GetRecentAlerts { limit } => {
            ensure!(limit <= 1000, "limit must be at most 1000");
            let store = Arc::clone(&state.store);
            let alerts =
                task::spawn_blocking(move || store.get_recent_alerts_with_triage(limit)).await??;
            Ok(IpcResponse::RecentAlerts { alerts })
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

#[cfg(windows)]
mod platform {
    use std::io;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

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
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first)
            .reject_remote_clients(true);
        sentinel_os_windows::create_private_pipe(&options, name)
    }
}

#[cfg(unix)]
mod platform {
    use std::fs::{self, Metadata, Permissions};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    pub(super) struct Listener {
        socket: UnixListener,
        path: PathBuf,
        metadata: Metadata,
    }

    impl Listener {
        pub(super) async fn bind(path: &str) -> io::Result<Self> {
            let path = PathBuf::from(path);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_socket() => {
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
                .is_ok_and(|peer| peer.uid() == self.metadata.uid());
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

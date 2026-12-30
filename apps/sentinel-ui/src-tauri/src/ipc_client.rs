use std::io;
use std::time::Duration;

use sentinel_core::ipc::{IpcRequest, IpcResponse};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

pub const DAEMON_OFFLINE: &str = "Sentinel daemon is offline.";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const CHAT_TIMEOUT: Duration = Duration::from_secs(330);
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

pub async fn send(request: IpcRequest) -> Result<IpcResponse, String> {
    let reply_timeout = if matches!(&request, IpcRequest::EnrichIoc { .. }) {
        Duration::from_secs(25)
    } else if matches!(
        &request,
        IpcRequest::BlockIp { .. }
            | IpcRequest::SetQuarantine { .. }
            | IpcRequest::ExportForensicBundle
    ) {
        Duration::from_secs(90)
    } else if matches!(&request, IpcRequest::ReloadCustomRules) {
        Duration::from_secs(15)
    } else if matches!(&request, IpcRequest::AskSentinel { .. }) {
        CHAT_TIMEOUT
    } else if matches!(&request, IpcRequest::InspectTarget { .. } | IpcRequest::ScanProcessMemory { .. }) {
        Duration::from_secs(20)
    } else {
        REQUEST_TIMEOUT
    };
    let stream = timeout(REQUEST_TIMEOUT, connect())
        .await
        .map_err(|_| "Sentinel daemon did not accept the connection in time.".to_owned())?
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                DAEMON_OFFLINE.to_owned()
            }
            io::ErrorKind::PermissionDenied => "Access to Sentinel daemon was denied.".to_owned(),
            _ => format!("Could not connect to Sentinel daemon: {error}"),
        })?;
    timeout(reply_timeout, exchange(stream, request))
        .await
        .map_err(|_| "Sentinel daemon did not respond in time.".to_owned())?
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: IpcRequest,
) -> Result<IpcResponse, String> {
    let mut line = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
    line.push(b'\n');
    stream
        .write_all(&line)
        .await
        .map_err(|error| error.to_string())?;
    stream.flush().await.map_err(|error| error.to_string())?;

    let mut line = Vec::new();
    BufReader::new(stream)
        .take(MAX_RESPONSE_BYTES + 1)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|error| error.to_string())?;
    if line.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("Sentinel daemon response exceeded the size limit.".to_owned());
    }
    if line.last() != Some(&b'\n') {
        return Err("Sentinel daemon closed the connection before replying.".to_owned());
    }
    let response = serde_json::from_slice(&line)
        .map_err(|error| format!("Invalid response from Sentinel daemon: {error}"))?;
    match response {
        IpcResponse::Error { message } => Err(message),
        reply => Ok(reply),
    }
}

#[cfg(windows)]
async fn connect() -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    loop {
        match ClientOptions::new().open(r"\\.\pipe\sentinel-agent") {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            result => return result,
        }
    }
}

#[cfg(unix)]
async fn connect() -> io::Result<tokio::net::UnixStream> {
    #[cfg(target_os = "linux")]
    use sentinel_os_linux as platform;
    #[cfg(target_os = "macos")]
    use sentinel_os_macos as platform;
    let path = platform::local_socket_path(dirs::home_dir(), false)?;
    tokio::net::UnixStream::connect(path).await
}

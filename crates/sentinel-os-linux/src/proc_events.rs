use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use nix::libc;
use sentinel_core::{KernelProcessEvent, ProcessContext};
use tokio::sync::mpsc;

const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_EVENT_EXEC: u32 = 2;
const NL_HEADER: usize = 16;
const CN_HEADER: usize = 20;
const PROC_HEADER: usize = 16;

pub async fn stream(tx: mpsc::Sender<KernelProcessEvent>) -> Result<()> {
    tokio::task::spawn_blocking(move || listen(tx))
        .await
        .context("netlink process connector task failed")?
}

fn address(groups: u32) -> libc::sockaddr_nl {
    // SAFETY: sockaddr_nl contains only integer fields, for which zero is valid.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address.nl_groups = groups;
    address
}

struct Subscription {
    socket: OwnedFd,
    acknowledged: bool,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if self.acknowledged {
            // Best effort for kernels that require explicit PROC_CN_MCAST_IGNORE.
            let _ = subscription_request(self.socket.as_raw_fd(), 2);
        }
    }
}

fn subscribe() -> Result<Subscription> {
    // SAFETY: A successful socket call returns a new owned descriptor.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_CONNECTOR,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("NETLINK_CONNECTOR unavailable");
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let local = address(CN_IDX_PROC);
    let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: The address and size describe the same initialized sockaddr_nl.
    if unsafe { libc::bind(fd, (&local as *const libc::sockaddr_nl).cast(), len) } < 0 {
        return Err(io::Error::last_os_error())
            .context("could not join the process connector group (CAP_NET_ADMIN may be required)");
    }
    subscription_request(fd, 1).context("could not subscribe to kernel process events")?;
    Ok(Subscription {
        socket,
        acknowledged: false,
    })
}

fn subscription_request(fd: libc::c_int, operation: u32) -> io::Result<()> {
    let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    let mut request = [0_u8; NL_HEADER + CN_HEADER + 4];
    let bytes = request.len() as u32;
    request[..4].copy_from_slice(&bytes.to_ne_bytes());
    request[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
    request[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
    request[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
    request[32..34].copy_from_slice(&4_u16.to_ne_bytes());
    request[36..40].copy_from_slice(&operation.to_ne_bytes());
    let kernel = address(0);
    // SAFETY: The message and destination remain valid for the call.
    let sent = unsafe {
        libc::sendto(
            fd,
            request.as_ptr().cast(),
            request.len(),
            libc::MSG_DONTWAIT,
            (&kernel as *const libc::sockaddr_nl).cast(),
            len,
        )
    };
    if sent != request.len() as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn listen(tx: mpsc::Sender<KernelProcessEvent>) -> Result<()> {
    let mut subscription = subscribe()?;
    let fd = subscription.socket.as_raw_fd();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut packet = [0_u8; 65_536];
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    while !tx.is_closed() {
        if !subscription.acknowledged && Instant::now() >= deadline {
            bail!("kernel process connector did not acknowledge the subscription; check CAP_NET_ADMIN and kernel process connector support");
        }
        // SAFETY: poll describes one live socket, with a finite timeout for shutdown.
        let count = unsafe { libc::poll(&mut poll, 1, 250) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if count == 0 {
            continue;
        }
        ensure!(
            poll.revents & (libc::POLLHUP | libc::POLLNVAL) == 0,
            "netlink process socket closed"
        );
        let mut source = address(0);
        let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: All writable buffers and their sizes remain live across recvfrom.
        let count = unsafe {
            libc::recvfrom(
                fd,
                packet.as_mut_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                (&mut source as *mut libc::sockaddr_nl).cast(),
                &mut len,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error).context("netlink receive failed");
        }
        if (len as usize) < std::mem::size_of::<libc::sockaddr_nl>()
            || source.nl_pid != 0
            || source.nl_family != libc::AF_NETLINK as libc::sa_family_t
        {
            continue;
        }
        ensure!(count != 0, "netlink process socket closed");
        let mut messages = packet
            .get(..count as usize)
            .context("truncated netlink process datagram")?;
        while messages.len() >= NL_HEADER {
            let length = number(messages, 0).context("missing netlink message size")? as usize;
            ensure!(
                (NL_HEADER..=messages.len()).contains(&length),
                "invalid netlink message size"
            );
            if let Some(event) = decode(&messages[..length])? {
                if !subscription.acknowledged {
                    subscription.acknowledged = true;
                    if !send(&tx, KernelProcessEvent::Ready)? {
                        return Ok(());
                    }
                }
                if let Some(observation) = event.and_then(observe) {
                    if !send(&tx, observation)? {
                        return Ok(());
                    }
                }
            }
            let padded = (length + 3) & !3;
            messages = messages.get(padded..).unwrap_or_default();
        }
    }
    Ok(())
}

fn send(tx: &mpsc::Sender<KernelProcessEvent>, event: KernelProcessEvent) -> Result<bool> {
    match tx.try_send(event) {
        Ok(()) => Ok(true),
        Err(mpsc::error::TrySendError::Closed(_)) => Ok(false),
        Err(mpsc::error::TrySendError::Full(_)) => bail!("netlink process event queue overflowed"),
    }
}

// Some(None) is a successful subscription acknowledgement, Some(Some(pid)) is exec.
fn decode(message: &[u8]) -> Result<Option<Option<u32>>> {
    let kind = message
        .get(4..6)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_ne_bytes);
    if kind == Some(libc::NLMSG_ERROR as u16) {
        let code = number(message, NL_HEADER).context("missing netlink error code")? as i32;
        ensure!(
            code == 0,
            "kernel rejected process connector subscription: {}",
            io::Error::from_raw_os_error(code.saturating_abs())
        );
        return Ok(None);
    }
    ensure!(
        kind != Some(libc::NLMSG_OVERRUN as u16),
        "kernel netlink process events were lost"
    );
    if number(message, 16) != Some(CN_IDX_PROC) || number(message, 20) != Some(CN_VAL_PROC) {
        return Ok(None);
    }
    let data_len = message
        .get(32..34)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_ne_bytes)
        .context("missing process connector payload size")? as usize;
    let start = NL_HEADER + CN_HEADER;
    let event = message
        .get(start..start + data_len)
        .context("truncated process connector payload")?;
    match number(event, 0) {
        Some(0) => {
            let code = number(event, PROC_HEADER).context("missing process subscription result")?;
            ensure!(
                code == 0,
                "kernel denied process connector subscription: {}",
                io::Error::from_raw_os_error(code as i32)
            );
            Ok(Some(None))
        }
        Some(PROC_EVENT_EXEC) => Ok(number(event, PROC_HEADER + 4)
            .filter(|&pid| pid != 0)
            .map(Some)),
        _ => Ok(None),
    }
}

fn number(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn observe(pid: u32) -> Option<KernelProcessEvent> {
    let root = PathBuf::from("/proc").join(pid.to_string());
    let (comm, ppid) = read_stat(&root)?;
    let exe_path = fs::read_link(root.join("exe")).ok();
    let name = if comm.is_empty() {
        exe_path
            .as_deref()
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())?
    } else {
        comm
    };
    let mut bytes = Vec::new();
    let cmdline = if File::open(root.join("cmdline"))
        .and_then(|file| file.take(65_536).read_to_end(&mut bytes))
        .is_ok()
    {
        bytes
            .strip_suffix(&[0])
            .unwrap_or(&bytes)
            .split(|byte| *byte == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect()
    } else {
        Vec::new()
    };
    let parent_name = ppid.and_then(|pid| {
        read_stat(&PathBuf::from("/proc").join(pid.to_string())).map(|(comm, _)| comm)
    });
    Some(KernelProcessEvent::Spawn {
        process: ProcessContext {
            pid,
            ppid,
            name,
            cmdline,
            exe_path,
            is_signed: None,
        },
        parent_name,
    })
}

fn read_stat(root: &Path) -> Option<(String, Option<u32>)> {
    let stat = String::from_utf8_lossy(&fs::read(root.join("stat")).ok()?).into_owned();
    let (name, fields) = stat.split_once('(')?.1.rsplit_once(')')?;
    let ppid = fields
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
        .filter(|&pid| pid != 0);
    Some((name.into(), ppid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_process_exec_tgid_and_rejects_truncation() {
        let mut message = [0_u8; 60];
        message[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
        message[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
        message[32..34].copy_from_slice(&24_u16.to_ne_bytes());
        message[36..40].copy_from_slice(&PROC_EVENT_EXEC.to_ne_bytes());
        message[52..56].copy_from_slice(&17_u32.to_ne_bytes());
        message[56..60].copy_from_slice(&42_u32.to_ne_bytes());
        assert_eq!(decode(&message).unwrap(), Some(Some(42)));
        assert!(decode(&message[..56]).is_err());
    }
}

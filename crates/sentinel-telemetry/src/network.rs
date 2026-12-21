use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use sentinel_core::{evaluate_egress, SecurityEvent, TelemetryProvider};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::sync::mpsc::Sender;
use tokio::task;
use tokio::time::{self, MissedTickBehavior};

use crate::{process_context, process_refresh_kind};

const POLL_INTERVAL: Duration = Duration::from_millis(1000);
const DEDUP_WINDOW: Duration = Duration::from_secs(300);

#[derive(Default)]
pub struct NetworkTelemetryMonitor;

#[async_trait]
impl TelemetryProvider for NetworkTelemetryMonitor {
    async fn start_stream(&self, tx: Sender<SecurityEvent>) -> Result<()> {
        let mut ticks = time::interval(POLL_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut alerted = HashMap::new();
        let mut warned = false;
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticks.tick() => {}
            }
            let (next, events) = task::spawn_blocking(move || {
                let events = scan(&mut alerted);
                (alerted, events)
            })
            .await
            .context("network snapshot task failed")?;
            alerted = next;
            match events {
                Ok(events) => {
                    warned = false;
                    for event in events {
                        if tx.send(event).await.is_err() {
                            return Ok(());
                        }
                    }
                }
                Err(error) => {
                    if !warned {
                        eprintln!("warning: could not read TCP socket table: {error:#}");
                        warned = true;
                    }
                }
            }
        }
    }
}

fn scan(alerted: &mut HashMap<(u32, SocketAddr), Instant>) -> Result<Vec<SecurityEvent>> {
    let now = Instant::now();
    alerted.retain(|_, last| now.duration_since(*last) < DEDUP_WINDOW);
    let sockets = get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP,
    )
    .map_err(|error| anyhow!("{error}"))?;

    let listeners: HashSet<_> = sockets
        .iter()
        .filter_map(|socket| match &socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) if tcp.state == TcpState::Listen => Some(SocketAddr::new(
                tcp.local_addr.to_canonical(),
                tcp.local_port,
            )),
            _ => None,
        })
        .collect();

    let mut candidates = HashSet::new();
    for socket in sockets {
        let ProtocolSocketInfo::Tcp(tcp) = socket.protocol_socket_info else {
            continue;
        };
        if !matches!(tcp.state, TcpState::Established | TcpState::SynSent) {
            continue;
        }
        let local = SocketAddr::new(tcp.local_addr.to_canonical(), tcp.local_port);
        // Established rows lack direction. A matching listener suggests an accepted connection.
        if tcp.state == TcpState::Established && has_listener(&listeners, local) {
            continue;
        }
        let remote = SocketAddr::new(tcp.remote_addr.to_canonical(), tcp.remote_port);
        for pid in socket.associated_pids {
            if pid != 0 && !alerted.contains_key(&(pid, remote)) {
                candidates.insert((pid, remote));
            }
        }
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let pids: HashSet<_> = candidates
        .iter()
        .map(|&(pid, _)| Pid::from_u32(pid))
        .collect();
    let pids: Vec<_> = pids.into_iter().collect();
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&pids),
        true,
        process_refresh_kind(),
    );

    let mut events = Vec::new();
    for (pid, destination) in candidates {
        let Some(process) = system.process(Pid::from_u32(pid)) else {
            continue;
        };
        if let Some((_, reason)) = evaluate_egress(
            pid,
            &process.name().to_string_lossy(),
            &destination.ip().to_string(),
            destination.port(),
        ) {
            alerted.insert((pid, destination), now);
            events.push(SecurityEvent::SuspiciousEgress {
                reason: Some(reason),
                process: process_context(process, process.parent()),
                destination,
            });
        }
    }
    Ok(events)
}

fn has_listener(listeners: &HashSet<SocketAddr>, local: SocketAddr) -> bool {
    listeners.contains(&local)
        || listeners.contains(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), local.port()))
        || (local.is_ipv4()
            && listeners.contains(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local.port())))
}

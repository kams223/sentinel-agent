use std::time::Duration;

use anyhow::{Context, Result};
use arboard::Clipboard;
use async_trait::async_trait;
use sentinel_core::{scan_text_for_prompt_injection, SecurityEvent, TelemetryProvider};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::Sender;
use tokio::task;
use tokio::time::{self, MissedTickBehavior};

const POLL_INTERVAL: Duration = Duration::from_millis(750);
const EXCERPT_CHARS: usize = 160;

#[derive(Default)]
pub struct ClipboardGuardMonitor;

#[async_trait]
impl TelemetryProvider for ClipboardGuardMonitor {
    async fn start_stream(&self, tx: Sender<SecurityEvent>) -> Result<()> {
        let mut ticks = time::interval(POLL_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last_hash = None;

        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticks.tick() => {}
            }
            let (hash, event) = task::spawn_blocking(move || inspect_clipboard(last_hash))
                .await
                .context("clipboard inspection task failed")?;
            last_hash = hash;
            if let Some(event) = event {
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

fn inspect_clipboard(last_hash: Option<[u8; 32]>) -> (Option<[u8; 32]>, Option<SecurityEvent>) {
    // Clipboard access can fail while another app holds it or no desktop is available.
    // Retry on the next tick and preserve the last successful fingerprint.
    let Ok(text) = Clipboard::new().and_then(|mut clipboard| clipboard.get_text()) else {
        return (last_hash, None);
    };
    let hash = Sha256::digest(text.as_bytes()).into();
    if last_hash == Some(hash) {
        return (last_hash, None);
    }
    let event = scan_text_for_prompt_injection(&text).map(|(_, matched_pattern)| {
        SecurityEvent::PromptInjectionDetected {
            source: "Clipboard".into(),
            matched_pattern,
            excerpt: text.chars().take(EXCERPT_CHARS).collect(),
            pid: None,
        }
    });
    (Some(hash), event)
}

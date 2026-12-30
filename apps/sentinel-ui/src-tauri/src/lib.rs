mod ipc_client;

use sentinel_core::ipc::{DaemonMode, IpcRequest, IpcResponse, MAX_CHAT_QUESTION_BYTES};
use serde_json::Value;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, State, WindowEvent};

struct TrayStatus(MenuItem<tauri::Wry>);

#[tauri::command]
async fn get_daemon_status(tray: State<'_, TrayStatus>) -> Result<Value, String> {
    status_command(IpcRequest::Ping, &tray).await
}

#[tauri::command]
async fn set_daemon_mode(audit_only: bool, tray: State<'_, TrayStatus>) -> Result<Value, String> {
    status_command(IpcRequest::SetMode { audit_only }, &tray).await
}

async fn status_command(request: IpcRequest, tray: &TrayStatus) -> Result<Value, String> {
    let result = ipc_client::send(request).await;
    let (label, response) = match result {
        Ok(
            reply @ IpcResponse::Pong {
                mode: DaemonMode::ActiveDefense,
                ..
            },
        ) => ("Status: Protected", Ok(reply)),
        Ok(
            reply @ IpcResponse::Pong {
                mode: DaemonMode::AuditOnly,
                ..
            },
        ) => ("Status: Audit only", Ok(reply)),
        Ok(_) => (
            "Status: Unavailable",
            Err("Sentinel daemon sent an unexpected status response.".into()),
        ),
        Err(error) => ("Status: Offline", Err(error)),
    };
    if let Err(error) = tray.0.set_text(label) {
        eprintln!("Could not update Sentinel tray status: {error}");
    }
    response.and_then(to_json)
}

#[tauri::command]
async fn fetch_recent_alerts(limit: usize) -> Result<Value, String> {
    ipc_client::send(IpcRequest::GetRecentAlerts { limit })
        .await
        .and_then(to_json)
}

#[tauri::command]
async fn scan_process_memory(pid: u32) -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::ScanProcessMemory { pid }).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn resume_suspended_process(pid: u32) -> Result<Value, String> {
    ipc_client::send(IpcRequest::ResumePid { pid })
        .await
        .and_then(to_json)
}

#[tauri::command]
async fn enrich_ioc(ioc: String, ioc_type: String) -> Result<Value, String> {
    let ioc_type = ioc_type
        .parse::<sentinel_core::IocType>()
        .map_err(|error| error.to_string())?;
    let response = ipc_client::send(IpcRequest::EnrichIoc { ioc, ioc_type }).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_mitre_coverage() -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::GetMitreCoverage).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_custom_rules_status() -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::GetCustomRulesStatus).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn reload_custom_rules() -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::ReloadCustomRules).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_license_status() -> Result<Value, String> {
    let reply = match ipc_client::send(IpcRequest::GetLicenseStatus).await {
        Ok(reply @ IpcResponse::LicenseStatus(_)) => reply,
        Err(error) if error == ipc_client::DAEMON_OFFLINE => {
            let status = tokio::task::spawn_blocking(|| {
                #[cfg(target_os = "linux")]
                use sentinel_os_linux as platform;
                #[cfg(target_os = "macos")]
                use sentinel_os_macos as platform;
                #[cfg(windows)]
                use sentinel_os_windows as platform;
                use sentinel_core::license::{default_license_path, load_license_status};
                let path = dirs::home_dir().as_deref().map(default_license_path);
                load_license_status(path.as_deref(), platform::local_machine_id())
            }).await.map_err(|_| "Could not read local license status.".to_owned())?;
            IpcResponse::LicenseStatus(status)
        }
        Err(error) => return Err(error),
        Ok(_) => return Err("Sentinel returned an unexpected license response.".into()),
    };
    to_json(reply)
}

#[tauri::command]
async fn activate_license(key: String) -> Result<Value, String> {
    if key.len() > sentinel_core::license::MAX_LICENSE_BYTES {
        return Err("License key is too long.".into());
    }
    match ipc_client::send(IpcRequest::ActivateLicense { key }).await? {
        reply @ IpcResponse::LicenseStatus(_) => to_json(reply),
        _ => Err("Sentinel returned an unexpected activation response.".into()),
    }
}

#[tauri::command]
async fn get_posture_report() -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::GetPostureReport).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn export_forensic_bundle() -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::ExportForensicBundle).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_network_status() -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::GetNetworkStatus).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn block_remote_ip(ip: String) -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::BlockIp { ip }).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn set_host_quarantine(enabled: bool) -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::SetQuarantine { enabled }).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn inspect_artifact(target: String, is_file: bool) -> Result<Value, String> {
    let response = ipc_client::send(IpcRequest::InspectTarget { target, is_file }).await?;
    serde_json::to_value(response).map_err(|error| error.to_string())
}

#[tauri::command]
async fn ask_sentinel(question: String) -> Result<Value, String> {
    let question = question.trim();
    if question.is_empty()
        || question.len() > MAX_CHAT_QUESTION_BYTES
        || question.chars().any(char::is_control)
    {
        return Err(format!(
            "Enter a question of up to {MAX_CHAT_QUESTION_BYTES} bytes on one line."
        ));
    }
    ipc_client::send(IpcRequest::AskSentinel {
        question: question.to_owned(),
    })
    .await
    .and_then(to_json)
}

#[tauri::command]
async fn kill_suspended_process(pid: u32) -> Result<Value, String> {
    ipc_client::send(IpcRequest::KillPid { pid })
        .await
        .and_then(to_json)
}

fn to_json(response: IpcResponse) -> Result<Value, String> {
    serde_json::to_value(response).map_err(|error| error.to_string())
}

fn toggle_window(app: &AppHandle) -> tauri::Result<()> {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_visible()? {
            window.hide()?;
        } else {
            window.show()?;
            window.unminimize()?;
            window.set_focus()?;
        }
    }
    Ok(())
}

pub fn run() -> tauri::Result<()> {
    tauri::Builder::default()
        .setup(|app| {
            let toggle =
                MenuItem::with_id(app, "toggle", "Show/Hide Sentinel", true, None::<&str>)?;
            let status =
                MenuItem::with_id(app, "status", "Status: Connecting", false, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&toggle, &status, &quit])?;
            let icon = app.default_window_icon().cloned().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "Sentinel tray icon is missing",
                )
            })?;

            TrayIconBuilder::with_id("sentinel")
                .icon(icon)
                .tooltip("Sentinel")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "toggle" => {
                        if let Err(error) = toggle_window(app) {
                            eprintln!("Could not toggle Sentinel window: {error}");
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            app.manage(TrayStatus(status));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.hide().is_ok() {
                    api.prevent_close();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_daemon_status,
            set_daemon_mode,
            fetch_recent_alerts,
            ask_sentinel,
            inspect_artifact,
            get_network_status,
            get_posture_report,
            get_license_status,
            activate_license,
            get_custom_rules_status,
            reload_custom_rules,
            get_mitre_coverage,
            enrich_ioc,
            export_forensic_bundle,
            block_remote_ip,
            set_host_quarantine,
            resume_suspended_process,
            scan_process_memory,
            kill_suspended_process
        ])
        .run(tauri::generate_context!())
}

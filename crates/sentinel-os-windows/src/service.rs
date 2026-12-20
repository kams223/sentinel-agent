use std::env;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::sync::oneshot;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const NAME: &str = "SentinelAgent";
type Runner = fn(oneshot::Receiver<()>) -> Result<()>;
static RUNNER: OnceLock<Runner> = OnceLock::new();

windows_service::define_windows_service!(ffi_service_main, service_main);

pub fn dispatch(run: Runner) -> Result<()> {
    RUNNER
        .set(run)
        .map_err(|_| anyhow::anyhow!("SCM dispatcher already initialized"))?;
    windows_service::service_dispatcher::start(NAME, ffi_service_main)
        .context("could not connect to the Windows Service Control Manager")
}

fn service_main(_: Vec<OsString>) {
    if let Err(error) = run_service() {
        eprintln!("Sentinel service failed: {error:#}");
    }
}

fn run_service() -> Result<()> {
    let run = RUNNER.get().context("SCM runner unavailable")?;
    let (tx, rx) = oneshot::channel();
    let tx = Mutex::new(Some(tx));
    let status = Arc::new(OnceLock::<ServiceStatusHandle>::new());
    let control_status = Arc::clone(&status);
    let handle = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Ok(mut tx) = tx.lock() {
                if let Some(tx) = tx.take() {
                    if let Some(handle) = control_status.get() {
                        let _ = handle.set_service_status(ServiceStatus {
                            service_type: ServiceType::OWN_PROCESS,
                            current_state: ServiceState::StopPending,
                            controls_accepted: ServiceControlAccept::empty(),
                            exit_code: ServiceExitCode::Win32(0),
                            checkpoint: 1,
                            wait_hint: Duration::from_secs(30),
                            process_id: None,
                        });
                    }
                    let _ = tx.send(());
                }
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    status
        .set(handle)
        .map_err(|_| anyhow::anyhow!("SCM status handle already initialized"))?;
    let report = |state, controls, code| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    )?;
    let result = run(rx);
    report(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        u32::from(result.is_err()),
    )?;
    result
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access | ServiceManagerAccess::CONNECT)
        .context("could not open the Windows Service Control Manager")
}

pub fn install() -> Result<()> {
    let state = PathBuf::from(env::var_os("SystemRoot").context("SystemRoot is unavailable")?)
        .join(r"System32\config\systemprofile\AppData\Local\Sentinel");
    std::fs::create_dir_all(&state)
        .context("could not create LocalSystem Sentinel data directory")?;
    let service = manager(ServiceManagerAccess::CREATE_SERVICE)?
        .create_service(
            &ServiceInfo {
                name: NAME.into(),
                display_name: "Sentinel Agent".into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: env::current_exe()?,
                launch_arguments: vec![
                    "--audit-only".into(),
                    "--protect-user-dirs".into(),
                    "--disable-clipboard-guard".into(),
                    "--canary-dir".into(),
                    state.join("canary_sandbox").into_os_string(),
                    "--db-path".into(),
                    state.join("sentinel.db").into_os_string(),
                    "run-service".into(),
                ],
                dependencies: vec![],
                account_name: None,
                account_password: None,
            },
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::DELETE,
        )
        .context("could not register SentinelAgent")?;

    let configure = || -> Result<()> {
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(30),
                },
                ServiceAction {
                    action_type: ServiceActionType::None,
                    delay: Duration::ZERO,
                },
            ]),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)?;
        service.start(&[] as &[&OsStr])?;
        Ok(())
    };
    if let Err(error) = configure() {
        service
            .delete()
            .context(format!("could not roll back SentinelAgent after {error:#}"))?;
        return Err(error).context("could not configure or start SentinelAgent");
    }
    println!("Registered and started {NAME} in Audit Only mode.");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let service = manager(ServiceManagerAccess::empty())?.open_service(
        NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match service.query_status()?.current_state {
            ServiceState::Stopped => break,
            ServiceState::StartPending | ServiceState::StopPending => {}
            _ => {
                service.stop()?;
            }
        }
        if Instant::now() >= deadline {
            bail!("{NAME} did not stop within 30 seconds");
        }
        thread::sleep(Duration::from_millis(250));
    }
    service
        .delete()
        .context("could not unregister SentinelAgent")?;
    println!("Unregistered {NAME}. Local alert data was retained.");
    Ok(())
}

pub fn status() -> Result<()> {
    let service =
        manager(ServiceManagerAccess::empty())?.open_service(NAME, ServiceAccess::QUERY_STATUS)?;
    println!("{NAME} is {:?}.", service.query_status()?.current_state);
    Ok(())
}

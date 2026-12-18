#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sentinel_core::ProcessController;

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

fn main() {}

#[cfg(windows)]
pub use sentinel_os_windows::service::{install, status, uninstall};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{install, status, uninstall};

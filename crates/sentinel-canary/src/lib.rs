//! Canary tripwire support for Sentinel.

mod deployer;
mod watcher;

pub use deployer::CanaryManager;
pub use watcher::CanaryWatcher;

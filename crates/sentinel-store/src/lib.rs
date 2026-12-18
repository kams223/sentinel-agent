//! Local telemetry storage for Sentinel.

pub mod sanitizer;
mod store;

pub use sanitizer::sanitize_alert;
pub use store::AlertStore;

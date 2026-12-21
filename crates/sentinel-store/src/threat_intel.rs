use anyhow::Result;
use sentinel_core::ThreatIntelMatcher;

/// Loads the daemon account's offline indicator files. The in-memory cache is refreshed by the daemon.
pub fn load_local_threat_intel() -> Result<ThreatIntelMatcher> {
    match dirs::home_dir() {
        Some(home) => ThreatIntelMatcher::from_directory(&home.join(".sentinel").join("intel")),
        None => Ok(ThreatIntelMatcher::baseline()),
    }
}

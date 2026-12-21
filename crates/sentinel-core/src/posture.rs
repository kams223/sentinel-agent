use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureCheck {
    pub id: String,
    pub title: String,
    pub passed: bool,
    pub weight: u8,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemPostureReport {
    pub score: u8,
    pub grade: String,
    pub checks: Vec<PostureCheck>,
}

#[derive(Default)]
pub struct PostureSignals {
    pub active_defense: bool,
    pub canaries: bool,
    pub downloads_guard: bool,
    pub clipboard_guard: bool,
    pub local_threat_intel: bool,
    pub firewall: Option<bool>,
    pub disk_encrypted: Option<bool>,
}

pub fn evaluate_posture(signals: &PostureSignals) -> SystemPostureReport {
    let checks = [
        ("active_defense", "Active Defense", signals.active_defense, 25, "Enable Active Defense to suspend processes Sentinel attributes to a threat."),
        ("canaries", "Canary tripwires", signals.canaries, 20, "Check that the daemon can deploy and watch its canary directory."),
        ("downloads_guard", "Downloads Guard", signals.downloads_guard, 10, "Enable Downloads Guard and check that the daemon can read your Downloads folder."),
        ("clipboard_guard", "Clipboard Guard", signals.clipboard_guard, 10, "Enable Clipboard Guard in an unlocked desktop session."),
        ("threat_intel", "Local threat intelligence", signals.local_threat_intel, 15, "Check the daemon log for errors loading your local indicators."),
        ("firewall", "OS firewall", signals.firewall == Some(true), 10, if signals.firewall.is_none() {
            "Firewall status is unavailable. Check your operating system's firewall settings."
        } else {
            "Enable your operating system's firewall."
        }),
        ("disk_encryption", "System disk encryption", signals.disk_encrypted == Some(true), 10, if signals.disk_encrypted.is_none() {
            "Disk encryption status is unavailable. Check your operating system's storage settings."
        } else {
            "Enable disk encryption and store your recovery key securely."
        }),
    ].into_iter().map(|(id, title, passed, weight, recommendation)| PostureCheck {
        id: id.into(),
        title: title.into(),
        passed,
        weight,
        recommendation: if passed { String::new() } else { recommendation.into() },
    }).collect::<Vec<_>>();
    let score = checks
        .iter()
        .filter(|check| check.passed)
        .map(|check| check.weight)
        .sum();
    let grade = match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    };
    SystemPostureReport {
        score,
        grade: grade.into(),
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_each_signal_and_leaves_unknown_os_checks_uncredited() {
        let mut signals = PostureSignals {
            active_defense: true,
            canaries: true,
            downloads_guard: true,
            clipboard_guard: true,
            local_threat_intel: true,
            ..Default::default()
        };
        let report = evaluate_posture(&signals);
        assert_eq!((report.score, report.grade.as_str()), (80, "B"));
        assert!(report.checks[5].recommendation.contains("unavailable"));
        signals.firewall = Some(true);
        signals.disk_encrypted = Some(true);
        assert_eq!(evaluate_posture(&signals).score, 100);
        signals.active_defense = false;
        signals.clipboard_guard = false;
        assert_eq!(evaluate_posture(&signals).score, 65);
        assert_eq!(evaluate_posture(&PostureSignals::default()).score, 0);
    }
}

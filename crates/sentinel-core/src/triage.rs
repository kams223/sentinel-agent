use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageReport {
    pub risk_score: u8,
    pub attack_pattern: String,
    pub plain_english_summary: String,
    pub recommended_action: String,
}

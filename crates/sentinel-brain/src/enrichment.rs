use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use reqwest::{redirect, Client, RequestBuilder, StatusCode, Url};
use sentinel_store::AlertStore;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use tokio::{sync::Mutex, task, time};

use crate::ForensicAnalyzer;
pub use sentinel_core::{EnrichmentReport, IocType};

const LOCAL: &str = "Sentinel local intelligence";
const VT: &str = "VirusTotal";
const ABUSE: &str = "AbuseIPDB";
const OTX: &str = "AlienVault OTX";
const MAX_RESPONSE: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub struct EnrichmentConfig {
    pub vt_api_key: Option<String>,
    pub abuseipdb_key: Option<String>,
    pub otx_api_key: Option<String>,
}

impl EnrichmentConfig {
    pub fn from_env() -> Self {
        fn key(name: &str) -> Option<String> {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        }
        Self {
            vt_api_key: key("VT_API_KEY"),
            abuseipdb_key: key("ABUSEIPDB_KEY"),
            otx_api_key: key("OTX_API_KEY"),
        }
    }

    fn configured(&self) -> bool {
        self.vt_api_key.is_some() || self.abuseipdb_key.is_some() || self.otx_api_key.is_some()
    }
}

pub struct ThreatEnricher {
    config: EnrichmentConfig,
    client: Client,
    vt: Url,
    abuse: Url,
    otx: Url,
    lookup: Mutex<()>,
}

impl ThreatEnricher {
    pub fn new(config: EnrichmentConfig) -> Result<Self> {
        Ok(Self {
            config,
            client: Client::builder()
                .redirect(redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(8))
                .build()
                .context("could not create threat intelligence HTTP client")?,
            vt: Url::parse("https://www.virustotal.com/api/v3/")?,
            abuse: Url::parse("https://api.abuseipdb.com/api/v2/")?,
            otx: Url::parse("https://otx.alienvault.com/api/v1/indicators/")?,
            lookup: Mutex::new(()),
        })
    }

    pub async fn enrich(&self, ioc: &str, kind: IocType) -> Result<EnrichmentReport> {
        let ioc = kind.normalize(ioc)?;
        let local_hit = sentinel_core::threat_intel::local_intel(|intel| match kind {
            IocType::Sha256 => intel.matches_hash(&ioc),
            IocType::Ipv4 => ioc.parse::<IpAddr>().is_ok_and(|ip| intel.matches_ip(ip)),
            IocType::Domain => intel.matches_domain(&ioc),
        });
        let mut report = EnrichmentReport {
            ioc,
            ioc_type: kind,
            malicious_votes: 0,
            total_engines: 0,
            reputation_label: if local_hit {
                "Matched local threat intelligence".into()
            } else {
                "No matching indicators".into()
            },
            sources_queried: vec![LOCAL.into()],
            tags: if local_hit {
                vec!["Local IOC match".into()]
            } else {
                vec![]
            },
            ai_assessment: None,
        };
        if !self.config.configured() {
            report.reputation_label.push_str(". Local lookup only. Set VT_API_KEY, ABUSEIPDB_KEY, or OTX_API_KEY to enable online enrichment.");
            return Ok(report);
        }
        if !public_indicator(&report.ioc, kind) {
            report
                .reputation_label
                .push_str(". Private or reserved indicators are checked locally.");
            return Ok(report);
        }

        let (vt, abuse, otx) = tokio::join!(
            self.virustotal(&report.ioc, kind),
            self.abuseipdb(&report.ioc, kind),
            self.otx(&report.ioc, kind),
        );
        let mut unavailable = Vec::new();
        let mut reported = false;
        let mut strong = local_hit;
        for (name, result) in [(VT, vt), (ABUSE, abuse), (OTX, otx)] {
            match result {
                Ok(Some(evidence)) => {
                    report.sources_queried.push(name.into());
                    report.malicious_votes =
                        report.malicious_votes.saturating_add(evidence.malicious);
                    report.total_engines = report.total_engines.saturating_add(evidence.total);
                    strong |= evidence.high_confidence;
                    reported |= evidence.reported;
                    for tag in evidence.tags {
                        let clean: String =
                            tag.chars().filter(|ch| !ch.is_control()).take(80).collect();
                        if !clean.trim().is_empty()
                            && !report.tags.contains(&clean)
                            && report.tags.len() < 24
                        {
                            report.tags.push(clean);
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => unavailable.push(name),
            }
        }
        report.reputation_label = if strong {
            if local_hit {
                "Matched local threat intelligence"
            } else {
                "Malicious indicators reported"
            }
        } else if reported {
            "Suspicious or community-reported indicators"
        } else if report.sources_queried.len() > 1 {
            "No detections in responding sources"
        } else {
            "External reputation unavailable"
        }
        .into();
        if !unavailable.is_empty() {
            report
                .reputation_label
                .push_str(&format!(". Unavailable: {}", unavailable.join(", ")));
        }
        Ok(report)
    }

    pub async fn enrich_cached(
        &self,
        store: &Arc<AlertStore>,
        analyzer: Option<&ForensicAnalyzer>,
        ioc: &str,
        kind: IocType,
    ) -> Result<EnrichmentReport> {
        let ioc = kind.normalize(ioc)?;
        if !self.config.configured() || !public_indicator(&ioc, kind) {
            return self.enrich(&ioc, kind).await;
        }
        // Serialize misses to prevent concurrent clicks for the same IOC from repeating requests.
        let _guard = self.lookup.lock().await;
        let (db, key) = (Arc::clone(store), ioc.clone());
        if let Some(report) =
            task::spawn_blocking(move || db.get_ioc_enrichment(&key, kind)).await??
        {
            return Ok(report);
        }
        let mut report = self.enrich(&ioc, kind).await?;
        if report.sources_queried.len() > 1 {
            // The model receives derived reputation only. Provider tags and the IOC stay out of its prompt.
            if let Some(analyzer) = analyzer {
                let context = json!({
                    "ioc_type": report.ioc_type,
                    "malicious_votes": report.malicious_votes,
                    "total_engines": report.total_engines,
                    "reputation": report.reputation_label,
                    "sources": report.sources_queried,
                });
                if let Ok(Ok(assessment)) = time::timeout(Duration::from_secs(6),
                    analyzer.complete("Give a one- or two-sentence defensive assessment of the reputation evidence. Distinguish detection votes from community sightings. Do not imply the indicator is safe when sources are incomplete.", &context.to_string(), Some(120))
                ).await {
                    let assessment: String = assessment.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(600).collect();
                    if !assessment.is_empty() {
                        report.ai_assessment = Some(assessment);
                    }
                }
            }
            let (db, saved) = (Arc::clone(store), report.clone());
            task::spawn_blocking(move || db.cache_ioc_enrichment(&saved)).await??;
        }
        Ok(report)
    }

    async fn virustotal(&self, ioc: &str, kind: IocType) -> Result<Option<Evidence>> {
        let Some(key) = &self.config.vt_api_key else {
            return Ok(None);
        };
        let collection = match kind {
            IocType::Sha256 => "files",
            IocType::Ipv4 => "ip_addresses",
            IocType::Domain => "domains",
        };
        let result: Option<VtResponse> = query(
            self.client
                .get(self.vt.join(&format!("{collection}/{ioc}"))?)
                .header("x-apikey", key),
        )
        .await?;
        Ok(Some(result.map_or_else(Evidence::default, |response| {
            let attrs = response.data.attributes;
            let malicious = *attrs.last_analysis_stats.get("malicious").unwrap_or(&0);
            let suspicious = *attrs.last_analysis_stats.get("suspicious").unwrap_or(&0);
            Evidence {
                malicious,
                total: attrs
                    .last_analysis_stats
                    .values()
                    .copied()
                    .fold(0_u32, u32::saturating_add),
                reported: suspicious > 0 || malicious > 0,
                high_confidence: malicious > 0,
                tags: attrs.tags,
            }
        })))
    }

    async fn abuseipdb(&self, ioc: &str, kind: IocType) -> Result<Option<Evidence>> {
        let Some(key) = self
            .config
            .abuseipdb_key
            .as_ref()
            .filter(|_| kind == IocType::Ipv4)
        else {
            return Ok(None);
        };
        let request = self
            .client
            .get(self.abuse.join("check")?)
            .query(&[("ipAddress", ioc), ("maxAgeInDays", "90")])
            .header("Key", key);
        let response: Option<AbuseResponse> = query(request).await?;
        Ok(Some(response.map_or_else(Evidence::default, |response| {
            let data = response.data;
            Evidence {
                reported: data.total_reports > 0 || data.abuse_confidence_score > 0,
                high_confidence: data.abuse_confidence_score >= 75,
                tags: vec![
                    format!(
                        "AbuseIPDB confidence: {}%",
                        data.abuse_confidence_score.min(100)
                    ),
                    format!("AbuseIPDB reports: {}", data.total_reports),
                ],
                ..Evidence::default()
            }
        })))
    }

    async fn otx(&self, ioc: &str, kind: IocType) -> Result<Option<Evidence>> {
        let collection = match kind {
            IocType::Sha256 => "file",
            IocType::Ipv4 => "IPv4",
            IocType::Domain => "domain",
        };
        let mut request = self
            .client
            .get(self.otx.join(&format!("{collection}/{ioc}/general"))?);
        if let Some(key) = &self.config.otx_api_key {
            request = request.header("X-OTX-API-KEY", key);
        }
        let response: Option<OtxResponse> = query(request).await?;
        Ok(Some(response.map_or_else(Evidence::default, |response| {
            let info = response.pulse_info;
            let tags = std::iter::once(format!("OTX pulses: {}", info.count))
                .chain(info.pulses.into_iter().flat_map(|pulse| pulse.tags))
                .take(24)
                .collect();
            Evidence {
                reported: info.count > 0,
                tags,
                ..Evidence::default()
            }
        })))
    }
}

async fn query<T: DeserializeOwned>(request: RequestBuilder) -> Result<Option<T>> {
    let mut response = request
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("threat intelligence request failed")?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        response.status().is_success(),
        "threat intelligence HTTP {}",
        response.status()
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            body.len().saturating_add(chunk.len()) <= MAX_RESPONSE,
            "threat intelligence response was too large"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(Some(
        serde_json::from_slice(&body).context("invalid threat intelligence response")?,
    ))
}

fn public_indicator(ioc: &str, kind: IocType) -> bool {
    match kind {
        IocType::Sha256 => true,
        IocType::Domain => !matches!(
            ioc.rsplit('.').next(),
            Some(
                "local"
                    | "localhost"
                    | "internal"
                    | "test"
                    | "invalid"
                    | "example"
                    | "onion"
                    | "lan"
                    | "home"
                    | "arpa"
            )
        ),
        IocType::Ipv4 => ioc.parse::<Ipv4Addr>().is_ok_and(|ip| {
            let [a, b, _, _] = ip.octets();
            !(a == 0
                || a >= 224
                || ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_documentation()
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && matches!(b, 18 | 19)))
        }),
    }
}

#[derive(Default)]
struct Evidence {
    malicious: u32,
    total: u32,
    reported: bool,
    high_confidence: bool,
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct VtResponse {
    data: VtData,
}
#[derive(Deserialize)]
struct VtData {
    attributes: VtAttributes,
}
#[derive(Deserialize)]
struct VtAttributes {
    #[serde(default)]
    last_analysis_stats: HashMap<String, u32>,
    #[serde(default)]
    tags: Vec<String>,
}
#[derive(Deserialize)]
struct AbuseResponse {
    data: AbuseData,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AbuseData {
    abuse_confidence_score: u32,
    total_reports: u32,
}
#[derive(Deserialize)]
struct OtxResponse {
    pulse_info: PulseInfo,
}
#[derive(Deserialize)]
struct PulseInfo {
    count: u32,
    #[serde(default)]
    pulses: Vec<Pulse>,
}
#[derive(Deserialize)]
struct Pulse {
    #[serde(default)]
    tags: Vec<String>,
}

#[cfg(test)]
mod tests;

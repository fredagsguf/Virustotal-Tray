//! Scans, history and settings. The JSON shapes match version 1, so an upgrade keeps everything.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

pub const HISTORY_LIMIT: usize = 40;
pub const HIT_LIMIT: usize = 12;
const INTERRUPTED: &str = "Interrupted. Scan the file again.";

/// Version 1 wrote `null` for some empty fields.
fn or_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    File,
    Url,
    Ip,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Hashing,
    Checking,
    Uploading,
    Scanning,
    Completed,
    #[default]
    Error,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    #[serde(deserialize_with = "or_default")]
    pub malicious: u32,
    #[serde(deserialize_with = "or_default")]
    pub suspicious: u32,
    #[serde(deserialize_with = "or_default")]
    pub undetected: u32,
    #[serde(deserialize_with = "or_default")]
    pub harmless: u32,
    #[serde(deserialize_with = "or_default")]
    pub timeout: u32,
    #[serde(deserialize_with = "or_default")]
    pub failure: u32,
}

impl Stats {
    pub fn total(&self) -> u32 {
        [self.malicious, self.suspicious, self.undetected, self.harmless, self.timeout, self.failure]
            .iter()
            .fold(0, |sum, n| sum.saturating_add(*n))
    }

    pub fn clean(&self) -> u32 {
        self.undetected.saturating_add(self.harmless)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hit {
    #[serde(deserialize_with = "or_default")]
    pub engine: String,
    #[serde(deserialize_with = "or_default")]
    pub category: String,
    #[serde(deserialize_with = "or_default")]
    pub result: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Pending,
    Error,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Scan {
    #[serde(deserialize_with = "or_default")]
    pub id: String,
    #[serde(deserialize_with = "or_default")]
    pub kind: Kind,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    /// The local path of a file, or the full URL.
    #[serde(deserialize_with = "or_default")]
    pub path: String,
    #[serde(deserialize_with = "or_default")]
    pub sha256: String,
    pub size: Option<u64>,
    #[serde(deserialize_with = "or_default")]
    pub type_description: String,
    #[serde(deserialize_with = "or_default")]
    pub threat_label: String,
    pub status: Status,
    /// "queued" while a rescan waits: the previous report stays on screen.
    #[serde(deserialize_with = "or_default")]
    pub phase: String,
    #[serde(deserialize_with = "or_default")]
    pub source: String,
    #[serde(deserialize_with = "or_default")]
    pub error: String,
    #[serde(deserialize_with = "or_default")]
    pub scanned_at: String,
    #[serde(deserialize_with = "or_default")]
    pub analysis_id: String,
    #[serde(deserialize_with = "or_default")]
    pub watched: bool,
    #[serde(deserialize_with = "or_default")]
    pub stats: Stats,
    #[serde(deserialize_with = "or_default")]
    pub hits: Vec<Hit>,
    /// Upload progress in percent. Only while this process uploads.
    #[serde(skip)]
    pub progress: Option<u8>,
}

impl Scan {
    /// There is a report to show, possibly from before a queued rescan.
    pub fn has_report(&self) -> bool {
        self.status == Status::Completed || (self.rescan_queued() && self.stats.total() > 0)
    }

    pub fn rescan_queued(&self) -> bool {
        self.status == Status::Scanning && self.phase == "queued"
    }

    pub fn active(&self) -> bool {
        !matches!(self.status, Status::Completed | Status::Error)
    }

    pub fn verdict(&self) -> Verdict {
        if self.status == Status::Error {
            Verdict::Error
        } else if !self.has_report() {
            Verdict::Pending
        } else if self.stats.malicious > 0 {
            Verdict::Malicious
        } else if self.stats.suspicious > 0 {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        }
    }

    /// The identifier VirusTotal knows this item by, if it is safe to put in a URL path.
    pub fn api_id(&self) -> Option<&str> {
        let id = match self.kind {
            Kind::Ip => &self.id,
            _ => &self.sha256,
        };
        let ok = match self.kind {
            Kind::Ip => id.parse::<std::net::IpAddr>().is_ok(),
            _ => id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        };
        ok.then_some(id.as_str())
    }

    pub fn report_url(&self) -> Option<String> {
        let page = match self.kind {
            Kind::File => "file",
            Kind::Url => "url",
            Kind::Ip => "ip-address",
        };
        Some(format!("https://www.virustotal.com/gui/{page}/{}", self.api_id()?))
    }

    pub fn copy_text(&self) -> Option<&str> {
        match self.kind {
            Kind::Url if !self.path.is_empty() => Some(&self.path),
            _ => self.api_id(),
        }
    }

    pub fn fail(&mut self, message: impl Into<String>) {
        self.status = Status::Error;
        self.phase.clear();
        self.analysis_id.clear();
        self.progress = None;
        self.error = message.into();
    }
}

/// Reads history leniently: one bad entry does not lose the others.
pub fn parse_history(text: &str) -> Result<Vec<Scan>, serde_json::Error> {
    let items = match serde_json::from_str(text)? {
        Value::Array(items) => items,
        // PowerShell writes a one-item list as a bare object in some paths.
        item @ Value::Object(_) => vec![item],
        _ => Vec::new(),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<Scan>(item).ok())
        .filter_map(|mut scan| {
            if scan.id.is_empty() {
                scan.id = scan.sha256.clone();
            }
            if scan.id.is_empty() {
                return None;
            }
            match scan.status {
                Status::Hashing | Status::Checking | Status::Uploading => scan.fail(INTERRUPTED),
                Status::Scanning if scan.phase == "queued" => {
                    scan.status = Status::Completed;
                    scan.phase.clear();
                    scan.analysis_id.clear();
                }
                Status::Scanning if scan.analysis_id.is_empty() => scan.fail(INTERRUPTED),
                _ => {}
            }
            Some(scan)
        })
        .take(HISTORY_LIMIT)
        .collect())
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    #[serde(deserialize_with = "or_default")]
    pub api_key_protected: String,
    /// Plain-text key from old versions. Read once, encrypted, never written.
    #[serde(deserialize_with = "or_default", skip_serializing)]
    pub api_key: String,
    #[serde(deserialize_with = "or_default")]
    pub watch_downloads: bool,
    #[serde(deserialize_with = "or_default")]
    pub notify_flagged: bool,
}

pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Days since 1970-01-01 in the proleptic Gregorian calendar.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

pub fn format_iso(secs: i64) -> String {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest / 60 % 60, rest % 60)
}

/// Parses `2026-10-16T17:46:37.1234567+02:00` (version 1) and the `Z` form.
pub fn parse_iso(text: &str) -> Option<i64> {
    let num = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let days = days_from_civil(num(0..4)?, num(5..7)?, num(8..10)?);
    let secs = days * 86_400 + num(11..13)? * 3600 + num(14..16)? * 60 + num(17..19)?;
    let tail = text.get(19..)?;
    let offset = match tail.find(['+', '-']) {
        Some(at) => {
            let sign = if tail.as_bytes()[at] == b'-' { -1 } else { 1 };
            let hours: i64 = tail.get(at + 1..at + 3)?.parse().ok()?;
            let minutes: i64 = tail.get(at + 4..at + 6)?.parse().ok()?;
            sign * (hours * 3600 + minutes * 60)
        }
        None => 0,
    };
    Some(secs - offset)
}

pub fn format_ago(iso: &str, now: i64) -> String {
    let Some(then) = parse_iso(iso) else { return String::new() };
    match (now - then) / 60 {
        i64::MIN..=0 => "just now".into(),
        m @ 1..60 => format!("{m}m ago"),
        m @ 60..1440 => format!("{}h ago", m / 60),
        m => format!("{}d ago", m / 1440),
    }
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 3] = ["KB", "MB", "GB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < 2 {
        value /= 1024.0;
        unit += 1;
    }
    let digits = usize::from(value < 10.0 || unit == 2);
    format!("{value:.digits$} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trip() {
        for secs in [0, 951_782_400, 1_792_166_797, 4_102_444_799] {
            assert_eq!(parse_iso(&format_iso(secs)), Some(secs));
        }
        assert_eq!(parse_iso("2026-10-16T17:46:37.1234567+02:00"), parse_iso("2026-10-16T15:46:37Z"));
        assert_eq!(parse_iso("nope"), None);
        assert_eq!(format_ago("2026-10-16T15:46:37Z", parse_iso("2026-10-16T18:00:00Z").unwrap()), "2h ago");
    }

    #[test]
    fn sizes() {
        assert_eq!(format_size(900), "900 B");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(48 * 1024 * 1024), "48 MB");
        assert_eq!(format_size(3 << 30), "3.0 GB");
    }

    #[test]
    fn version_1_history() {
        let sha = "ab".repeat(32);
        let text = format!(
            r#"[{{"sha256":"{sha}","name":"a.bin","status":"uploading","size":null,"hits":null,
                 "stats":{{"malicious":1,"suspicious":0,"undetected":0,"harmless":0,"timeout":0,"failure":0}}}},
                {{"status":"completed"}}, 5,
                {{"id":"8.8.8.8","kind":"ip","status":"scanning","phase":"queued","analysisId":"x"}},
                {{"id":"{sha}","kind":"url","path":"https://a.example/","sha256":"{sha}","status":"completed"}}]"#
        );
        let scans = parse_history(&text).unwrap();
        assert_eq!(scans.len(), 3);
        assert_eq!((scans[0].status, scans[0].stats.malicious), (Status::Error, 1));
        assert_eq!(scans[0].error, INTERRUPTED);
        assert_eq!((scans[1].status, scans[1].analysis_id.as_str()), (Status::Completed, ""));
        assert_eq!(scans[2].copy_text(), Some("https://a.example/"));
        let again = parse_history(&serde_json::to_string(&scans).unwrap()).unwrap();
        assert_eq!(again, scans);
    }

    #[test]
    fn unsafe_ids_never_reach_a_url() {
        let mut scan = Scan { sha256: "../../x".into(), ..Default::default() };
        assert_eq!(scan.report_url(), None);
        scan.kind = Kind::Ip;
        scan.id = "8.8.8.8/../x".into();
        assert_eq!(scan.report_url(), None);
        scan.id = "2001:db8::1".into();
        assert!(scan.report_url().unwrap().ends_with("/ip-address/2001:db8::1"));
    }

    #[test]
    fn plain_key_is_not_written() {
        let settings: Settings = serde_json::from_str(r#"{"apiKey":"secret","watchDownloads":true}"#).unwrap();
        assert_eq!(settings.api_key, "secret");
        let text = serde_json::to_string(&settings).unwrap();
        assert!(!text.contains("secret") && text.contains("apiKeyProtected"));
    }
}

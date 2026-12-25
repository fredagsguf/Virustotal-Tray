//! The VirusTotal v3 API: request shapes, response parsing and the scan pipeline.
//! The transport is a trait, so the pipeline runs in tests without a network.

use crate::model::{HIT_LIMIT, Hit, Kind, Scan, Stats, Status};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};
use url::Url;

pub const MB: u64 = 1024 * 1024;
pub const MAX_FILE: u64 = 650 * MB;
pub const ASK_ABOVE: u64 = 200 * MB;
const DIRECT_UPLOAD: u64 = 32 * MB;
pub const KEY_REJECTED: &str = "API key was rejected.";

pub struct Response {
    pub status: u32,
    pub body: Vec<u8>,
}

pub enum Body<'a> {
    None,
    Form(String),
    File { file: File, len: u64, name: &'a str, progress: &'a mut dyn FnMut(u8) },
}

pub trait Http {
    /// The API key belongs to the transport, so it cannot leak into logs or errors here.
    fn send(&self, method: &str, url: &str, body: Body) -> io::Result<Response>;
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct ApiError {
    error: ApiMessage,
}

#[derive(Deserialize)]
struct ApiMessage {
    message: String,
}

#[derive(Deserialize)]
struct Submitted {
    id: String,
}

#[derive(Deserialize)]
struct Object<T> {
    attributes: T,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Report {
    last_analysis_stats: Option<Stats>,
    last_analysis_results: Option<HashMap<String, EngineResult>>,
    type_description: Option<String>,
    popular_threat_classification: Option<Classification>,
    size: Option<u64>,
    country: Option<String>,
    as_owner: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Classification {
    suggested_threat_label: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct EngineResult {
    engine_name: Option<String>,
    category: Option<String>,
    result: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Analysis {
    status: String,
    stats: Option<Stats>,
    results: Option<HashMap<String, EngineResult>>,
}

fn data<T: DeserializeOwned>(response: &Response) -> io::Result<T> {
    serde_json::from_slice::<Envelope<T>>(&response.body)
        .map(|envelope| envelope.data)
        .map_err(|_| io::Error::other("VirusTotal sent a reply the app could not read."))
}

/// VirusTotal's own message for a failed request, or a plain one for the status.
pub fn error_text(response: &Response) -> String {
    match response.status {
        401 | 403 => return KEY_REJECTED.into(),
        429 => return "VirusTotal rate limit. Wait a minute and scan again.".into(),
        _ => {}
    }
    match serde_json::from_slice::<ApiError>(&response.body) {
        Ok(body) if !body.error.message.is_empty() => body.error.message,
        _ if response.status == 404 => "Not found".into(),
        _ => format!("VirusTotal returned {}.", response.status),
    }
}

fn top_hits(results: HashMap<String, EngineResult>) -> Vec<Hit> {
    let mut hits: Vec<Hit> = results
        .into_iter()
        .filter_map(|(key, value)| {
            let category = value.category.filter(|c| c == "malicious" || c == "suspicious")?;
            Some(Hit { engine: value.engine_name.unwrap_or(key), category, result: value.result.unwrap_or_default() })
        })
        .collect();
    // "malicious" sorts before "suspicious".
    hits.sort_by(|a, b| (&a.category, a.engine.to_lowercase()).cmp(&(&b.category, b.engine.to_lowercase())));
    hits.truncate(HIT_LIMIT);
    hits
}

fn apply_report(scan: &mut Scan, report: Report) {
    scan.stats = report.last_analysis_stats.unwrap_or_default();
    scan.hits = top_hits(report.last_analysis_results.unwrap_or_default());
    scan.threat_label = report.popular_threat_classification.and_then(|c| c.suggested_threat_label).unwrap_or_default();
    match scan.kind {
        Kind::File => {
            scan.type_description = report.type_description.unwrap_or_default();
            scan.size = report.size.or(scan.size);
        }
        Kind::Url => scan.type_description = "URL".into(),
        Kind::Ip => {
            let parts = [Some("IP address".to_string()), report.country, report.as_owner];
            scan.type_description = parts.into_iter().flatten().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" · ");
        }
    }
    finish(scan);
}

fn finish(scan: &mut Scan) {
    scan.status = Status::Completed;
    scan.phase.clear();
    scan.error.clear();
    scan.analysis_id.clear();
    scan.progress = None;
}

fn apply_analysis(scan: &mut Scan, analysis: Analysis) {
    let done = analysis.status == "completed";
    let stats = analysis.stats.unwrap_or_default();
    if done || stats.total() > 0 {
        scan.stats = stats;
        scan.hits = top_hits(analysis.results.unwrap_or_default());
        scan.phase = "running".into();
    }
    if done {
        finish(scan);
    }
}

/// The large-file upload address comes from a response, so check where it points before the
/// file and the key go there. VirusTotal has handed out `http://` links; those are upgraded.
pub fn upload_url(text: &str) -> Option<String> {
    let mut url = Url::parse(text).ok()?;
    let host = url.host_str()?;
    if host != "virustotal.com" && !host.ends_with(".virustotal.com") {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() || !matches!(url.port_or_known_default(), Some(80 | 443)) {
        return None;
    }
    match url.scheme() {
        "https" => {}
        "http" => url.set_scheme("https").ok()?,
        _ => return None,
    }
    url.set_port(None).ok()?;
    Some(url.into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_text(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

fn sha256_file(file: &mut File, len: u64, progress: &mut dyn FnMut(u8)) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; MB as usize];
    let (mut read, mut shown) = (0u64, 0u8);
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        read += n as u64;
        let percent = percent(read, len);
        if percent >= shown.saturating_add(5) {
            shown = percent;
            progress(percent);
        }
    }
    Ok(hex(&hasher.finalize()))
}

pub fn percent(done: u64, total: u64) -> u8 {
    (done.min(total) * 100).checked_div(total).unwrap_or(0) as u8
}

/// What the pipeline tells the window.
pub enum Event {
    /// Insert the scan, or replace the entry with this id.
    Update {
        replaces: String,
        scan: Box<Scan>,
    },
    /// The scan left the pipeline with a verdict or an error: update, then maybe notify.
    Finished {
        replaces: String,
        scan: Box<Scan>,
    },
    Progress {
        id: String,
        percent: u8,
    },
    Notice(String),
    /// This worker took one job off its queue and is done with it.
    JobDone,
}

pub struct Pipeline<'a> {
    pub http: &'a dyn Http,
    pub base: &'a str,
    pub emit: &'a dyn Fn(Event),
}

enum Stop {
    Api(String),
    Io(io::Error),
}

impl Stop {
    fn text(self) -> String {
        match self {
            Stop::Api(message) => message,
            Stop::Io(error) => error.to_string(),
        }
    }
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Stop::Io(error)
    }
}

impl Pipeline<'_> {
    fn update(&self, scan: &Scan) {
        self.replace(&scan.id, scan);
    }

    fn replace(&self, old: &str, scan: &Scan) {
        (self.emit)(Event::Update { replaces: old.into(), scan: Box::new(scan.clone()) });
    }

    fn call(&self, method: &str, path: &str, body: Body) -> Result<Response, Stop> {
        let response = self.http.send(method, &format!("{}/{path}", self.base), body)?;
        if response.status == 200 { Ok(response) } else { Err(Stop::Api(error_text(&response))) }
    }

    /// `None` when VirusTotal has no report yet.
    fn lookup(&self, path: &str) -> Result<Option<Report>, Stop> {
        let response = self.http.send("GET", &format!("{}/{path}", self.base), Body::None)?;
        match response.status {
            200 => Ok(Some(data::<Object<Report>>(&response)?.attributes)),
            404 => Ok(None),
            _ => Err(Stop::Api(error_text(&response))),
        }
    }

    fn end(&self, scan: &mut Scan, result: Result<(), Stop>) {
        match result {
            Ok(()) => (self.emit)(Event::Notice(String::new())),
            Err(stop) => {
                let message = stop.text();
                if message == KEY_REJECTED {
                    (self.emit)(Event::Notice(message.clone()));
                }
                scan.fail(message);
            }
        }
        let scan = Box::new(scan.clone());
        let replaces = scan.id.clone();
        (self.emit)(if scan.active() { Event::Update { replaces, scan } } else { Event::Finished { replaces, scan } });
    }

    pub fn file(&self, mut scan: Scan) {
        self.update(&scan);
        let result = self.file_steps(&mut scan);
        self.end(&mut scan, result);
    }

    fn file_steps(&self, scan: &mut Scan) -> Result<(), Stop> {
        let mut file = open_shared(Path::new(&scan.path))?;
        let len = file.metadata()?.len();
        scan.size = Some(len);
        if len > MAX_FILE {
            return Err(Stop::Api("VirusTotal accepts files up to 650 MB.".into()));
        }
        let temporary = scan.id.clone();
        let progress = &mut |percent| (self.emit)(Event::Progress { id: temporary.clone(), percent });
        scan.sha256 = sha256_file(&mut file, len, progress)?;
        scan.id = scan.sha256.clone();
        scan.status = Status::Checking;
        self.replace(&temporary, scan);

        if let Some(report) = self.lookup(&format!("files/{}", scan.sha256))? {
            scan.source = "known".into();
            apply_report(scan, report);
            return Ok(());
        }

        scan.status = Status::Uploading;
        self.update(scan);
        let target = if len > DIRECT_UPLOAD {
            let text: String = data(&self.call("GET", "files/upload_url", Body::None)?)?;
            upload_url(&text).ok_or_else(|| Stop::Api("VirusTotal returned an unexpected upload URL.".into()))?
        } else {
            format!("{}/files", self.base)
        };
        io::Seek::rewind(&mut file)?;
        let id = scan.id.clone();
        let progress = &mut |percent| (self.emit)(Event::Progress { id: id.clone(), percent });
        let response = self.http.send("POST", &target, Body::File { file, len, name: &scan.name, progress })?;
        if response.status != 200 {
            return Err(Stop::Api(error_text(&response)));
        }
        scan.source = "uploaded".into();
        self.submitted(scan, &response)
    }

    fn submitted(&self, scan: &mut Scan, response: &Response) -> Result<(), Stop> {
        scan.analysis_id = data::<Submitted>(response)?.id;
        scan.status = Status::Scanning;
        scan.progress = None;
        Ok(())
    }

    pub fn indicator(&self, mut scan: Scan) {
        self.update(&scan);
        let result = self.indicator_steps(&mut scan);
        self.end(&mut scan, result);
    }

    fn indicator_steps(&self, scan: &mut Scan) -> Result<(), Stop> {
        let id = scan.api_id().ok_or_else(|| Stop::Api("Enter a URL or an IP address.".into()))?.to_string();
        let path = if scan.kind == Kind::Url { format!("urls/{id}") } else { format!("ip_addresses/{id}") };
        if let Some(report) = self.lookup(&path)? {
            scan.source = "known".into();
            apply_report(scan, report);
            return Ok(());
        }
        scan.status = Status::Scanning;
        self.update(scan);
        let response = if scan.kind == Kind::Url {
            let form = url::form_urlencoded::Serializer::new(String::new()).append_pair("url", &scan.path).finish();
            self.call("POST", "urls", Body::Form(form))?
        } else {
            self.call("POST", &format!("{path}/analyse"), Body::None)?
        };
        scan.source = "submitted".into();
        self.submitted(scan, &response)
    }

    /// Asks for a fresh analysis. The previous report stays visible until the new one is ready.
    pub fn rescan(&self, mut scan: Scan) {
        match self.rescan_steps(&mut scan) {
            Ok(()) => self.end(&mut scan, Ok(())),
            Err(stop) => {
                // The rescan failed, not the report that is already there.
                (self.emit)(Event::Notice(stop.text()));
                finish(&mut scan);
                self.update(&scan);
            }
        }
    }

    fn rescan_steps(&self, scan: &mut Scan) -> Result<(), Stop> {
        let id = scan.api_id().ok_or_else(|| Stop::Api("This item cannot be scanned again.".into()))?;
        let collection = match scan.kind {
            Kind::File => "files",
            Kind::Url => "urls",
            Kind::Ip => "ip_addresses",
        };
        let response = self.call("POST", &format!("{collection}/{id}/analyse"), Body::None)?;
        self.submitted(scan, &response)?;
        scan.phase = "queued".into();
        Ok(())
    }

    /// Checks one running analysis. A failed check is not a failed scan: the next poll retries.
    pub fn poll(&self, mut scan: Scan) -> io::Result<()> {
        let id: String = url::form_urlencoded::byte_serialize(scan.analysis_id.as_bytes()).collect();
        let response = self.http.send("GET", &format!("{}/analyses/{id}", self.base), Body::None)?;
        if response.status != 200 {
            if matches!(response.status, 401 | 403) {
                (self.emit)(Event::Notice(KEY_REJECTED.into()));
            }
            return Err(io::Error::other(error_text(&response)));
        }
        apply_analysis(&mut scan, data::<Object<Analysis>>(&response)?.attributes);
        self.end(&mut scan, Ok(()));
        Ok(())
    }
}

/// Opens a file that another program may still have open.
fn open_shared(path: &Path) -> io::Result<File> {
    // std already shares read, write and delete on Windows.
    File::open(path)
}

/// Decides when a new download is complete: its size was the same and above zero twice.
#[derive(Default)]
pub struct Downloads {
    pending: HashMap<String, (String, u64)>,
    seen: HashMap<String, u64>,
}

impl Downloads {
    pub fn add(&mut self, path: String) {
        let name = path.rsplit(['\\', '/']).next().unwrap_or_default().to_lowercase();
        const PARTIAL: [&str; 7] = [".crdownload", ".tmp", ".part", ".partial", ".download", ".opdownload", ".fdmdownload"];
        if name.is_empty() || name == "desktop.ini" || name == "thumbs.db" || PARTIAL.iter().any(|suffix| name.ends_with(suffix)) {
            return;
        }
        self.pending.entry(path.to_lowercase()).or_insert((path, 0));
    }

    pub fn waiting(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// `size_of` returns `None` when the path is gone or is a folder.
    pub fn settle(&mut self, size_of: impl Fn(&str) -> Option<u64>) -> Vec<String> {
        let mut ready = Vec::new();
        let seen = &mut self.seen;
        self.pending.retain(|key, (path, last)| {
            let Some(size) = size_of(path) else { return false };
            if size == 0 || size != *last {
                *last = size;
                return true;
            }
            // The same file is reported several times; a new file under an old name is not.
            if seen.insert(key.clone(), size) != Some(size) {
                ready.push(path.clone());
            }
            false
        });
        ready.sort();
        ready
    }
}

/// Spaces out the polls: one request every 20 seconds, taking turns between scans.
#[derive(Default)]
pub struct Poller {
    last: Option<Instant>,
    turn: usize,
}

impl Poller {
    pub const EVERY: Duration = Duration::from_secs(20);

    pub fn next<'a>(&mut self, now: Instant, scans: &'a [Scan]) -> Option<&'a Scan> {
        if self.last.is_some_and(|last| now.duration_since(last) < Self::EVERY - Duration::from_millis(500)) {
            return None;
        }
        let waiting: Vec<&Scan> = scans.iter().filter(|s| polls(s)).collect();
        let scan = *waiting.get(self.turn % waiting.len().max(1))?;
        self.turn = self.turn.wrapping_add(1);
        self.last = Some(now);
        Some(scan)
    }
}

pub fn polls(scan: &Scan) -> bool {
    scan.status == Status::Scanning && !scan.analysis_id.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Write;

    struct Fake {
        replies: RefCell<Vec<(&'static str, u32, String)>>,
        calls: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(replies: &[(&'static str, u32, &str)]) -> Self {
            let replies = replies.iter().map(|(call, status, body)| (*call, *status, body.to_string())).collect();
            Fake { replies: RefCell::new(replies), calls: RefCell::default() }
        }
    }

    impl Http for Fake {
        fn send(&self, method: &str, url: &str, body: Body) -> io::Result<Response> {
            let call = format!("{method} {}", url.trim_start_matches("https://vt"));
            let extra = match body {
                Body::None => String::new(),
                Body::Form(form) => format!(" {form}"),
                Body::File { mut file, len, name, progress } => {
                    let mut text = Vec::new();
                    file.read_to_end(&mut text)?;
                    assert_eq!(text.len() as u64, len);
                    progress(100);
                    format!(" {name}")
                }
            };
            self.calls.borrow_mut().push(call.clone() + &extra);
            let (expected, status, body) = self.replies.borrow_mut().remove(0);
            assert!(call.starts_with(expected), "{call} is not {expected}");
            Ok(Response { status, body: body.into_bytes() })
        }
    }

    fn run(http: &Fake, job: impl FnOnce(&Pipeline)) -> Vec<Event> {
        let events = RefCell::new(Vec::new());
        job(&Pipeline { http, base: "https://vt", emit: &|event| events.borrow_mut().push(event) });
        events.into_inner()
    }

    fn finished(events: &[Event]) -> &Scan {
        events
            .iter()
            .find_map(|event| match event {
                Event::Finished { scan, .. } => Some(&**scan),
                _ => None,
            })
            .expect("a finished scan")
    }

    fn sample(name: &str) -> Scan {
        let path = std::env::temp_dir().join(format!("vt-tray-{}-{name}", std::process::id()));
        File::create(&path).unwrap().write_all(b"abc").unwrap();
        Scan { id: "new-1".into(), name: name.into(), path: path.to_str().unwrap().into(), status: Status::Hashing, ..Default::default() }
    }

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const REPORT: &str = r#"{"data":{"attributes":{"type_description":"Text","size":3,
        "popular_threat_classification":{"suggested_threat_label":"trojan.test"},
        "last_analysis_stats":{"malicious":1,"suspicious":1,"undetected":3,"type-unsupported":9},
        "last_analysis_results":{
          "B":{"engine_name":"Beta","category":"suspicious","result":"Maybe"},
          "C":{"engine_name":"Clean","category":"undetected","result":null},
          "A":{"engine_name":"Zeta","category":"malicious","result":"Trojan"}}}}}"#;

    #[test]
    fn known_file() {
        let http = Fake::new(&[("GET /files/ba7816", 200, REPORT)]);
        let scan = sample("known.txt");
        let events = run(&http, |p| p.file(scan));
        let scan = finished(&events);
        assert_eq!((scan.id.as_str(), scan.sha256.as_str()), (ABC, ABC));
        assert_eq!((scan.source.as_str(), scan.threat_label.as_str(), scan.stats.total()), ("known", "trojan.test", 5));
        assert_eq!(scan.hits.iter().map(|h| h.engine.as_str()).collect::<Vec<_>>(), ["Zeta", "Beta"]);
        assert!(events.iter().any(|e| matches!(e, Event::Update { replaces, scan } if replaces == "new-1" && scan.id == ABC)));
    }

    #[test]
    fn new_file_is_uploaded_then_polled() {
        let http = Fake::new(&[
            ("GET /files/", 404, "{}"),
            ("POST /files", 200, r#"{"data":{"id":"an/1=="}}"#),
            ("GET /analyses/an%2F1%3D%3D", 200, r#"{"data":{"attributes":{"status":"queued","stats":{"malicious":0}}}}"#),
            ("GET /analyses/", 200, r#"{"data":{"attributes":{"status":"completed","stats":{"harmless":7}}}}"#),
        ]);
        let scan = sample("new.txt");
        let events = run(&http, |p| p.file(scan));
        let Some(Event::Update { scan, .. }) = events.last() else { panic!("still scanning") };
        assert_eq!((scan.status, scan.source.as_str(), scan.analysis_id.as_str()), (Status::Scanning, "uploaded", "an/1=="));
        let scan = (**scan).clone();
        let events = run(&http, |p| p.poll(scan.clone()).unwrap());
        assert!(!events.iter().any(|e| matches!(e, Event::Finished { .. })));
        let events = run(&http, |p| p.poll(scan).unwrap());
        assert_eq!(finished(&events).stats.clean(), 7);
    }

    #[test]
    fn errors_stop_the_scan() {
        let http = Fake::new(&[("GET /files/", 401, r#"{"error":{"message":"Wrong API key"}}"#)]);
        let scan = sample("denied.txt");
        let events = run(&http, |p| p.file(scan));
        assert_eq!(finished(&events).error, KEY_REJECTED);
        assert!(events.iter().any(|e| matches!(e, Event::Notice(text) if text == KEY_REJECTED)));

        let http = Fake::new(&[]);
        let mut scan = sample("gone.txt");
        scan.path.push_str(".missing");
        assert_eq!(finished(&run(&http, |p| p.file(scan))).status, Status::Error);
    }

    #[test]
    fn unknown_url_is_submitted() {
        let http = Fake::new(&[("GET /urls/", 404, ""), ("POST /urls", 200, r#"{"data":{"id":"u1"}}"#)]);
        let value = "https://example.com/?a=1&b=2";
        let sha = sha256_text(value);
        let scan = Scan { id: sha.clone(), sha256: sha, kind: Kind::Url, path: value.into(), ..Default::default() };
        run(&http, |p| p.indicator(scan));
        assert_eq!(http.calls.borrow()[1], "POST /urls url=https%3A%2F%2Fexample.com%2F%3Fa%3D1%26b%3D2");
    }

    #[test]
    fn rescan_keeps_the_old_report_until_done() {
        let http = Fake::new(&[
            ("POST /ip_addresses/8.8.8.8/analyse", 200, r#"{"data":{"id":"r1"}}"#),
            ("GET /analyses/r1", 200, r#"{"data":{"attributes":{"status":"queued"}}}"#),
        ]);
        let stats = Stats { malicious: 2, ..Default::default() };
        let scan = Scan { id: "8.8.8.8".into(), kind: Kind::Ip, status: Status::Scanning, stats, ..Default::default() };
        let events = run(&http, |p| p.rescan(scan));
        let Some(Event::Update { scan, .. }) = events.last() else { panic!() };
        assert!(scan.has_report() && polls(scan));
        let events = run(&http, |p| p.poll((**scan).clone()).unwrap());
        let Some(Event::Update { scan, .. }) = events.last() else { panic!() };
        assert_eq!((scan.stats.malicious, scan.phase.as_str()), (2, "queued"));
    }

    #[test]
    fn upload_urls() {
        assert_eq!(upload_url("http://www.virustotal.com/_ah/upload/x/").unwrap(), "https://www.virustotal.com/_ah/upload/x/");
        assert!(upload_url("https://bigfiles.virustotal.com/_ah/upload/x").is_some());
        for bad in [
            "https://evil.example/upload",
            "https://user:pass@www.virustotal.com/upload",
            "https://virustotal.com.evil.example/",
            "https://notvirustotal.com/",
            "https://www.virustotal.com:8443/",
            "ftp://www.virustotal.com/",
        ] {
            assert_eq!(upload_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn downloads_settle() {
        let mut downloads = Downloads::default();
        for name in ["a.exe", "a.exe.crdownload", "desktop.ini", "b.PART"] {
            downloads.add(format!("C:\\d\\{name}"));
        }
        assert_eq!(downloads.pending.len(), 1);
        assert!(downloads.settle(|_| Some(0)).is_empty());
        assert!(downloads.settle(|_| Some(5)).is_empty());
        assert!(downloads.settle(|_| Some(9)).is_empty());
        assert_eq!(downloads.settle(|_| Some(9)), ["C:\\d\\a.exe"]);
        assert!(!downloads.waiting());
        downloads.add("C:\\d\\A.exe".into());
        downloads.settle(|_| Some(9));
        assert!(downloads.settle(|_| Some(9)).is_empty(), "same file again");
        downloads.add("C:\\d\\gone".into());
        assert!(downloads.settle(|_| None).is_empty() && !downloads.waiting());
    }

    #[test]
    fn polls_take_turns() {
        let scan = |id: &str| Scan { id: id.into(), analysis_id: "x".into(), status: Status::Scanning, ..Default::default() };
        let scans = [scan("a"), scan("b")];
        let (mut poller, start) = (Poller::default(), Instant::now());
        assert_eq!(poller.next(start, &scans).unwrap().id, "a");
        assert!(poller.next(start + Duration::from_secs(5), &scans).is_none());
        assert_eq!(poller.next(start + Poller::EVERY, &scans).unwrap().id, "b");
        assert!(poller.next(start + Poller::EVERY * 3, &[]).is_none());
    }
}

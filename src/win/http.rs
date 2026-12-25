//! HTTPS through WinHTTP: the system proxy, certificate store and TLS settings apply, and no
//! TLS library has to ship with the app.

use crate::api::{Body, Http, Response, percent};
use std::ffi::c_void;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use url::Url;
use windows::Win32::Networking::WinHttp::*;
use windows::core::{HSTRING, PCWSTR, w};

/// No real reply comes close; this only stops a broken server from filling the memory.
const MAX_REPLY: usize = 32 * 1024 * 1024;
const BOUNDARY: &str = "----VirusTotalTrayFormBoundary7d1f0c5a9e";

struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void) -> io::Result<Self> {
        if raw.is_null() { Err(explain(windows::core::Error::from_thread())) } else { Ok(Handle(raw)) }
    }

    fn set(&self, option: u32, value: u32) -> windows::core::Result<()> {
        unsafe { WinHttpSetOption(Some(self.0), option, Some(&value.to_ne_bytes())) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { _ = WinHttpCloseHandle(self.0) };
    }
}

// WinHTTP handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

pub struct Client {
    session: Handle,
    key: Arc<Mutex<String>>,
}

impl Client {
    pub fn new(key: Arc<Mutex<String>>) -> io::Result<Self> {
        let agent = HSTRING::from(concat!("VirusTotal-Tray/", env!("CARGO_PKG_VERSION")));
        let session = unsafe { WinHttpOpen(&agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0) };
        let session = Handle::new(session)?;
        let tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if session.set(WINHTTP_OPTION_SECURE_PROTOCOLS, tls12 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3).is_err() {
            // Windows 10 before TLS 1.3 support.
            session.set(WINHTTP_OPTION_SECURE_PROTOCOLS, tls12).map_err(explain)?;
        }
        // Reports are large JSON documents that compress about ten to one. Both are optional.
        _ = session.set(WINHTTP_OPTION_DECOMPRESSION, WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE);
        _ = session.set(WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_PROTOCOL_FLAG_HTTP2);
        // The last wait is long: after a large upload the reply takes a while.
        unsafe { WinHttpSetTimeouts(session.0, 15_000, 30_000, 120_000, 300_000) }.map_err(explain)?;
        Ok(Client { session, key })
    }
}

impl Http for Client {
    fn send(&self, method: &str, url: &str, body: Body) -> io::Result<Response> {
        let url = Url::parse(url).map_err(io::Error::other)?;
        let secure = url.scheme() == "https";
        if !secure && !cfg!(feature = "dev") {
            return Err(io::Error::other("Refused to send the API key without encryption."));
        }
        let host = HSTRING::from(url.host_str().unwrap_or_default());
        let port = url.port_or_known_default().unwrap_or(443);
        let target = HSTRING::from(url.query().map_or(url.path().to_string(), |q| format!("{}?{q}", url.path())));

        let mut headers = format!("x-apikey: {}\r\nAccept: application/json\r\n", self.key.lock().unwrap());
        let (mut head, mut tail) = (Vec::new(), Vec::new());
        let mut upload = None;
        match body {
            Body::None => {}
            Body::Form(form) => {
                headers += "Content-Type: application/x-www-form-urlencoded\r\n";
                head = form.into_bytes();
            }
            Body::File { file, len, name, progress } => {
                headers += &format!("Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n");
                let name = name.replace(['"', '\r', '\n'], "_");
                head = format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )
                .into_bytes();
                tail = format!("\r\n--{BOUNDARY}--\r\n").into_bytes();
                upload = Some((file, len, progress));
            }
        }
        let total = head.len() as u64 + upload.as_ref().map_or(0, |u| u.1) + tail.len() as u64;
        let total = u32::try_from(total).map_err(io::Error::other)?;

        unsafe {
            let connection = Handle::new(WinHttpConnect(self.session.0, &host, port, 0))?;
            let flags = if secure { WINHTTP_FLAG_SECURE } else { WINHTTP_OPEN_REQUEST_FLAGS(0) };
            let verb = HSTRING::from(method);
            let request = WinHttpOpenRequest(connection.0, &verb, &target, PCWSTR::null(), PCWSTR::null(), std::ptr::null(), flags);
            let request = Handle::new(request)?;
            // The API does not redirect. Following one could carry the key to another host.
            request.set(WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER).map_err(explain)?;
            let headers: Vec<u16> = headers.encode_utf16().collect();
            WinHttpSendRequest(request.0, Some(&headers), None, 0, total, 0).map_err(explain)?;
            write(&request, &head)?;
            if let Some((mut file, len, progress)) = upload {
                send_file(&request, &mut file, len, progress)?;
            }
            write(&request, &tail)?;
            WinHttpReceiveResponse(request.0, std::ptr::null_mut()).map_err(explain)?;
            Ok(Response { status: status(&request)?, body: read(&request)? })
        }
    }
}

fn send_file(request: &Handle, file: &mut impl Read, len: u64, progress: &mut dyn FnMut(u8)) -> io::Result<()> {
    let mut buffer = vec![0u8; 256 * 1024];
    let (mut sent, mut shown) = (0u64, 0u8);
    progress(0);
    while sent < len {
        let want = buffer.len().min((len - sent) as usize);
        let n = file.read(&mut buffer[..want])?;
        if n == 0 {
            return Err(io::Error::other("The file changed during the upload. Scan it again."));
        }
        write(request, &buffer[..n])?;
        sent += n as u64;
        let now = percent(sent, len);
        if now > shown {
            shown = now;
            progress(now);
        }
    }
    Ok(())
}

fn write(request: &Handle, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let mut written = 0;
        unsafe { WinHttpWriteData(request.0, Some(data.as_ptr().cast()), data.len() as u32, &mut written) }.map_err(explain)?;
        data = &data[(written as usize).min(data.len())..];
    }
    Ok(())
}

fn status(request: &Handle) -> io::Result<u32> {
    let (mut status, mut size) = (0u32, 4u32);
    let what = WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER;
    let out = Some((&raw mut status).cast());
    unsafe { WinHttpQueryHeaders(request.0, what, PCWSTR::null(), out, &mut size, std::ptr::null_mut()) }.map_err(explain)?;
    Ok(status)
}

fn read(request: &Handle) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let mut n = 0;
        unsafe { WinHttpReadData(request.0, buffer.as_mut_ptr().cast(), buffer.len() as u32, &mut n) }.map_err(explain)?;
        if n == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&buffer[..n as usize]);
        if body.len() > MAX_REPLY {
            return Err(io::Error::other("VirusTotal sent an unexpectedly large reply."));
        }
    }
}

fn explain(error: windows::core::Error) -> io::Error {
    io::Error::other(match error.code().0 as u32 & 0xFFFF {
        12002 => "VirusTotal did not answer in time. Try again.".into(),
        12007 | 12029 | 12030 => "Could not reach VirusTotal. Check the internet connection.".into(),
        12175 | 12157 => "Could not make a secure connection to VirusTotal.".into(),
        code => format!("The connection to VirusTotal failed (error {code})."),
    })
}

pub fn open_url(url: &str) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    // Only ever called with addresses the app built itself.
    debug_assert!(url.starts_with("https://www.virustotal.com/"));
    unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(url), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
}

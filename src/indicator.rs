//! Turns typed text into something VirusTotal can look up.

use crate::model::Kind;
use std::net::IpAddr;
use url::Url;

#[derive(Clone, Debug, PartialEq)]
pub struct Indicator {
    pub kind: Kind,
    pub value: String,
}

pub fn parse(text: &str) -> Option<Indicator> {
    let text = text.trim();
    if text.is_empty() || text.len() > 2048 {
        return None;
    }
    let lower = text.get(..8).unwrap_or(text).to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return as_url(text);
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(Indicator { kind: Kind::Ip, value: ip.to_string() });
    }
    // Four numeric parts that are not a valid address: a typo, not a host name.
    let numeric = text.split('.').count() == 4 && text.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if numeric || text.contains(char::is_whitespace) || text.contains("://") || !text.contains('.') {
        return None;
    }
    as_url(&format!("https://{text}"))
        .filter(|found| Url::parse(&found.value).is_ok_and(|url| url.host_str().is_some_and(|host| host.contains('.'))))
}

fn as_url(text: &str) -> Option<Indicator> {
    let url = Url::parse(text).ok()?;
    url.host_str()?;
    Some(Indicator { kind: Kind::Url, value: url.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &str) -> Option<(Kind, String)> {
        parse(text).map(|i| (i.kind, i.value))
    }

    #[test]
    fn accepts() {
        assert_eq!(check(" https://example.com/a "), Some((Kind::Url, "https://example.com/a".into())));
        assert_eq!(check("example.com/path"), Some((Kind::Url, "https://example.com/path".into())));
        assert_eq!(check("HTTP://Example.com"), Some((Kind::Url, "http://example.com/".into())));
        assert_eq!(check("example.com:8443"), Some((Kind::Url, "https://example.com:8443/".into())));
        assert_eq!(check("8.8.8.8"), Some((Kind::Ip, "8.8.8.8".into())));
        assert_eq!(check("2001:DB8:0::1"), Some((Kind::Ip, "2001:db8::1".into())));
        assert_eq!(check("http://8.8.8.8/index").unwrap().0, Kind::Url);
    }

    #[test]
    fn rejects() {
        for text in ["", "not an address", "localhost", "999.1.1.1", "ftp://example.com/x", "file:///c:/x.txt"] {
            assert_eq!(check(text), None, "{text}");
        }
        assert_eq!(check(&format!("https://a.example/{}", "x".repeat(2050))), None);
    }
}

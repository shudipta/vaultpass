//! Phishing-resistant domain matching: which saved logins to offer for a page or app.
//!
//! A wrong match here is a security bug, so every ambiguity resolves to "no match" or
//! to the narrower key. Hosts are compared in the ASCII (punycode) form produced by
//! [`url::Url`], so Unicode lookalikes never equal the real domain.

use crate::model::{Entry, Vault};
use std::net::IpAddr;
use url::{Host, Url};
use uuid::Uuid;

/// A saved entry that applies to the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub id: Uuid,
    /// Some entry URL has exactly the page's host (not just the same registrable domain).
    pub exact_host: bool,
}

/// Match key plus the full host it came from.
struct Parsed {
    key: String,
    host: String,
}

/// Parse an http(s) or android URL (schemeless input is treated as https).
fn parse(raw: &str) -> Option<Parsed> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let url = if raw.contains("://") {
        Url::parse(raw).ok()?
    } else if has_other_scheme(raw) {
        return None; // javascript:, mailto:, data:, ...
    } else {
        Url::parse(&format!("https://{raw}")).ok()?
    };
    match url.scheme() {
        "http" | "https" => {
            let host = match url.host()? {
                Host::Domain(d) => d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase(),
                Host::Ipv4(ip) => ip.to_string(),
                Host::Ipv6(ip) => format!("[{ip}]"),
            };
            // Empty labels (`a..com`, `.com`) would let psl yield a suffix-wide key.
            if host.split('.').any(str::is_empty) {
                return None;
            }
            let key = key_for_host(&host);
            Some(Parsed { key, host })
        }
        "android" => {
            // Package names are case-sensitive; keep them as-is (stricter).
            let pkg = url.host_str()?;
            if pkg.is_empty() {
                return None;
            }
            let key = format!("android:{pkg}");
            Some(Parsed {
                host: key.clone(),
                key,
            })
        }
        _ => None,
    }
}

/// True for `scheme:rest` input that is not `host:port`.
fn has_other_scheme(raw: &str) -> bool {
    let Some((_, rest)) = raw.split_once(':') else {
        return false;
    };
    let port = rest.split(['/', '?', '#']).next().unwrap_or("");
    port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit())
}

fn key_for_host(host: &str) -> String {
    if host.starts_with('[') || host.parse::<IpAddr>().is_ok() || host == "localhost" {
        return host.to_string();
    }
    match psl::domain(host.as_bytes()) {
        Some(d) => std::str::from_utf8(d.as_bytes())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|_| host.to_string()),
        // Public suffix itself or unknown single label: exact host, never broader.
        None => host.to_string(),
    }
}

/// The key under which `url` is matched: eTLD+1 for domains, the exact host for IPs,
/// `localhost` and public suffixes, `android:<package>` for android URLs.
/// `None` for anything that is not http(s) or android, or does not parse.
pub fn registrable_domain(url: &str) -> Option<String> {
    parse(url).map(|p| p.key)
}

/// Live entries with a URL sharing the page's registrable domain: exact-host matches
/// first, then by title (case-insensitive), then id.
pub fn match_entries(vault: &Vault, page_url: &str) -> Vec<Match> {
    match parse(page_url) {
        Some(page) => match_parsed(vault, &page),
        None => Vec::new(),
    }
}

/// Like [`match_entries`], but never matches an `android:` page: for web clients,
/// which must never be offered Android-app credentials. The scheme is checked after
/// URL parsing, which strips tabs, newlines and leading control characters (so
/// `"and\troid://..."` is still an android URL).
pub fn match_web_entries(vault: &Vault, page_url: &str) -> Vec<Match> {
    match parse(page_url) {
        Some(page) if !page.key.starts_with("android:") => match_parsed(vault, &page),
        _ => Vec::new(),
    }
}

fn match_parsed(vault: &Vault, page: &Parsed) -> Vec<Match> {
    let mut out: Vec<(&Entry, Match)> = Vec::new();
    for entry in vault.entries.values() {
        let mut matched = false;
        let mut exact = false;
        for u in entry.urls.value.iter().filter_map(|u| parse(u)) {
            if u.key == page.key {
                matched = true;
                exact |= u.host == page.host;
            }
        }
        if matched {
            out.push((
                entry,
                Match {
                    id: entry.id,
                    exact_host: exact,
                },
            ));
        }
    }
    out.sort_by_cached_key(|(e, m)| (!m.exact_host, e.title.value.to_lowercase(), e.id));
    out.into_iter().map(|(_, m)| m).collect()
}

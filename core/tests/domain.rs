use uuid::Uuid;
use vaultpass_core::domain::{match_entries, registrable_domain, Match};
use vaultpass_core::hlc::HlcClock;
use vaultpass_core::model::{Entry, Field, Vault};

fn entry(n: u128, title: &str, urls: &[&str]) -> Entry {
    let id = Uuid::from_u128(n);
    let h = HlcClock::new(Uuid::from_u128(999)).now(1_796_000_000_000);
    Entry {
        id,
        title: Field::new(title.to_string(), h),
        urls: Field::new(urls.iter().map(|s| s.to_string()).collect(), h),
        username: Field::new(String::new(), h),
        password: Field::new("pw".to_string(), h),
        notes: Field::new(String::new(), h),
        created_at_ms: h.wall_ms,
        password_history: vec![],
        conflicts: vec![],
    }
}

fn vault(entries: Vec<Entry>) -> Vault {
    let mut v = Vault::default();
    for e in entries {
        v.entries.insert(e.id, e);
    }
    v
}

fn ids(m: &[Match]) -> Vec<u128> {
    m.iter().map(|m| m.id.as_u128()).collect()
}

#[test]
fn registrable_domain_basics() {
    let r = |u: &str| registrable_domain(u);
    assert_eq!(
        r("https://accounts.Google.com/x?y#z"),
        Some("google.com".into())
    );
    assert_eq!(
        r("http://a.b.example.co.uk:8080/"),
        Some("example.co.uk".into())
    );
    assert_eq!(r("https://google.com./"), Some("google.com".into()));
    assert_eq!(r("google.com"), Some("google.com".into()));
    assert_eq!(r("www.google.com/login"), Some("google.com".into()));
    assert_eq!(r("localhost:3000"), Some("localhost".into()));
    assert_eq!(r("https://localhost/"), Some("localhost".into()));
    assert_eq!(r("https://localhost./"), Some("localhost".into()));
    assert_eq!(r("https://github.io"), Some("github.io".into()));
    assert_eq!(r("https://a.github.io"), Some("a.github.io".into()));
    assert_eq!(r("https://10.0.0.1:99/"), Some("10.0.0.1".into()));
    assert_eq!(r("https://[::1]/"), Some("[::1]".into()));
    assert_eq!(r("https://paypal.com@evil.io"), Some("evil.io".into()));
    assert_eq!(
        r("android://hash@com.example.app/"),
        Some("android:com.example.app".into())
    );
    for bad in [
        "",
        "   ",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "mailto:a@b.com",
        "https://google..com",
        "https://.com",
        "https://..com",
        "https://google.com..",
        "ftp://example.com",
        "data:text/html,hi",
        "https://",
        "https://exa mple.com",
        "android://x@/",
    ] {
        assert_eq!(r(bad), None, "{bad}");
    }
}

#[test]
fn unicode_host_is_punycode() {
    // Cyrillic 'а' in place of Latin 'a'.
    let d = registrable_domain("https://p\u{0430}ypal.com").unwrap();
    assert!(d.starts_with("xn--"), "{d}");
    assert_ne!(d, "paypal.com");
}

#[test]
fn subdomain_matches() {
    let v = vault(vec![entry(1, "Google", &["https://google.com"])]);
    let m = match_entries(&v, "https://accounts.google.com/signin");
    assert_eq!(ids(&m), vec![1]);
    assert!(!m[0].exact_host);
}

#[test]
fn exact_host_ranked_first() {
    let v = vault(vec![
        entry(1, "Aardvark", &["https://google.com"]),
        entry(2, "Zebra", &["https://accounts.google.com"]),
        entry(3, "Middle", &["https://mail.google.com"]),
        entry(4, "aaa lower", &["https://drive.google.com"]),
    ]);
    let m = match_entries(&v, "https://accounts.google.com");
    assert_eq!(ids(&m), vec![2, 4, 1, 3]);
    assert!(m[0].exact_host);
    assert!(m[1..].iter().all(|x| !x.exact_host));
}

#[test]
fn title_then_id_tiebreak() {
    let v = vault(vec![
        entry(3, "same", &["https://example.com"]),
        entry(2, "Same", &["https://example.com"]),
        entry(1, "other", &["https://example.com"]),
    ]);
    // case-insensitive title: "other" < "same"; equal titles by id.
    assert_eq!(
        ids(&match_entries(&v, "https://example.com")),
        vec![1, 2, 3]
    );
}

#[test]
fn userinfo_trick_no_match() {
    let v = vault(vec![entry(1, "PayPal", &["https://paypal.com"])]);
    assert!(match_entries(&v, "https://paypal.com@evil.io").is_empty());
    assert!(match_entries(&v, "https://paypal.com:x@evil.io/").is_empty());
}

#[test]
fn suffix_trick_no_match() {
    let v = vault(vec![entry(1, "PayPal", &["https://paypal.com"])]);
    assert!(match_entries(&v, "https://paypal.com.evil.io").is_empty());
    assert!(match_entries(&v, "https://evilpaypal.com").is_empty());
    assert!(match_entries(&v, "https://paypal.co").is_empty());
}

#[test]
fn idn_homograph_no_match() {
    let v = vault(vec![entry(1, "PayPal", &["https://paypal.com"])]);
    assert!(match_entries(&v, "https://xn--pypal-4ve.com").is_empty());
    assert!(match_entries(&v, "https://p\u{0430}ypal.com").is_empty());
    // And the reverse: a saved lookalike never matches the real site.
    let v = vault(vec![entry(1, "Fake", &["https://p\u{0430}ypal.com"])]);
    assert!(match_entries(&v, "https://paypal.com").is_empty());
}

#[test]
fn public_suffix_respected() {
    let v = vault(vec![entry(1, "A", &["https://a.github.io"])]);
    assert!(match_entries(&v, "https://b.github.io").is_empty());
    assert_eq!(ids(&match_entries(&v, "https://www.a.github.io")), vec![1]);
    // An entry on the bare public suffix matches only that exact host.
    let v = vault(vec![entry(1, "Gh", &["https://github.io"])]);
    assert!(match_entries(&v, "https://b.github.io").is_empty());
    assert_eq!(ids(&match_entries(&v, "https://github.io")), vec![1]);
}

#[test]
fn ip_exact_only() {
    let v = vault(vec![entry(1, "Router", &["http://192.168.1.1"])]);
    assert_eq!(
        ids(&match_entries(&v, "https://192.168.1.1:8443/admin")),
        vec![1]
    );
    assert!(match_entries(&v, "http://192.168.1.2").is_empty());
    assert!(match_entries(&v, "http://168.1.1").is_empty());
    assert!(match_entries(&v, "http://1.192.168.1.1").is_empty());
}

#[test]
fn non_http_ignored() {
    let v = vault(vec![entry(1, "Ex", &["https://example.com"])]);
    for page in [
        "javascript:alert(1)",
        "file:///example.com",
        "ftp://example.com",
        "data:text/html,example.com",
        "mailto:a@example.com",
        "about:blank",
    ] {
        assert!(match_entries(&v, page).is_empty(), "{page}");
    }
    // Non-http entry URLs never match.
    let v = vault(vec![entry(
        1,
        "Ex",
        &["ftp://example.com", "javascript:example.com", "::::"],
    )]);
    assert!(match_entries(&v, "https://example.com").is_empty());
}

#[test]
fn android_url_parsed() {
    let v = vault(vec![
        entry(1, "App", &["android://sha256hash@com.example.app/"]),
        entry(2, "Site", &["https://example.com"]),
        entry(3, "Other", &["android://h@com.example.other/"]),
    ]);
    let m = match_entries(&v, "android://otherhash@com.example.app/");
    assert_eq!(ids(&m), vec![1]);
    assert!(m[0].exact_host);
    assert!(match_entries(&v, "https://com.example.app").is_empty());
    // A web page never matches an android entry, even with a similar name.
    assert!(match_entries(&v, "https://app.example.com").len() == 1);
}

#[test]
fn schemeless_and_bad_entry_urls() {
    let v = vault(vec![entry(
        1,
        "Chrome",
        &["google.com", "\u{0}bad", "http://[::"],
    )]);
    assert_eq!(ids(&match_entries(&v, "https://mail.google.com")), vec![1]);
    // Entry with several urls matches once.
    let v = vault(vec![entry(
        1,
        "Multi",
        &["https://a.example.com", "https://b.example.com"],
    )]);
    assert_eq!(match_entries(&v, "https://example.com").len(), 1);
}

#[test]
fn deleted_entries_never_match() {
    let mut v = vault(vec![]);
    let e = entry(1, "Gone", &["https://example.com"]);
    v.deleted.insert(e.id, e);
    assert!(match_entries(&v, "https://example.com").is_empty());
}

#[test]
fn empty_label_hosts_never_match() {
    let v = vault(vec![entry(
        1,
        "Fake",
        &["https://paypal..com", "https://.com"],
    )]);
    assert!(match_entries(&v, "https://evil..com").is_empty());
    assert!(match_entries(&v, "https://paypal..com").is_empty());
    assert!(match_entries(&v, "https://.com").is_empty());
    let v = vault(vec![entry(1, "Real", &["https://paypal.com"])]);
    assert!(match_entries(&v, "https://paypal..com").is_empty());
}

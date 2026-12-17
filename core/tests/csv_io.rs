use uuid::Uuid;
use vaultpass_core::csv_io::{export_csv, import_chrome_csv};
use vaultpass_core::hlc::HlcClock;
use vaultpass_core::model::Vault;
use vaultpass_core::VpError;

fn clock() -> HlcClock {
    HlcClock::new(Uuid::from_u128(7))
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn imports_basic() {
    let r = import_chrome_csv(&fixture("chrome_basic.csv"), &mut clock(), 1000).unwrap();
    assert!(r.skipped.is_empty());
    assert_eq!(r.entries.len(), 3);
    let e = &r.entries[0];
    assert_eq!(e.title.value, "Example");
    assert_eq!(e.urls.value, vec!["https://www.example.com/login"]);
    assert_eq!(e.username.value, "alice");
    assert_eq!(e.password.value, "pw1");
    assert_eq!(e.notes.value, "hello");
    assert_eq!(e.created_at_ms, 1000);
    assert_eq!(e.password.hlc, e.title.hlc);
    assert_eq!(e.password.vv.len(), 1);
    // empty name falls back to registrable domain
    assert_eq!(r.entries[2].title.value, "google.com");
    assert_ne!(r.entries[0].id, r.entries[1].id);
}

#[test]
fn strips_bom() {
    let data = fixture("chrome_basic.csv");
    assert!(data.starts_with('\u{feff}'));
    let r = import_chrome_csv(&data, &mut clock(), 1).unwrap();
    assert_eq!(r.entries.len(), 3);
}

#[test]
fn missing_note_column_ok() {
    let r = import_chrome_csv(&fixture("chrome_old_format.csv"), &mut clock(), 1).unwrap();
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].notes.value, "");
}

#[test]
fn non_ascii_preserved() {
    let r = import_chrome_csv(&fixture("chrome_unicode.csv"), &mut clock(), 1).unwrap();
    let e = &r.entries[0];
    assert_eq!(e.title.value, "Café ☕");
    assert_eq!(e.username.value, "ユーザー");
    assert_eq!(e.password.value, "pässwörd✓");
    assert_eq!(e.notes.value, "naïve ñ");
}

#[test]
fn empty_password_skipped_with_row_number() {
    let r = import_chrome_csv(&fixture("chrome_empty_password.csv"), &mut clock(), 1).unwrap();
    assert_eq!(r.entries.len(), 2);
    assert_eq!(r.skipped, vec![(2, "empty password".to_string())]);
}

#[test]
fn android_url_kept() {
    let r = import_chrome_csv(&fixture("chrome_android.csv"), &mut clock(), 1).unwrap();
    assert_eq!(
        r.entries[0].urls.value,
        vec!["android://c2lnbmF0dXJl@com.example.app/"]
    );
}

#[test]
fn quoted_newline_in_note() {
    let r = import_chrome_csv(&fixture("chrome_quoted_newline.csv"), &mut clock(), 1).unwrap();
    assert_eq!(
        r.entries[0].notes.value,
        "line1\nline2, with comma \"quoted\""
    );
}

#[test]
fn missing_required_header_is_csv_error() {
    let err =
        import_chrome_csv(&fixture("chrome_missing_header.csv"), &mut clock(), 1).unwrap_err();
    match err {
        VpError::Csv(m) => assert!(m.contains("password"), "{m}"),
        e => panic!("wrong error {e:?}"),
    }
}

#[test]
fn headers_case_insensitive_and_extra_columns_ignored() {
    let d = " Name , URL,Username,PASSWORD,extra\nT,https://t.com,u,p,zzz\n";
    let r = import_chrome_csv(d, &mut clock(), 1).unwrap();
    assert_eq!(r.entries[0].title.value, "T");
}

#[test]
fn bad_row_skipped_not_fatal() {
    let d = "name,url,username,password\nA,https://a.com,u,p\nB,only,three\nC,https://c.com,u,p2\n";
    let r = import_chrome_csv(d, &mut clock(), 1).unwrap();
    assert_eq!(r.entries.len(), 2);
    assert_eq!(r.skipped.len(), 1);
    assert_eq!(r.skipped[0].0, 2);
}

#[test]
fn title_fallbacks() {
    let d = "name,url,username,password\n,not a url,u,p\n,,u,p\n";
    let r = import_chrome_csv(d, &mut clock(), 1).unwrap();
    assert_eq!(r.entries[0].title.value, "not a url");
    assert_eq!(r.entries[1].title.value, "Untitled");
    assert!(r.entries[1].urls.value.is_empty());
}

#[test]
fn export_then_import_roundtrip() {
    let r = import_chrome_csv(&fixture("chrome_quoted_newline.csv"), &mut clock(), 1).unwrap();
    let r2 = import_chrome_csv(&fixture("chrome_unicode.csv"), &mut clock(), 1).unwrap();
    let mut v = Vault::default();
    for e in r.entries.into_iter().chain(r2.entries) {
        v.entries.insert(e.id, e);
    }
    let out = export_csv(&v);
    let back = import_chrome_csv(&out, &mut clock(), 2).unwrap();
    assert!(back.skipped.is_empty());
    assert_eq!(back.entries.len(), 2);
    for b in &back.entries {
        let orig = v
            .entries
            .values()
            .find(|o| o.title.value == b.title.value)
            .unwrap();
        assert_eq!(b.urls.value, orig.urls.value);
        assert_eq!(b.username.value, orig.username.value);
        assert_eq!(b.password.value, orig.password.value);
        assert_eq!(b.notes.value, orig.notes.value);
    }
}

#[test]
fn export_excludes_deleted_and_is_sorted() {
    let d = "name,url,username,password\nB,https://b.com,u,p\nA,https://a.com,u,p\nC,https://c.com,u,p\n";
    let r = import_chrome_csv(d, &mut clock(), 1).unwrap();
    let mut v = Vault::default();
    for e in r.entries {
        if e.title.value == "C" {
            v.deleted.insert(e.id, e);
        } else {
            v.entries.insert(e.id, e);
        }
    }
    let out = export_csv(&v);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "name,url,username,password,note");
    assert_eq!(lines.len(), 3);
    assert!(lines[1].starts_with("A,"));
    assert!(lines[2].starts_with("B,"));
}

#[test]
fn extra_trailing_field_imports() {
    let d = "name,url,username,password,note\nex.com,https://ex.com/,a,p1,n,\n";
    let r = import_chrome_csv(d, &mut clock(), 1).unwrap();
    assert!(r.skipped.is_empty(), "skipped: {:?}", r.skipped);
    assert_eq!(r.entries.len(), 1);
    let e = &r.entries[0];
    assert_eq!(e.username.value, "a");
    assert_eq!(e.password.value, "p1");
    assert_eq!(e.notes.value, "n");
}

#[test]
fn row_missing_only_optional_note_imports() {
    let d = "name,url,username,password,note\nex.com,https://ex.com/,a,p1\n";
    let r = import_chrome_csv(d, &mut clock(), 1).unwrap();
    assert!(r.skipped.is_empty(), "skipped: {:?}", r.skipped);
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].notes.value, "");
}

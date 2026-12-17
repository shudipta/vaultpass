//! Tests call the FFI layer directly (the same functions Kotlin calls through UniFFI).

use core_ffi::*;
use serde_json::Value;

/// A well-formed id that no entry has.
const MISSING_ID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const PASSWORD: &str = "correct horse battery staple";

fn new_entry(title: &str, url: &str, pw: &str) -> NewEntry {
    NewEntry {
        title: title.into(),
        urls: vec![url.into()],
        username: "me".into(),
        password: pw.into(),
        notes: String::new(),
    }
}

#[test]
fn ffi_create_unlock() {
    let c = create_vault(PASSWORD.into(), 1000).unwrap();
    assert_eq!(c.recovery_key.split('-').count(), 13);
    let v = c.vault;
    let id = v
        .add_entry(new_entry("Site", "https://example.com", "pw1"), 2000)
        .unwrap();
    v.add_entry(new_entry("App", "android://com.example.app", "pw2"), 2001)
        .unwrap();
    let bytes = v.to_bytes().unwrap();
    let u = FfiVault::unlock(bytes.clone(), PASSWORD.into()).unwrap();
    let e = u.entry(id.clone()).unwrap();
    assert_eq!(e.title, "Site");
    assert_eq!(e.password, "pw1");
    assert!(!e.has_conflicts);
    assert_eq!(u.entries().unwrap().len(), 2);
    assert_eq!(
        u.matches("https://www.example.com/login".into())
            .unwrap()
            .len(),
        1
    );
    // Android app credentials are matched, not blocked.
    let m = u.matches("android://com.example.app".into()).unwrap();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].title, "App");
    let r = FfiVault::unlock_with_recovery(bytes, c.recovery_key).unwrap();
    assert_eq!(r.key_id().unwrap(), 1);
    u.update_entry(
        id.clone(),
        EntryPatch {
            password: Some("pw3".into()),
            ..Default::default()
        },
        3000,
    )
    .unwrap();
    assert_eq!(u.entry(id.clone()).unwrap().password_history_len, 1);
    u.delete_entry(id.clone(), 4000).unwrap();
    assert!(matches!(u.entry(id), Err(FfiError::NotFound)));
}

#[test]
fn ffi_error_mapping() {
    assert!(matches!(
        create_vault("short".into(), 0),
        Err(FfiError::WeakPassword)
    ));
    let v = create_vault(PASSWORD.into(), 0).unwrap().vault;
    let bytes = v.to_bytes().unwrap();
    assert!(matches!(
        FfiVault::unlock(bytes.clone(), "wrong wrong wrong wrong".into()),
        Err(FfiError::WrongPassword)
    ));
    assert!(matches!(
        FfiVault::unlock(vec![1, 2, 3], PASSWORD.into()),
        Err(FfiError::Corrupt)
    ));
    assert!(matches!(
        v.entry("zzz".into()),
        Err(FfiError::InvalidArgument { .. })
    ));
    assert!(matches!(
        v.entry(MISSING_ID.into()),
        Err(FfiError::NotFound)
    ));
    let mut bad = default_rule();
    bad.length = 3;
    assert!(matches!(
        v.set_site_rule("example.com".into(), bad, 1),
        Err(FfiError::InvalidRule { .. })
    ));
    // KeyRotated carries the remote key id; adopting it recovers.
    let other = FfiVault::unlock(bytes.clone(), PASSWORD.into()).unwrap();
    let new_pw = "another long passphrase here";
    other.change_password(new_pw.into(), 5).unwrap();
    let rotated = other.to_bytes().unwrap();
    assert!(matches!(
        v.merge_remote(rotated.clone(), 6),
        Err(FfiError::KeyRotated { remote_key_id: 2 })
    ));
    v.adopt_rotated(rotated, new_pw.into(), 7).unwrap();
    assert_eq!(v.key_id().unwrap(), 2);
}

#[test]
fn ffi_csv_rules_generator() {
    let v = create_vault(PASSWORD.into(), 0).unwrap().vault;
    let csv = "name,url,username,password,note\nA,https://a.com,u,p,\n,,,,\n";
    let r = v.import_csv(csv.into(), 10).unwrap();
    assert_eq!(r.imported, 1);
    assert_eq!(r.skipped.len(), 1);
    assert_eq!(r.skipped[0].row, 2);
    assert!(v.export_csv().unwrap().contains("a.com"));
    let mut rule = default_rule();
    rule.length = 12;
    v.set_site_rule("https://shop.example.com".into(), rule, 11)
        .unwrap();
    assert_eq!(v.site_rule("example.com".into()).unwrap().length, 12);
    let pw = generate(default_rule()).unwrap();
    assert_eq!(pw.chars().count(), 20);
    let s = strength(pw);
    assert_eq!(s.level, StrengthLevel::Strong);
    let p = generate_passphrase(PassphraseRule {
        words: 4,
        separator: " ".into(),
        capitalize: true,
        add_digit: false,
    })
    .unwrap();
    assert_eq!(p.split(' ').count(), 4);
    assert_eq!(default_passphrase_rule().words, 5);
}

/// Unlock a frozen vector by password (stored NFD) and by recovery key, and check the
/// decrypted content.
fn check_vector(json: &str, key_id: u32) {
    let v: Value = serde_json::from_str(json).unwrap();
    let hex = v["file_hex"].as_str().unwrap();
    let file: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let expected: Value = serde_json::from_str(v["vault_json"].as_str().unwrap()).unwrap();
    let entries = expected["entries"].as_object().unwrap();
    assert!(!entries.is_empty());
    let text = |f: &Value| f["value"].as_str().unwrap().to_owned();

    let by_password =
        FfiVault::unlock(file.clone(), v["password"].as_str().unwrap().into()).unwrap();
    let by_recovery =
        FfiVault::unlock_with_recovery(file, v["recovery_key"].as_str().unwrap().into()).unwrap();
    for h in [&by_password, &by_recovery] {
        // The vector's header carries vault id aaaaaaaa-... (16 x 0xaa).
        assert_eq!(
            h.vault_id().unwrap(),
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        );
        assert_eq!(h.key_id().unwrap(), key_id);
        let all = h.entries().unwrap();
        assert_eq!(all.len(), entries.len());
        for (id, e) in entries {
            let got = h.entry(id.clone()).unwrap();
            assert_eq!(got.id, *id);
            assert_eq!(got.title, text(&e["title"]));
            let urls: Vec<String> = e["urls"]["value"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| u.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(got.urls, urls);
            assert_eq!(got.username, text(&e["username"]));
            assert_eq!(got.password, text(&e["password"]));
            assert_eq!(got.notes, text(&e["notes"]));
            let conflicts = e["conflicts"].as_array().unwrap();
            assert_eq!(got.has_conflicts, !conflicts.is_empty());
            assert_eq!(
                usize::from(got.password_history_len),
                e["password_history"].as_array().unwrap().len()
            );
        }
        // Soft-deleted entries stay hidden.
        let deleted = expected["deleted"].as_object().unwrap();
        assert!(!deleted.is_empty());
        for id in deleted.keys() {
            assert!(matches!(h.entry(id.clone()), Err(FfiError::NotFound)));
        }
        let rule = &expected["site_rules"]["example.com"]["rule"];
        assert_eq!(
            u64::from(h.site_rule("example.com".into()).unwrap().length),
            rule["length"].as_u64().unwrap()
        );
    }
}

#[test]
fn ffi_vectors_v1_decode() {
    check_vector(include_str!("../../core/tests/vectors/v1.json"), 1);
}

#[test]
fn ffi_vectors_v1_rotated_decode() {
    check_vector(include_str!("../../core/tests/vectors/v1_rotated.json"), 2);
}

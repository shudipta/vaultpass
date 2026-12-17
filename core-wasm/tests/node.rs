//! Run with `wasm-pack test --node core-wasm`.
#![cfg(target_arch = "wasm32")]

use js_sys::{Array, Object, Reflect, Uint8Array};
use serde_json::Value;
use vaultpass_core_wasm::*;
use wasm_bindgen::convert::TryFromJsValue;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

const PASSWORD: &str = "correct horse battery staple";

fn get(o: &JsValue, k: &str) -> JsValue {
    Reflect::get(o, &JsValue::from_str(k)).unwrap()
}

fn js(v: Value) -> JsValue {
    // JSON round trip keeps the tests independent of serde-wasm-bindgen.
    js_sys::JSON::parse(&v.to_string()).unwrap()
}

fn name_of(e: &JsValue) -> String {
    get(e, "name").as_string().unwrap()
}

fn created() -> (WasmVault, String) {
    let r = WasmVault::create(PASSWORD, 1000.0).unwrap();
    let vault = WasmVault::try_from_js_value(get(&r, "vault")).ok().unwrap();
    (vault, get(&r, "recoveryKey").as_string().unwrap())
}

#[wasm_bindgen_test]
fn create_unlock_js() {
    let (mut v, recovery) = created();
    assert_eq!(recovery.split('-').count(), 13);
    let id = v
        .add_entry(
            js(
                serde_json::json!({"title":"Site","urls":["https://example.com"],
                "username":"me","password":"pw1","notes":""}),
            ),
            2000.0,
        )
        .unwrap();
    let bytes = v.to_bytes().unwrap();
    assert_eq!(bytes.length() > 0, true);
    let u = WasmVault::unlock(&bytes.to_vec(), PASSWORD).unwrap();
    let e = u.entry(&id).unwrap();
    assert_eq!(get(&e, "title").as_string().unwrap(), "Site");
    assert_eq!(get(&e, "password").as_string().unwrap(), "pw1");
    assert_eq!(get(&e, "hasConflicts").as_bool(), Some(false));
    let all: Array = u.entries().unwrap().unchecked_into();
    assert_eq!(all.length(), 1);
    let m: Array = u
        .matches("https://www.example.com/login")
        .unwrap()
        .unchecked_into();
    assert_eq!(m.length(), 1);
    // Android apps are never offered to the extension.
    let m: Array = u.matches("android://pkg.name").unwrap().unchecked_into();
    assert_eq!(m.length(), 0);
    let r = WasmVault::unlock_with_recovery(&bytes.to_vec(), &recovery).unwrap();
    assert_eq!(r.key_id(), 1);
}

#[wasm_bindgen_test]
fn error_name_is_wrong_password() {
    let (v, _) = created();
    let bytes = v.to_bytes().unwrap().to_vec();
    let err = WasmVault::unlock(&bytes, "wrong wrong wrong wrong")
        .err()
        .unwrap();
    assert_eq!(name_of(&err), "WrongPassword");
    let err = WasmVault::create("short", 0.0).err().unwrap();
    assert_eq!(name_of(&err), "WeakPassword");
    let err = v
        .entry("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
        .err()
        .unwrap();
    assert_eq!(name_of(&err), "NotFound");
    let err = v.entry("not-a-uuid").err().unwrap();
    assert_eq!(name_of(&err), "InvalidArgument");
}

#[wasm_bindgen_test]
fn key_rotated_carries_remote_key_id() {
    let (mut a, _) = created();
    let bytes = a.to_bytes().unwrap().to_vec();
    let mut b = WasmVault::unlock(&bytes, PASSWORD).unwrap();
    let new_rec = b
        .change_password("another long passphrase here", 5.0)
        .unwrap();
    assert!(new_rec.as_string().unwrap().len() > 20);
    let rotated = b.to_bytes().unwrap().to_vec();
    let err = a.merge_remote(&rotated, 6.0).err().unwrap();
    assert_eq!(name_of(&err), "KeyRotated");
    assert_eq!(get(&err, "remoteKeyId").as_f64(), Some(2.0));
    a.adopt_rotated(&rotated, "another long passphrase here", 7.0)
        .unwrap();
    assert_eq!(a.key_id(), 2);
}

/// Unlock a frozen vector by password (stored NFD, so this goes through core's NFC
/// normalization) and by recovery key, and check the decrypted content.
fn check_vector(json: &str, key_id: u32) {
    let v: Value = serde_json::from_str(json).unwrap();
    let hex = v["file_hex"].as_str().unwrap();
    let file: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let expected: Value = serde_json::from_str(v["vault_json"].as_str().unwrap()).unwrap();
    let entries = expected["entries"].as_object().unwrap();
    let deleted = expected["deleted"].as_object().unwrap();
    assert!(!entries.is_empty() && !deleted.is_empty());
    let text = |f: &Value| f["value"].as_str().unwrap().to_owned();

    let by_password = WasmVault::unlock(&file, v["password"].as_str().unwrap()).unwrap();
    let by_recovery =
        WasmVault::unlock_with_recovery(&file, v["recovery_key"].as_str().unwrap()).unwrap();
    for h in [&by_password, &by_recovery] {
        assert_eq!(h.key_id(), key_id);
        assert_eq!(h.vault_id(), "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        let all: Array = h.entries().unwrap().unchecked_into();
        assert_eq!(all.length() as usize, entries.len());
        for (id, e) in entries {
            let got = h.entry(id).unwrap();
            assert_eq!(get(&got, "id").as_string().unwrap(), *id);
            assert_eq!(get(&got, "title").as_string().unwrap(), text(&e["title"]));
            assert_eq!(
                get(&got, "username").as_string().unwrap(),
                text(&e["username"])
            );
            assert_eq!(
                get(&got, "password").as_string().unwrap(),
                text(&e["password"])
            );
            assert_eq!(get(&got, "notes").as_string().unwrap(), text(&e["notes"]));
            let urls: Array = get(&got, "urls").unchecked_into();
            let want = e["urls"]["value"].as_array().unwrap();
            assert_eq!(urls.length() as usize, want.len());
            for (k, u) in want.iter().enumerate() {
                assert_eq!(urls.get(k as u32).as_string().unwrap(), u.as_str().unwrap());
            }
            let conflicts = !e["conflicts"].as_array().unwrap().is_empty();
            assert_eq!(get(&got, "hasConflicts").as_bool(), Some(conflicts));
            assert_eq!(
                get(&got, "passwordHistoryLen").as_f64().unwrap() as usize,
                e["password_history"].as_array().unwrap().len()
            );
        }
        // Soft-deleted entries stay hidden.
        for id in deleted.keys() {
            assert_eq!(name_of(&h.entry(id).err().unwrap()), "NotFound");
        }
        let rule = h.site_rule("example.com").unwrap();
        assert_eq!(
            get(&rule, "length").as_f64().unwrap() as u64,
            expected["site_rules"]["example.com"]["rule"]["length"]
                .as_u64()
                .unwrap()
        );
    }
}

#[wasm_bindgen_test]
fn vectors_v1_decode() {
    check_vector(include_str!("../../core/tests/vectors/v1.json"), 1);
}

#[wasm_bindgen_test]
fn vectors_v1_rotated_decode() {
    check_vector(include_str!("../../core/tests/vectors/v1_rotated.json"), 2);
}

#[wasm_bindgen_test]
fn generate_default_len_20() {
    let rule = default_rule().unwrap();
    assert_eq!(get(&rule, "length").as_f64(), Some(20.0));
    let pw = generate(rule).unwrap().as_string().unwrap();
    assert_eq!(pw.chars().count(), 20);
    let s = strength(&pw).unwrap();
    assert!(get(&s, "bits").as_f64().unwrap() > 80.0);
    assert_eq!(get(&s, "level").as_string().unwrap(), "strong");
    let p = generate_passphrase(js(
        serde_json::json!({"words":4,"separator":" ","capitalize":true,"addDigit":false}),
    ))
    .unwrap()
    .as_string()
    .unwrap();
    assert_eq!(p.split(' ').count(), 4);
    let _ = (Object::new(), Uint8Array::new_with_length(0));
}

#[wasm_bindgen_test]
fn rules_csv_and_report_shape() {
    let (mut v, _) = created();
    v.set_site_rule(
        "https://shop.example.com",
        js(
            serde_json::json!({"length":12,"upper":true,"lower":true,"digits":false,
            "symbols":false,"symbolSet":"","excludeLookalikes":true}),
        ),
        10.0,
    )
    .unwrap();
    let r = v.site_rule("example.com").unwrap();
    assert_eq!(get(&r, "length").as_f64(), Some(12.0));
    let bad = v
        .set_site_rule("example.com", js(serde_json::json!({"length":3,"upper":true,"lower":true,"digits":true,"symbols":false,"symbolSet":"","excludeLookalikes":false})), 11.0)
        .err()
        .unwrap();
    assert_eq!(name_of(&bad), "InvalidRule");
    let csv = "name,url,username,password,note\nA,https://a.com,u,p,\n,,,,\n";
    let rep = v.import_csv(csv, 20.0).unwrap();
    assert_eq!(get(&rep, "imported").as_f64(), Some(1.0));
    let skipped: Array = get(&rep, "skipped").unchecked_into();
    for i in 0..skipped.length() {
        let s = skipped.get(i);
        assert!(get(&s, "row").as_f64().is_some());
        assert!(get(&s, "reason").as_string().is_some());
    }
    assert!(v.export_csv().as_string().unwrap().contains("a.com"));
}

#[wasm_bindgen_test]
fn matches_never_offers_android_entries() {
    let (mut v, _) = created();
    v.add_entry(
        js(
            serde_json::json!({"title":"Bank app","urls":["android://x@com.bank/"],
            "username":"me","password":"pw1","notes":""}),
        ),
        2000.0,
    )
    .unwrap();
    // URL parsing strips tabs, newlines and leading C0 controls, so raw-prefix checks
    // are not enough: these all parse as android://x@com.bank/.
    for url in [
        "android://x@com.bank/",
        "ANDROID://x@com.bank/",
        "and\troid://x@com.bank/",
        "\u{1}android://x@com.bank/",
        "andr\noid://x@com.bank/",
    ] {
        let m: Array = v.matches(url).unwrap().unchecked_into();
        assert_eq!(m.length(), 0, "{url:?} offered an android entry");
    }
}

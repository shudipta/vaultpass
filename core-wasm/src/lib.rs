//! wasm-bindgen facade over `vaultpass_core::handle::VaultHandle` for the browser
//! extension.
//!
//! Conventions:
//! - Entries, patches, rules and reports cross as plain JS objects (camelCase keys)
//!   via `serde-wasm-bindgen`; vault files cross as `Uint8Array`; ids and the device
//!   id are UUID strings; time is `nowMs` (a non-negative number of milliseconds
//!   since the epoch), never read from a clock here.
//! - `WasmVault.create` returns a plain object `{ vault, recoveryKey }`.
//! - Every failure throws a JS `Error` whose `name` is the `VpError` variant name
//!   (`WrongPassword`, `Corrupt`, `KeyRotated`, ...). `KeyRotated` also carries a
//!   numeric `remoteKeyId` property. Bad arguments (malformed UUID, malformed
//!   object, negative or non-finite time) throw with name `InvalidArgument`.
//! - `matches(url)` returns `[]` for `android:` page URLs: the extension must never
//!   ask for Android-app credentials.
//!
//! Secrets returned to JS (passwords, notes, recovery keys, exports) are copied
//! straight from core's zeroizing values into JS strings; no plain Rust `String`
//! copy is made in this crate. The JS-side strings themselves are outside Rust's
//! control and cannot be wiped.

use js_sys::{Error, Object, Reflect, Uint8Array};
use serde::{Deserialize, Serialize};
use vaultpass_core::crypto::KdfParams;
use vaultpass_core::error::VpError;
use vaultpass_core::generator::{self, GenRule, PassphraseRule, Strength};
use vaultpass_core::handle::{EntryPatch, EntryView, NewEntry, VaultHandle};
use wasm_bindgen::prelude::*;

type JsResult<T> = Result<T, JsValue>;

fn js_error(name: &str, message: &str) -> JsValue {
    let e = Error::new(message);
    e.set_name(name);
    e.into()
}

fn vp_error(err: VpError) -> JsValue {
    let (name, remote) = match &err {
        VpError::WrongPassword => ("WrongPassword", None),
        VpError::Corrupt => ("Corrupt", None),
        VpError::UnsupportedVersion(_) => ("UnsupportedVersion", None),
        VpError::WeakKdfParams => ("WeakKdfParams", None),
        VpError::WeakPassword => ("WeakPassword", None),
        VpError::KeyRotated { remote_key_id } => ("KeyRotated", Some(*remote_key_id)),
        VpError::NotFound => ("NotFound", None),
        VpError::InvalidRule(_) => ("InvalidRule", None),
        VpError::Csv(_) => ("Csv", None),
        VpError::Rng => ("Rng", None),
    };
    let e = js_error(name, &err.to_string());
    if let Some(id) = remote {
        let _ = Reflect::set(&e, &"remoteKeyId".into(), &JsValue::from(id));
    }
    e
}

fn core<T>(r: vaultpass_core::Result<T>) -> JsResult<T> {
    r.map_err(vp_error)
}

fn arg_error(what: &str) -> JsValue {
    js_error("InvalidArgument", what)
}

fn uuid(s: &str) -> JsResult<uuid::Uuid> {
    uuid::Uuid::parse_str(s).map_err(|_| arg_error("expected a UUID string"))
}

fn millis(now_ms: f64) -> JsResult<u64> {
    if (0.0..9_007_199_254_740_992.0).contains(&now_ms) {
        Ok(now_ms as u64)
    } else {
        Err(arg_error("nowMs must be a non-negative finite number"))
    }
}

fn from_js<T: for<'de> Deserialize<'de>>(v: JsValue) -> JsResult<T> {
    serde_wasm_bindgen::from_value(v).map_err(|e| arg_error(&e.to_string()))
}

fn to_js<T: Serialize>(v: &T) -> JsResult<JsValue> {
    v.serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
        .map_err(|e| js_error("Internal", &e.to_string()))
}

/// Borrowed view serialized straight from an `EntryView`: no owned copy of the
/// password or notes is made here (the `EntryView` wipes itself on drop).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EntryOut<'a> {
    id: String,
    title: &'a str,
    urls: &'a [String],
    username: &'a str,
    password: &'a str,
    notes: &'a str,
    has_conflicts: bool,
    password_history_len: u8,
}

impl<'a> From<&'a EntryView> for EntryOut<'a> {
    fn from(v: &'a EntryView) -> Self {
        EntryOut {
            id: v.id.to_string(),
            title: &v.title,
            urls: &v.urls,
            username: &v.username,
            password: &v.password,
            notes: &v.notes,
            has_conflicts: v.has_conflicts,
            password_history_len: v.password_history_len,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuleJs {
    length: u8,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
    symbol_set: String,
    exclude_lookalikes: bool,
}

impl From<GenRule> for RuleJs {
    fn from(r: GenRule) -> Self {
        RuleJs {
            length: r.length,
            upper: r.upper,
            lower: r.lower,
            digits: r.digits,
            symbols: r.symbols,
            symbol_set: r.symbol_set,
            exclude_lookalikes: r.exclude_lookalikes,
        }
    }
}

impl From<RuleJs> for GenRule {
    fn from(r: RuleJs) -> Self {
        GenRule {
            length: r.length,
            upper: r.upper,
            lower: r.lower,
            digits: r.digits,
            symbols: r.symbols,
            symbol_set: r.symbol_set,
            exclude_lookalikes: r.exclude_lookalikes,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PassphraseRuleJs {
    words: u8,
    separator: String,
    capitalize: bool,
    add_digit: bool,
}

impl From<PassphraseRuleJs> for PassphraseRule {
    fn from(r: PassphraseRuleJs) -> Self {
        PassphraseRule {
            words: r.words,
            separator: r.separator,
            capitalize: r.capitalize,
            add_digit: r.add_digit,
        }
    }
}

#[derive(Serialize)]
struct Skipped {
    row: usize,
    reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportOut {
    imported: usize,
    skipped: Vec<Skipped>,
}

/// An unlocked vault. Call `free()` when done to wipe the keys.
#[wasm_bindgen]
pub struct WasmVault {
    inner: VaultHandle,
}

#[wasm_bindgen]
impl WasmVault {
    /// `{ vault: WasmVault, recoveryKey: string }`; show the recovery key once.
    pub fn create(password: &str, device_id: &str, now_ms: f64) -> JsResult<JsValue> {
        let (inner, recovery) = core(VaultHandle::create(
            password,
            KdfParams::default(),
            uuid(device_id)?,
            millis(now_ms)?,
        ))?;
        let out = Object::new();
        Reflect::set(&out, &"vault".into(), &WasmVault { inner }.into())?;
        Reflect::set(&out, &"recoveryKey".into(), &recovery.as_str().into())?;
        Ok(out.into())
    }

    pub fn unlock(bytes: &[u8], password: &str, device_id: &str) -> JsResult<WasmVault> {
        let inner = core(VaultHandle::unlock(bytes, password, uuid(device_id)?))?;
        Ok(WasmVault { inner })
    }

    #[wasm_bindgen(js_name = unlockWithRecovery)]
    pub fn unlock_with_recovery(
        bytes: &[u8],
        recovery: &str,
        device_id: &str,
    ) -> JsResult<WasmVault> {
        let inner = core(VaultHandle::unlock_with_recovery(
            bytes,
            recovery,
            uuid(device_id)?,
        ))?;
        Ok(WasmVault { inner })
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> JsResult<Uint8Array> {
        Ok(Uint8Array::from(core(self.inner.to_bytes())?.as_slice()))
    }

    #[wasm_bindgen(js_name = mergeRemote)]
    pub fn merge_remote(&mut self, remote: &[u8], now_ms: f64) -> JsResult<()> {
        core(self.inner.merge_remote(remote, millis(now_ms)?))
    }

    #[wasm_bindgen(js_name = adoptRotated)]
    pub fn adopt_rotated(
        &mut self,
        remote: &[u8],
        new_password: &str,
        now_ms: f64,
    ) -> JsResult<()> {
        core(
            self.inner
                .adopt_rotated(remote, new_password, millis(now_ms)?),
        )
    }

    #[wasm_bindgen(js_name = adoptRotatedWithRecovery)]
    pub fn adopt_rotated_with_recovery(
        &mut self,
        remote: &[u8],
        recovery: &str,
        now_ms: f64,
    ) -> JsResult<()> {
        core(
            self.inner
                .adopt_rotated_with_recovery(remote, recovery, millis(now_ms)?),
        )
    }

    /// Returns the new recovery key.
    #[wasm_bindgen(js_name = changePassword)]
    pub fn change_password(&mut self, new_password: &str, now_ms: f64) -> JsResult<JsValue> {
        let r = core(self.inner.change_password(new_password, millis(now_ms)?))?;
        Ok(JsValue::from_str(r.as_str()))
    }

    #[wasm_bindgen(js_name = reencryptOld)]
    pub fn reencrypt_old(&self, old_file: &[u8]) -> JsResult<Uint8Array> {
        Ok(Uint8Array::from(
            core(self.inner.reencrypt_old(old_file))?.as_slice(),
        ))
    }

    #[wasm_bindgen(js_name = keyId)]
    pub fn key_id(&self) -> u32 {
        self.inner.key_id()
    }

    #[wasm_bindgen(js_name = vaultId)]
    pub fn vault_id(&self) -> String {
        self.inner.vault_id().to_string()
    }

    /// `entry`: `{ title, urls, username, password, notes }`. Returns the new id.
    #[wasm_bindgen(js_name = addEntry)]
    pub fn add_entry(&mut self, entry: JsValue, now_ms: f64) -> JsResult<String> {
        let e: NewEntry = from_js(entry)?;
        Ok(self.inner.add_entry(e, millis(now_ms)?).to_string())
    }

    /// `patch`: any subset of `{ title, urls, username, password, notes }`.
    #[wasm_bindgen(js_name = updateEntry)]
    pub fn update_entry(&mut self, id: &str, patch: JsValue, now_ms: f64) -> JsResult<()> {
        let p: EntryPatch = from_js(patch)?;
        core(self.inner.update_entry(uuid(id)?, p, millis(now_ms)?))
    }

    #[wasm_bindgen(js_name = deleteEntry)]
    pub fn delete_entry(&mut self, id: &str, now_ms: f64) -> JsResult<()> {
        core(self.inner.delete_entry(uuid(id)?, millis(now_ms)?))
    }

    pub fn entries(&self) -> JsResult<JsValue> {
        let views = self.inner.entries();
        let v: Vec<EntryOut> = views.iter().map(EntryOut::from).collect();
        to_js(&v)
    }

    pub fn entry(&self, id: &str) -> JsResult<JsValue> {
        to_js(&EntryOut::from(&core(self.inner.entry(uuid(id)?))?))
    }

    #[wasm_bindgen(js_name = dismissConflicts)]
    pub fn dismiss_conflicts(&mut self, id: &str) -> JsResult<()> {
        core(self.inner.dismiss_conflicts(uuid(id)?))
    }

    /// Entries for a page URL. Returns `[]` for `android:` URLs (never offered to
    /// the extension).
    pub fn matches(&self, url: &str) -> JsResult<JsValue> {
        let scheme_android = url
            .trim_start()
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("android:"));
        let views = if scheme_android {
            Vec::new()
        } else {
            self.inner.matches(url)
        };
        let v: Vec<EntryOut> = views.iter().map(EntryOut::from).collect();
        to_js(&v)
    }

    #[wasm_bindgen(js_name = siteRule)]
    pub fn site_rule(&self, domain: &str) -> JsResult<JsValue> {
        to_js(&RuleJs::from(self.inner.site_rule(domain)))
    }

    #[wasm_bindgen(js_name = setSiteRule)]
    pub fn set_site_rule(&mut self, domain: &str, rule: JsValue, now_ms: f64) -> JsResult<()> {
        let r: RuleJs = from_js(rule)?;
        core(self.inner.set_site_rule(domain, r.into(), millis(now_ms)?))
    }

    /// Returns `{ imported: number, skipped: [{ row: number, reason: string }] }`.
    #[wasm_bindgen(js_name = importCsv)]
    pub fn import_csv(&mut self, data: &str, now_ms: f64) -> JsResult<JsValue> {
        let r = core(self.inner.import_csv(data, millis(now_ms)?))?;
        to_js(&ReportOut {
            imported: r.imported,
            skipped: r
                .skipped
                .iter()
                .map(|(row, reason)| Skipped {
                    row: *row,
                    reason: reason.clone(),
                })
                .collect(),
        })
    }

    #[wasm_bindgen(js_name = exportCsv)]
    pub fn export_csv(&self) -> JsValue {
        let z = self.inner.export_csv();
        JsValue::from_str(&z)
    }
}

/// The default character-generator rule.
#[wasm_bindgen(js_name = defaultRule)]
pub fn default_rule() -> JsResult<JsValue> {
    to_js(&RuleJs::from(GenRule::default()))
}

/// The default passphrase rule.
#[wasm_bindgen(js_name = defaultPassphraseRule)]
pub fn default_passphrase_rule() -> JsResult<JsValue> {
    let r = PassphraseRule::default();
    to_js(&PassphraseRuleJs {
        words: r.words,
        separator: r.separator,
        capitalize: r.capitalize,
        add_digit: r.add_digit,
    })
}

#[wasm_bindgen]
pub fn generate(rule: JsValue) -> JsResult<JsValue> {
    let r: RuleJs = from_js(rule)?;
    let z = core(generator::generate(&r.into()))?;
    Ok(JsValue::from_str(&z))
}

#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(rule: JsValue) -> JsResult<JsValue> {
    let r: PassphraseRuleJs = from_js(rule)?;
    let z = core(generator::generate_passphrase(&r.into()))?;
    Ok(JsValue::from_str(&z))
}

/// `{ bits: number, level: "weak" | "ok" | "strong" }`.
#[wasm_bindgen]
pub fn strength(password: &str) -> JsResult<JsValue> {
    #[derive(Serialize)]
    struct Out {
        bits: f64,
        level: &'static str,
    }
    let bits = generator::estimate_entropy_bits(password);
    let level = match generator::strength(bits) {
        Strength::Weak => "weak",
        Strength::Ok => "ok",
        Strength::Strong => "strong",
    };
    to_js(&Out { bits, level })
}

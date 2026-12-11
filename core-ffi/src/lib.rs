//! UniFFI facade over `vaultpass_core::handle::VaultHandle` for the Android app.
//!
//! Conventions:
//! - `FfiVault` is an object wrapping `Mutex<VaultHandle>`; all methods take `&self`.
//!   A poisoned mutex maps to `FfiError::Corrupt`, never a panic.
//! - `create_vault` is a free function (UniFFI constructors can only return the
//!   object itself) returning the `CreatedVault` record `{ vault, recovery_key }`.
//! - Ids and the device id are UUID strings (a malformed one is `InvalidArgument`);
//!   time is `now_ms: u64`, never read from a clock here; sizes are `u32`.
//! - `FfiError` mirrors every `VpError` variant, plus `InvalidArgument`.
//! - `matches(url)` passes `android://<package>` URLs through to core unchanged: that
//!   is how Android app credentials are matched (the extension facade blocks them).
//!
//! Secrets: UniFFI lowers returned `String`s by copying them into a foreign buffer
//! and then dropping the Rust `String`; that transient, unwiped Rust copy is
//! unavoidable (and the foreign side's copies are outside Rust's control). This
//! crate adds no other copies: strings from core are moved out (not cloned) and
//! secret string arguments are wrapped in `Zeroizing`, wiping the lifted Rust copy
//! after the call. The one exception is the recovery key, copied once from core's
//! zeroizing `RecoveryKey` (which exposes only `&str`).

use std::sync::{Arc, Mutex, MutexGuard};

use uuid::Uuid;
use vaultpass_core::crypto::KdfParams;
use vaultpass_core::error::VpError;
use vaultpass_core::generator::{self, Strength};
use vaultpass_core::handle as vp;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!("vaultpass_core");

/// Mirrors `VpError`, plus `InvalidArgument` for bad facade arguments.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("wrong password")]
    WrongPassword,
    #[error("data is corrupt")]
    Corrupt,
    #[error("unsupported format version {version}")]
    UnsupportedVersion { version: u16 },
    #[error("KDF parameters are below the minimum")]
    WeakKdfParams,
    #[error("password is too weak")]
    WeakPassword,
    #[error("vault key was rotated (remote key id {remote_key_id})")]
    KeyRotated { remote_key_id: u32 },
    #[error("not found")]
    NotFound,
    #[error("invalid rule: {message}")]
    InvalidRule { message: String },
    #[error("csv error: {message}")]
    Csv { message: String },
    #[error("random number generator failure")]
    Rng,
    #[error("invalid argument: {message}")]
    InvalidArgument { message: String },
}

impl From<VpError> for FfiError {
    fn from(e: VpError) -> Self {
        match e {
            VpError::WrongPassword => FfiError::WrongPassword,
            VpError::Corrupt => FfiError::Corrupt,
            VpError::UnsupportedVersion(version) => FfiError::UnsupportedVersion { version },
            VpError::WeakKdfParams => FfiError::WeakKdfParams,
            VpError::WeakPassword => FfiError::WeakPassword,
            VpError::KeyRotated { remote_key_id } => FfiError::KeyRotated { remote_key_id },
            VpError::NotFound => FfiError::NotFound,
            VpError::InvalidRule(message) => FfiError::InvalidRule { message },
            VpError::Csv(message) => FfiError::Csv { message },
            VpError::Rng => FfiError::Rng,
        }
    }
}

type FfiResult<T> = Result<T, FfiError>;

fn uuid(s: &str) -> FfiResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| FfiError::InvalidArgument {
        message: "expected a UUID string".into(),
    })
}

/// A new entry to add.
#[derive(uniffi::Record)]
pub struct NewEntry {
    pub title: String,
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
}

/// Changes to an entry; `None` leaves a field as it is.
#[derive(Default, uniffi::Record)]
pub struct EntryPatch {
    pub title: Option<String>,
    pub urls: Option<Vec<String>>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
}

/// A live entry as shown to the user.
#[derive(uniffi::Record)]
pub struct EntryView {
    pub id: String,
    pub title: String,
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub has_conflicts: bool,
    pub password_history_len: u8,
}

/// Character-generator rule.
#[derive(uniffi::Record)]
pub struct GenRule {
    pub length: u8,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub symbol_set: String,
    pub exclude_lookalikes: bool,
}

/// Passphrase-generator rule.
#[derive(uniffi::Record)]
pub struct PassphraseRule {
    pub words: u8,
    pub separator: String,
    pub capitalize: bool,
    pub add_digit: bool,
}

/// A CSV row that was not imported.
#[derive(uniffi::Record)]
pub struct SkippedRow {
    /// 1-based data row.
    pub row: u32,
    pub reason: String,
}

#[derive(uniffi::Record)]
pub struct ImportReport {
    pub imported: u32,
    pub skipped: Vec<SkippedRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum StrengthLevel {
    Weak,
    Ok,
    Strong,
}

#[derive(uniffi::Record)]
pub struct StrengthReport {
    pub bits: f64,
    pub level: StrengthLevel,
}

/// Result of [`create_vault`]; show `recovery_key` to the user once.
#[derive(uniffi::Record)]
pub struct CreatedVault {
    pub vault: Arc<FfiVault>,
    pub recovery_key: String,
}

fn view(mut v: vp::EntryView) -> EntryView {
    // Move the strings out of core's wiping view instead of cloning them.
    EntryView {
        id: v.id.to_string(),
        title: std::mem::take(&mut v.title),
        urls: std::mem::take(&mut v.urls),
        username: std::mem::take(&mut v.username),
        password: std::mem::take(&mut v.password),
        notes: std::mem::take(&mut v.notes),
        has_conflicts: v.has_conflicts,
        password_history_len: v.password_history_len,
    }
}

fn views(v: Vec<vp::EntryView>) -> Vec<EntryView> {
    v.into_iter().map(view).collect()
}

fn to_core_rule(r: GenRule) -> generator::GenRule {
    generator::GenRule {
        length: r.length,
        upper: r.upper,
        lower: r.lower,
        digits: r.digits,
        symbols: r.symbols,
        symbol_set: r.symbol_set,
        exclude_lookalikes: r.exclude_lookalikes,
    }
}

fn from_core_rule(r: generator::GenRule) -> GenRule {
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

fn to_core_passphrase(r: PassphraseRule) -> generator::PassphraseRule {
    generator::PassphraseRule {
        words: r.words,
        separator: r.separator,
        capitalize: r.capitalize,
        add_digit: r.add_digit,
    }
}

/// An unlocked vault. Keys are wiped when the last reference is dropped.
#[derive(uniffi::Object)]
pub struct FfiVault {
    inner: Mutex<vp::VaultHandle>,
}

impl FfiVault {
    fn new(h: vp::VaultHandle) -> Arc<FfiVault> {
        Arc::new(FfiVault {
            inner: Mutex::new(h),
        })
    }

    fn lock(&self) -> FfiResult<MutexGuard<'_, vp::VaultHandle>> {
        self.inner.lock().map_err(|_| FfiError::Corrupt)
    }
}

/// Create a new empty vault with default KDF parameters.
#[uniffi::export]
pub fn create_vault(password: String, device_id: String, now_ms: u64) -> FfiResult<CreatedVault> {
    let password = Zeroizing::new(password);
    let (h, recovery) =
        vp::VaultHandle::create(&password, KdfParams::default(), uuid(&device_id)?, now_ms)?;
    Ok(CreatedVault {
        vault: FfiVault::new(h),
        recovery_key: recovery.as_str().to_owned(),
    })
}

#[uniffi::export]
impl FfiVault {
    #[uniffi::constructor]
    pub fn unlock(bytes: Vec<u8>, password: String, device_id: String) -> FfiResult<Arc<FfiVault>> {
        let password = Zeroizing::new(password);
        Ok(FfiVault::new(vp::VaultHandle::unlock(
            &bytes,
            &password,
            uuid(&device_id)?,
        )?))
    }

    #[uniffi::constructor]
    pub fn unlock_with_recovery(
        bytes: Vec<u8>,
        recovery: String,
        device_id: String,
    ) -> FfiResult<Arc<FfiVault>> {
        let recovery = Zeroizing::new(recovery);
        Ok(FfiVault::new(vp::VaultHandle::unlock_with_recovery(
            &bytes,
            &recovery,
            uuid(&device_id)?,
        )?))
    }

    pub fn to_bytes(&self) -> FfiResult<Vec<u8>> {
        Ok(self.lock()?.to_bytes()?)
    }

    pub fn merge_remote(&self, remote: Vec<u8>, now_ms: u64) -> FfiResult<()> {
        Ok(self.lock()?.merge_remote(&remote, now_ms)?)
    }

    pub fn adopt_rotated(
        &self,
        remote: Vec<u8>,
        new_password: String,
        now_ms: u64,
    ) -> FfiResult<()> {
        let new_password = Zeroizing::new(new_password);
        Ok(self.lock()?.adopt_rotated(&remote, &new_password, now_ms)?)
    }

    pub fn adopt_rotated_with_recovery(
        &self,
        remote: Vec<u8>,
        recovery: String,
        now_ms: u64,
    ) -> FfiResult<()> {
        let recovery = Zeroizing::new(recovery);
        Ok(self
            .lock()?
            .adopt_rotated_with_recovery(&remote, &recovery, now_ms)?)
    }

    /// Returns the new recovery key.
    pub fn change_password(&self, new_password: String, now_ms: u64) -> FfiResult<String> {
        let new_password = Zeroizing::new(new_password);
        let r = self.lock()?.change_password(&new_password, now_ms)?;
        Ok(r.as_str().to_owned())
    }

    pub fn reencrypt_old(&self, old_file: Vec<u8>) -> FfiResult<Vec<u8>> {
        Ok(self.lock()?.reencrypt_old(&old_file)?)
    }

    pub fn key_id(&self) -> FfiResult<u32> {
        Ok(self.lock()?.key_id())
    }

    pub fn vault_id(&self) -> FfiResult<String> {
        Ok(self.lock()?.vault_id().to_string())
    }

    /// Returns the new entry's id.
    pub fn add_entry(&self, entry: NewEntry, now_ms: u64) -> FfiResult<String> {
        let e = vp::NewEntry {
            title: entry.title,
            urls: entry.urls,
            username: entry.username,
            password: entry.password,
            notes: entry.notes,
        };
        Ok(self.lock()?.add_entry(e, now_ms).to_string())
    }

    pub fn update_entry(&self, id: String, patch: EntryPatch, now_ms: u64) -> FfiResult<()> {
        let id = uuid(&id)?;
        let p = vp::EntryPatch {
            title: patch.title,
            urls: patch.urls,
            username: patch.username,
            password: patch.password,
            notes: patch.notes,
        };
        Ok(self.lock()?.update_entry(id, p, now_ms)?)
    }

    pub fn delete_entry(&self, id: String, now_ms: u64) -> FfiResult<()> {
        let id = uuid(&id)?;
        Ok(self.lock()?.delete_entry(id, now_ms)?)
    }

    pub fn entries(&self) -> FfiResult<Vec<EntryView>> {
        Ok(views(self.lock()?.entries()))
    }

    pub fn entry(&self, id: String) -> FfiResult<EntryView> {
        let id = uuid(&id)?;
        Ok(view(self.lock()?.entry(id)?))
    }

    pub fn dismiss_conflicts(&self, id: String) -> FfiResult<()> {
        let id = uuid(&id)?;
        Ok(self.lock()?.dismiss_conflicts(id)?)
    }

    /// Entries for a page URL or `android://<package>` URL, exact matches first.
    pub fn matches(&self, url: String) -> FfiResult<Vec<EntryView>> {
        Ok(views(self.lock()?.matches(&url)))
    }

    pub fn site_rule(&self, domain: String) -> FfiResult<GenRule> {
        Ok(from_core_rule(self.lock()?.site_rule(&domain)))
    }

    pub fn set_site_rule(&self, domain: String, rule: GenRule, now_ms: u64) -> FfiResult<()> {
        Ok(self
            .lock()?
            .set_site_rule(&domain, to_core_rule(rule), now_ms)?)
    }

    pub fn import_csv(&self, data: String, now_ms: u64) -> FfiResult<ImportReport> {
        let data = Zeroizing::new(data);
        let r = self.lock()?.import_csv(&data, now_ms)?;
        Ok(ImportReport {
            imported: u32::try_from(r.imported).unwrap_or(u32::MAX),
            skipped: r
                .skipped
                .into_iter()
                .map(|(row, reason)| SkippedRow {
                    row: u32::try_from(row).unwrap_or(u32::MAX),
                    reason,
                })
                .collect(),
        })
    }

    pub fn export_csv(&self) -> FfiResult<String> {
        let mut z = self.lock()?.export_csv();
        Ok(std::mem::take(&mut *z))
    }
}

#[uniffi::export]
pub fn default_rule() -> GenRule {
    from_core_rule(generator::GenRule::default())
}

#[uniffi::export]
pub fn default_passphrase_rule() -> PassphraseRule {
    let r = generator::PassphraseRule::default();
    PassphraseRule {
        words: r.words,
        separator: r.separator,
        capitalize: r.capitalize,
        add_digit: r.add_digit,
    }
}

#[uniffi::export]
pub fn generate(rule: GenRule) -> FfiResult<String> {
    let mut z = generator::generate(&to_core_rule(rule))?;
    Ok(std::mem::take(&mut *z))
}

#[uniffi::export]
pub fn generate_passphrase(rule: PassphraseRule) -> FfiResult<String> {
    let mut z = generator::generate_passphrase(&to_core_passphrase(rule))?;
    Ok(std::mem::take(&mut *z))
}

#[uniffi::export]
pub fn strength(password: String) -> StrengthReport {
    let password = Zeroizing::new(password);
    let bits = generator::estimate_entropy_bits(&password);
    let level = match generator::strength(bits) {
        Strength::Weak => StrengthLevel::Weak,
        Strength::Ok => StrengthLevel::Ok,
        Strength::Strong => StrengthLevel::Strong,
    };
    StrengthReport { bits, level }
}

//! `VaultHandle`: the single platform API used by the browser extension (WASM) and
//! the Android app (UniFFI). Ties together crypto, format, merge, generator, domain
//! matching and CSV.
//!
//! The handle holds the unlocked vault key in memory. Time is always passed in
//! (`now_ms`); core never reads the system clock.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{KdfParams, Key32, RecoveryKey};
use crate::csv_io;
use crate::domain::{match_entries, registrable_domain};
use crate::error::{Result, VpError};
use crate::format::{self, Header};
use crate::generator::{estimate_entropy_bits, GenRule};
use crate::hlc::HlcClock;
use crate::merge::merge;
use crate::model::{Entry, Field, FieldName, SiteRule, Tombstone, Vault};

/// Minimum estimated entropy of a master password, in bits.
const MIN_MASTER_BITS: f64 = 50.0;

/// An unlocked vault.
///
/// Secrets (the vault key, the previous vault key and the vault contents) are wiped
/// when the handle is dropped: keys are [`Key32`] (zeroizing) and entries wipe their
/// passwords and notes on drop. `Debug` is redacted.
pub struct VaultHandle {
    header: Header,
    vk: Key32,
    /// The header and vault key replaced by the last [`VaultHandle::change_password`]
    /// or [`VaultHandle::adopt_rotated`], so files written under them can still be
    /// read. In memory only.
    prev_vk: Option<(Header, Key32)>,
    vault: Vault,
    clock: HlcClock,
}

// Every secret field zeroizes itself on drop (see the type docs).
impl zeroize::ZeroizeOnDrop for VaultHandle {}

impl fmt::Debug for VaultHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultHandle")
            .field("vault_id", &self.header.vault_id)
            .field("key_id", &self.header.key_id)
            .field("entries", &self.vault.entries.len())
            .finish_non_exhaustive()
    }
}

/// A new entry to add. Zeroizes its password and notes on drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewEntry {
    pub title: String,
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
}

impl Drop for NewEntry {
    fn drop(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
    }
}

impl fmt::Debug for NewEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewEntry")
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

/// Changes to an entry; `None` leaves a field as it is. Zeroizes on drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPatch {
    pub title: Option<String>,
    pub urls: Option<Vec<String>>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
}

impl Drop for EntryPatch {
    fn drop(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
    }
}

impl fmt::Debug for EntryPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryPatch")
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

/// A live entry as shown to the user. Zeroizes its password and notes on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryView {
    pub id: Uuid,
    pub title: String,
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub has_conflicts: bool,
    pub password_history_len: u8,
}

impl Drop for EntryView {
    fn drop(&mut self) {
        self.password.zeroize();
        self.notes.zeroize();
    }
}

impl fmt::Debug for EntryView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryView")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("has_conflicts", &self.has_conflicts)
            .finish_non_exhaustive()
    }
}

impl EntryView {
    fn of(e: &Entry) -> EntryView {
        EntryView {
            id: e.id,
            title: e.title.value.clone(),
            urls: e.urls.value.clone(),
            username: e.username.value.clone(),
            password: e.password.value.clone(),
            notes: e.notes.value.clone(),
            has_conflicts: !e.open_conflicts().is_empty(),
            password_history_len: u8::try_from(e.password_history.len()).unwrap_or(u8::MAX),
        }
    }
}

/// Outcome of [`VaultHandle::import_csv`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Number of entries added.
    pub imported: usize,
    /// `(1-based data row, reason)` for each skipped row.
    pub skipped: Vec<(usize, String)>,
}

fn check_master(password: &str) -> Result<()> {
    if estimate_entropy_bits(password) < MIN_MASTER_BITS {
        return Err(VpError::WeakPassword);
    }
    Ok(())
}

fn random_salt() -> Result<[u8; 16]> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| VpError::Rng)?;
    Ok(salt)
}

/// Raise `clock` past every timestamp in `vault`, so new local edits are newer.
fn observe_vault(clock: &mut HlcClock, vault: &Vault) {
    for e in vault.entries.values().chain(vault.deleted.values()) {
        for (_, _, hlc) in e.field_versions() {
            clock.observe(hlc);
        }
        for h in &e.password_history {
            clock.observe(&h.replaced_at);
        }
        for c in &e.conflicts {
            clock.observe(&c.hlc);
        }
    }
    for t in vault.tombstones.values() {
        clock.observe(&t.hlc);
    }
    for r in vault.site_rules.values() {
        clock.observe(&r.hlc);
    }
}

/// Key under which a site rule is stored: the registrable domain of `domain` (a URL
/// or a bare domain), else the trimmed, lowercased input.
fn rule_key(domain: &str) -> String {
    registrable_domain(domain).unwrap_or_else(|| domain.trim().to_lowercase())
}

/// Remove every conflict recorded for `name`. The field's version vector has seen
/// each of these edits, so merge drops them on peers too (dismissal survives sync).
fn clear_conflicts(e: &mut Entry, name: FieldName) {
    e.conflicts.retain(|c| c.field != name);
}

/// Read a whole vault file, unwrapping its key with `unwrap`.
fn read_file(
    file: &[u8],
    unwrap: impl FnOnce(&Header) -> Result<Key32>,
) -> Result<(Header, Key32, Vault)> {
    let header = format::read_header(file)?;
    let vk = unwrap(&header)?;
    let vault = format::decode_body(file, &vk)?;
    Ok((header, vk, vault))
}

fn password_unwrap(password: &str) -> impl FnOnce(&Header) -> Result<Key32> + '_ {
    move |h| format::unwrap_vk_password(h, password)
}

fn recovery_unwrap(recovery: &str) -> impl FnOnce(&Header) -> Result<Key32> + '_ {
    move |h| format::unwrap_vk_recovery(h, &RecoveryKey::parse(recovery)?)
}

impl VaultHandle {
    fn open(header: Header, vk: Key32, vault: Vault, device: Uuid) -> VaultHandle {
        let mut clock = HlcClock::new(device);
        observe_vault(&mut clock, &vault);
        VaultHandle {
            header,
            vk,
            prev_vk: None,
            vault,
            clock,
        }
    }

    /// Create a new, empty vault. Returns the handle and the recovery key to show the
    /// user once. `WeakPassword` if the master password is estimated below 50 bits.
    /// `now_ms` is unused today (an empty vault has no timestamps); kept for API
    /// stability.
    pub fn create(
        password: &str,
        kdf: KdfParams,
        device: Uuid,
        _now_ms: u64,
    ) -> Result<(VaultHandle, RecoveryKey)> {
        check_master(password)?;
        kdf.validate()?;
        let vk = Key32::random()?;
        let recovery = RecoveryKey::generate()?;
        let header = Header::create(
            password,
            kdf,
            random_salt()?,
            Uuid::new_v4(),
            1,
            &vk,
            &recovery,
        )?;
        let handle = VaultHandle::open(header, vk, Vault::default(), device);
        Ok((handle, recovery))
    }

    /// Unlock a vault file with the master password.
    pub fn unlock(file: &[u8], password: &str, device: Uuid) -> Result<VaultHandle> {
        let (header, vk, vault) = read_file(file, password_unwrap(password))?;
        Ok(VaultHandle::open(header, vk, vault, device))
    }

    /// Unlock a vault file with the recovery key (as the user typed it).
    pub fn unlock_with_recovery(file: &[u8], recovery: &str, device: Uuid) -> Result<VaultHandle> {
        let (header, vk, vault) = read_file(file, recovery_unwrap(recovery))?;
        Ok(VaultHandle::open(header, vk, vault, device))
    }

    /// Encode `vault` under the current header and key, then decode the output and
    /// compare (write-then-verify). `Corrupt` on mismatch.
    fn encode_verified(&self, vault: &Vault) -> Result<Vec<u8>> {
        let out = format::encode(&self.header, &self.vk, vault)?;
        if format::decode_body(&out, &self.vk)? != *vault {
            return Err(VpError::Corrupt);
        }
        Ok(out)
    }

    /// Serialize the vault for saving. Reuses the current header (salt, KDF params,
    /// wrapped keys), so no key derivation runs per save.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.encode_verified(&self.vault)
    }

    /// Decrypt another copy of this vault with the current or previous key, chosen by
    /// exact header match (a header only changes on create / password change).
    /// `Corrupt` for another vault, or an older key we no longer hold; `KeyRotated`
    /// for a header with `key_id >= ours` that is not ours (a newer rotation, or a
    /// concurrent rotation on another device).
    fn decode_own(&self, file: &[u8]) -> Result<Vault> {
        let h = format::read_header(file)?;
        if h.vault_id != self.header.vault_id {
            return Err(VpError::Corrupt);
        }
        if h == self.header {
            return format::decode_body(file, &self.vk);
        }
        match &self.prev_vk {
            Some((ph, key)) if h == *ph => format::decode_body(file, key),
            _ if h.key_id >= self.header.key_id => Err(VpError::KeyRotated {
                remote_key_id: h.key_id,
            }),
            _ => Err(VpError::Corrupt),
        }
    }

    /// Adopt a copy of this vault that was rotated elsewhere (after `merge_remote`
    /// returned `KeyRotated`), unlocking it with the new master password. Local edits
    /// are merged into it, then this handle switches to its header and key; the
    /// current key is kept as the previous key. `Corrupt` for another vault or a
    /// remote with an older key id; `WrongPassword` if the password does not open
    /// it. On any error the handle is unchanged.
    pub fn adopt_rotated(&mut self, remote: &[u8], new_password: &str, now_ms: u64) -> Result<()> {
        self.adopt(remote, password_unwrap(new_password), now_ms)
    }

    /// Like [`VaultHandle::adopt_rotated`], unlocking the remote with its recovery key.
    pub fn adopt_rotated_with_recovery(
        &mut self,
        remote: &[u8],
        recovery: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.adopt(remote, recovery_unwrap(recovery), now_ms)
    }

    fn adopt(
        &mut self,
        remote: &[u8],
        unwrap: impl FnOnce(&Header) -> Result<Key32>,
        now_ms: u64,
    ) -> Result<()> {
        let h = format::read_header(remote)?;
        if h.vault_id != self.header.vault_id || h.key_id < self.header.key_id {
            return Err(VpError::Corrupt);
        }
        let (header, vk, theirs) = read_file(remote, unwrap)?;
        // Nothing below can fail: commit.
        observe_vault(&mut self.clock, &theirs);
        self.vault = merge(&self.vault, &theirs, now_ms);
        if header != self.header {
            let old_header = std::mem::replace(&mut self.header, header);
            let old_vk = std::mem::replace(&mut self.vk, vk);
            self.prev_vk = Some((old_header, old_vk));
        }
        Ok(())
    }

    /// Merge another device's copy of this vault into ours.
    ///
    /// `KeyRotated { remote_key_id }` if the remote was written under a newer key or a
    /// concurrent rotation (the user must enter that password and call
    /// [`VaultHandle::adopt_rotated`]); a remote under the key we replaced is read
    /// with that key.
    /// `Corrupt` for a different vault or an unreadable file.
    pub fn merge_remote(&mut self, remote: &[u8], now_ms: u64) -> Result<()> {
        let theirs = self.decode_own(remote)?;
        observe_vault(&mut self.clock, &theirs);
        self.vault = merge(&self.vault, &theirs, now_ms);
        Ok(())
    }

    /// Change the master password: new salt, new vault key, `key_id + 1`, new recovery
    /// key. The old key is kept in memory (see [`VaultHandle::merge_remote`] and
    /// [`VaultHandle::reencrypt_old`]). `WeakPassword` below 50 bits. `now_ms` is
    /// unused today; kept for API stability.
    pub fn change_password(&mut self, new_password: &str, _now_ms: u64) -> Result<RecoveryKey> {
        check_master(new_password)?;
        let key_id = self.header.key_id.checked_add(1).ok_or(VpError::Corrupt)?;
        let vk = Key32::random()?;
        let recovery = RecoveryKey::generate()?;
        let header = Header::create(
            new_password,
            self.header.kdf,
            random_salt()?,
            self.header.vault_id,
            key_id,
            &vk,
            &recovery,
        )?;
        let old_header = std::mem::replace(&mut self.header, header);
        let old_vk = std::mem::replace(&mut self.vk, vk);
        self.prev_vk = Some((old_header, old_vk));
        Ok(recovery)
    }

    /// Re-encrypt a file written under the previous (or current) key so it opens
    /// with the current password and recovery key. For rotating backups.
    pub fn reencrypt_old(&self, old_file: &[u8]) -> Result<Vec<u8>> {
        let vault = self.decode_own(old_file)?;
        self.encode_verified(&vault)
    }

    pub fn key_id(&self) -> u32 {
        self.header.key_id
    }

    pub fn vault_id(&self) -> Uuid {
        self.header.vault_id
    }

    /// Add an entry; returns its new id.
    pub fn add_entry(&mut self, mut e: NewEntry, now_ms: u64) -> Uuid {
        let hlc = self.clock.now(now_ms);
        let id = Uuid::new_v4();
        let entry = Entry {
            id,
            title: Field::new(std::mem::take(&mut e.title), hlc),
            urls: Field::new(std::mem::take(&mut e.urls), hlc),
            username: Field::new(std::mem::take(&mut e.username), hlc),
            password: Field::new(std::mem::take(&mut e.password), hlc),
            notes: Field::new(std::mem::take(&mut e.notes), hlc),
            created_at_ms: now_ms,
            password_history: Vec::new(),
            conflicts: Vec::new(),
        };
        self.vault.entries.insert(id, entry);
        id
    }

    /// Apply `patch` to a live entry. Only fields whose value changes are edited;
    /// editing a field also resolves its open conflicts. A new password goes through
    /// password history.
    pub fn update_entry(&mut self, id: Uuid, mut patch: EntryPatch, now_ms: u64) -> Result<()> {
        let e = self.vault.entries.get_mut(&id).ok_or(VpError::NotFound)?;
        let changed = |cur: &String, new: &Option<String>| new.as_ref().is_some_and(|n| n != cur);
        let any = changed(&e.title.value, &patch.title)
            || patch.urls.as_ref().is_some_and(|u| *u != e.urls.value)
            || changed(&e.username.value, &patch.username)
            || changed(&e.password.value, &patch.password)
            || changed(&e.notes.value, &patch.notes);
        if !any {
            return Ok(());
        }
        // Unchanged values stay in `patch`, which wipes them on drop.
        let hlc = self.clock.now(now_ms);
        if let Some(v) = patch.title.take_if(|v| *v != e.title.value) {
            e.title.edit(v, hlc);
            clear_conflicts(e, FieldName::Title);
        }
        if let Some(v) = patch.urls.take_if(|v| *v != e.urls.value) {
            e.urls.edit(v, hlc);
            clear_conflicts(e, FieldName::Urls);
        }
        if let Some(v) = patch.username.take_if(|v| *v != e.username.value) {
            e.username.edit(v, hlc);
            clear_conflicts(e, FieldName::Username);
        }
        if let Some(v) = patch.password.take_if(|v| *v != e.password.value) {
            e.set_password(v, hlc);
            clear_conflicts(e, FieldName::Password);
        }
        if let Some(v) = patch.notes.take_if(|v| *v != e.notes.value) {
            e.notes.edit(v, hlc);
            clear_conflicts(e, FieldName::Notes);
        }
        Ok(())
    }

    /// Delete a live entry. It is tombstoned with the edits this device has seen and
    /// kept hidden in `deleted`, so a peer's unseen concurrent edit can resurrect it.
    pub fn delete_entry(&mut self, id: Uuid, now_ms: u64) -> Result<()> {
        let entry = self.vault.entries.remove(&id).ok_or(VpError::NotFound)?;
        let mut tomb = Tombstone::new(&entry, self.clock.now(now_ms));
        if let Some(old) = self.vault.tombstones.get(&id) {
            tomb.join(old);
        }
        self.vault.tombstones.insert(id, tomb);
        self.vault.deleted.insert(id, entry);
        Ok(())
    }

    /// Live entries, sorted by title (case-insensitive), then id.
    pub fn entries(&self) -> Vec<EntryView> {
        let mut v: Vec<&Entry> = self.vault.entries.values().collect();
        v.sort_by_cached_key(|e| (e.title.value.to_lowercase(), e.id));
        v.into_iter().map(EntryView::of).collect()
    }

    /// One live entry; `NotFound` if missing or deleted.
    pub fn entry(&self, id: Uuid) -> Result<EntryView> {
        self.vault
            .entries
            .get(&id)
            .map(EntryView::of)
            .ok_or(VpError::NotFound)
    }

    /// Dismiss every open conflict of an entry, keeping the current values. Survives
    /// sync: the entry has seen the dismissed edits, so merge drops them on peers.
    pub fn dismiss_conflicts(&mut self, id: Uuid) -> Result<()> {
        let e = self.vault.entries.get_mut(&id).ok_or(VpError::NotFound)?;
        e.conflicts.clear();
        Ok(())
    }

    /// Live entries for a page URL, exact-host matches first (see [`match_entries`]).
    pub fn matches(&self, url: &str) -> Vec<EntryView> {
        match_entries(&self.vault, url)
            .into_iter()
            .filter_map(|m| self.vault.entries.get(&m.id).map(EntryView::of))
            .collect()
    }

    /// Generator rule for a site (URL or domain); the default rule if none is set.
    pub fn site_rule(&self, domain: &str) -> GenRule {
        self.vault
            .site_rules
            .get(&rule_key(domain))
            .map(|r| r.rule.clone())
            .unwrap_or_default()
    }

    /// Set the generator rule for a site (URL or domain). `InvalidRule` if the rule
    /// is invalid or the domain is empty.
    pub fn set_site_rule(&mut self, domain: &str, rule: GenRule, now_ms: u64) -> Result<()> {
        rule.validate()?;
        let key = rule_key(domain);
        if key.is_empty() {
            return Err(VpError::InvalidRule("domain must not be empty".into()));
        }
        let hlc = self.clock.now(now_ms);
        self.vault.site_rules.insert(
            key.clone(),
            SiteRule {
                domain: key,
                rule,
                hlc,
            },
        );
        Ok(())
    }

    /// Import a Chrome password export, adding every valid row as a new entry.
    pub fn import_csv(&mut self, data: &str, now_ms: u64) -> Result<ImportReport> {
        let csv_io::ImportReport { entries, skipped } =
            csv_io::import_chrome_csv(data, &mut self.clock, now_ms)?;
        let imported = entries.len();
        for e in entries {
            self.vault.entries.insert(e.id, e);
        }
        Ok(ImportReport { imported, skipped })
    }

    /// Export live entries as Chrome-format CSV.
    pub fn export_csv(&self) -> Zeroizing<String> {
        csv_io::export_csv(&self.vault)
    }
}

//! Vault data model.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::generator::GenRule;
use crate::hlc::Hlc;

const MAX_HISTORY: usize = 5;

/// Per-device count of edits a field value has seen.
pub type VersionVector = BTreeMap<Uuid, u64>;

/// A value with the timestamp of its last write.
///
/// `vv` counts the edits (per device) this value has seen; merge uses it to tell
/// sequential edits (one supersedes the other) from concurrent ones (conflict).
/// The edit that produced `value` is `(hlc.device, vv[hlc.device])`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field<T> {
    pub value: T,
    pub hlc: Hlc,
    #[serde(default)]
    pub vv: VersionVector,
}

impl<T> Field<T> {
    /// A freshly created value: the first edit on `hlc.device`.
    pub fn new(value: T, hlc: Hlc) -> Self {
        Self {
            value,
            hlc,
            vv: BTreeMap::from([(hlc.device, 1)]),
        }
    }

    /// Record a new edit at `hlc` on top of everything this value has seen.
    fn stamp(&mut self, hlc: Hlc) {
        self.hlc = hlc;
        let n = self.vv.entry(hlc.device).or_insert(0);
        *n = n.saturating_add(1);
    }
}

impl<T: Zeroize> Field<T> {
    /// Replace the value (wiping the old one) as a new edit at `hlc`.
    /// `hlc` must come from a clock that has observed this field (see [`crate::hlc::HlcClock::observe`]).
    pub fn edit(&mut self, value: T, hlc: Hlc) {
        self.value.zeroize();
        self.value = value;
        self.stamp(hlc);
    }
}

// Redacted: the value may be a password.
impl<T> fmt::Debug for Field<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("value", &"<redacted>")
            .field("hlc", &self.hlc)
            .field("vv", &self.vv)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FieldName {
    Title,
    Urls,
    Username,
    Password,
    Notes,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItem {
    pub password: String,
    pub replaced_at: Hlc,
}

impl Drop for HistoryItem {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for HistoryItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryItem")
            .field("replaced_at", &self.replaced_at)
            .finish_non_exhaustive()
    }
}

/// A losing value from a merge, kept for the user to resolve.
/// For `Urls`, `value` holds the URLs joined with `\n`.
/// `(hlc.device, seq)` identifies the losing edit (see [`Field::vv`]).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub field: FieldName,
    pub value: String,
    pub hlc: Hlc,
    #[serde(default)]
    pub seq: u64,
}

impl Drop for Conflict {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl fmt::Debug for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conflict")
            .field("field", &self.field)
            .field("hlc", &self.hlc)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    pub title: Field<String>,
    pub urls: Field<Vec<String>>,
    pub username: Field<String>,
    pub password: Field<String>,
    pub notes: Field<String>,
    pub created_at_ms: u64,
    pub password_history: Vec<HistoryItem>,
    pub conflicts: Vec<Conflict>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        // History and conflicts wipe themselves on drop.
        self.password.value.zeroize();
        self.notes.value.zeroize();
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("title", &self.title.value)
            .finish_non_exhaustive()
    }
}

impl Entry {
    /// Every field's name, version vector and timestamp.
    pub fn field_versions(&self) -> [(FieldName, &VersionVector, &Hlc); 5] {
        [
            (FieldName::Title, &self.title.vv, &self.title.hlc),
            (FieldName::Urls, &self.urls.vv, &self.urls.hlc),
            (FieldName::Username, &self.username.vv, &self.username.hlc),
            (FieldName::Password, &self.password.vv, &self.password.hlc),
            (FieldName::Notes, &self.notes.vv, &self.notes.hlc),
        ]
    }

    /// Conflicts to show the user: one per `(field, value)` (latest hlc), leaving out
    /// values equal to the field's current value. `conflicts` itself may hold several
    /// edits per value; merge needs each edit's identity.
    pub fn open_conflicts(&self) -> Vec<&Conflict> {
        let mut open: Vec<&Conflict> = self
            .conflicts
            .iter()
            .filter(|c| !self.is_current(c))
            .collect();
        open.sort_by(|x, y| (x.field, &x.value, y.hlc).cmp(&(y.field, &y.value, x.hlc)));
        open.dedup_by(|later, kept| later.field == kept.field && later.value == kept.value);
        open.sort_by(|x, y| (x.hlc, x.field, &x.value).cmp(&(y.hlc, y.field, &y.value)));
        open
    }

    fn is_current(&self, c: &Conflict) -> bool {
        match c.field {
            FieldName::Title => c.value == self.title.value,
            FieldName::Urls => c.value == self.urls.value.join("\n"),
            FieldName::Username => c.value == self.username.value,
            FieldName::Password => c.value == self.password.value,
            FieldName::Notes => c.value == self.notes.value,
        }
    }

    /// Latest timestamp among all fields.
    pub fn max_hlc(&self) -> &Hlc {
        [
            &self.urls.hlc,
            &self.username.hlc,
            &self.password.hlc,
            &self.notes.hlc,
        ]
        .into_iter()
        .fold(&self.title.hlc, |m, h| if h > m { h } else { m })
    }

    /// Replace the password, moving the old one into history (last 5 kept).
    pub fn set_password(&mut self, new: String, hlc: Hlc) {
        let old = std::mem::replace(&mut self.password.value, new);
        self.password.stamp(hlc);
        self.password_history.push(HistoryItem {
            password: old,
            replaced_at: hlc,
        });
        normalize_history(&mut self.password_history);
    }
}

/// Canonical history: one item per password (latest `replaced_at`), sorted by
/// `(replaced_at, password)`, newest [`MAX_HISTORY`] kept.
pub(crate) fn normalize_history(h: &mut Vec<HistoryItem>) {
    h.sort_by(|x, y| {
        x.password
            .cmp(&y.password)
            .then(y.replaced_at.cmp(&x.replaced_at))
    });
    h.dedup_by(|later, kept| later.password == kept.password);
    h.sort_by(|x, y| {
        x.replaced_at
            .cmp(&y.replaced_at)
            .then_with(|| x.password.cmp(&y.password))
    });
    if h.len() > MAX_HISTORY {
        let excess = h.len() - MAX_HISTORY;
        h.drain(..excess);
    }
}

/// Pointwise maximum of two version vectors.
pub(crate) fn join_vv(a: &mut VersionVector, b: &VersionVector) {
    for (d, n) in b {
        let m = a.entry(*d).or_insert(0);
        *m = (*m).max(*n);
    }
}

fn vv_le(a: &VersionVector, b: &VersionVector) -> bool {
    a.iter().all(|(d, n)| b.get(d).copied().unwrap_or(0) >= *n)
}

/// Marks a deleted entry: when, and which edits (per field) the deleting device had seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Deletion time; used for 180-day pruning.
    pub hlc: Hlc,
    /// Each field's version vector as the deleting device saw it.
    pub seen: BTreeMap<FieldName, VersionVector>,
}

impl Tombstone {
    /// Tombstone for deleting `entry` (as this device currently holds it) at `hlc`.
    pub fn new(entry: &Entry, hlc: Hlc) -> Self {
        Self {
            hlc,
            seen: entry
                .field_versions()
                .into_iter()
                .map(|(name, vv, _)| (name, vv.clone()))
                .collect(),
        }
    }

    /// True if the deleter had seen every edit in `entry`, i.e. it stays deleted.
    /// An edit the deleter had not seen (concurrent or later) resurrects the entry.
    /// Fields without version data fall back to comparing timestamps.
    pub fn covers(&self, entry: &Entry) -> bool {
        let empty = VersionVector::new();
        entry.field_versions().into_iter().all(|(name, vv, hlc)| {
            vv_le(vv, self.seen.get(&name).unwrap_or(&empty))
                && (!vv.is_empty() || *hlc <= self.hlc)
        })
    }

    /// Combine two tombstones for the same entry: max hlc, pointwise max snapshots.
    pub fn join(&mut self, other: &Tombstone) {
        self.hlc = self.hlc.max(other.hlc);
        for (name, vv) in &other.seen {
            join_vv(self.seen.entry(*name).or_default(), vv);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteRule {
    pub domain: String,
    pub rule: GenRule,
    pub hlc: Hlc,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Vault {
    /// Live entries.
    pub entries: BTreeMap<Uuid, Entry>,
    pub site_rules: BTreeMap<String, SiteRule>,
    pub tombstones: BTreeMap<Uuid, Tombstone>,
    /// Entries a merge found deleted ([`Tombstone::covers`]). Kept, hidden, until the
    /// tombstone is pruned so a later edit that resurrects the entry merges with all
    /// known edits regardless of sync order. Not shown to the user.
    #[serde(default)]
    pub deleted: BTreeMap<Uuid, Entry>,
}

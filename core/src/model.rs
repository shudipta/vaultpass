//! Vault data model.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::generator::GenRule;
use crate::hlc::Hlc;

const MAX_HISTORY: usize = 5;

/// A value with the timestamp of its last write.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field<T> {
    pub value: T,
    pub hlc: Hlc,
}

// Redacted: the value may be a password.
impl<T> fmt::Debug for Field<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("value", &"<redacted>")
            .field("hlc", &self.hlc)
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub field: FieldName,
    pub value: String,
    pub hlc: Hlc,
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
        self.password.hlc = hlc;
        self.password_history.push(HistoryItem {
            password: old,
            replaced_at: hlc,
        });
        if self.password_history.len() > MAX_HISTORY {
            let excess = self.password_history.len() - MAX_HISTORY;
            self.password_history.drain(..excess);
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
    pub entries: BTreeMap<Uuid, Entry>,
    pub site_rules: BTreeMap<String, SiteRule>,
    pub tombstones: BTreeMap<Uuid, Hlc>,
}

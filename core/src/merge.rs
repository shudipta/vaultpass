//! Deterministic merge of two vault replicas.
//!
//! Each field is a multi-value register: its *frontier* is the current value plus its
//! open conflicts, each identified by the edit ("dot" = device, per-device count) that
//! wrote it. Merging keeps every frontier value the other side has not seen, drops values
//! the other side saw and superseded (an informed edit, or a dismissed conflict), picks
//! the highest `(hlc, value)` as the winner and records the rest. Sequential edits never
//! conflict; concurrent edits do. A tombstone deletes an entry only if the deleter had
//! seen every edit in it; dead entries are kept in [`Vault::deleted`] until the tombstone
//! is pruned. The result is commutative, associative and idempotent as long as every
//! edit's `hlc` is from a clock that observed what it overwrote.

use std::collections::BTreeSet;

use uuid::Uuid;
use zeroize::Zeroize;

use crate::hlc::Hlc;
use crate::model::{
    join_vv, normalize_history, Conflict, Entry, Field, FieldName, HistoryItem, SiteRule, Vault,
    VersionVector,
};

/// Tombstones (and the soft-deleted entries they hide) are dropped after 180 days.
pub const TOMBSTONE_TTL_MS: u64 = 180 * 24 * 60 * 60 * 1000;

/// Merge two replicas. The result does not depend on argument order.
///
/// Tombstones with `wall_ms < min(now_ms, newest wall_ms in a or b) - 180 days` are
/// pruned. Capping by the newest timestamp in the data means a device whose clock is
/// far ahead cannot prune tombstones that are fresh by everyone else's clock.
pub fn merge(a: &Vault, b: &Vault, now_ms: u64) -> Vault {
    let newest = max_wall_ms(a).max(max_wall_ms(b));
    let cutoff = now_ms.min(newest).saturating_sub(TOMBSTONE_TTL_MS);
    let mut out = Vault::default();

    let mut tombstones = a.tombstones.clone();
    for (id, tb) in &b.tombstones {
        match tombstones.get_mut(id) {
            Some(t) => t.join(tb),
            None => {
                tombstones.insert(*id, tb.clone());
            }
        }
    }

    let ids: BTreeSet<Uuid> = [&a.entries, &a.deleted, &b.entries, &b.deleted]
        .into_iter()
        .flat_map(|m| m.keys().copied())
        .collect();
    for id in ids {
        let mut versions = [&a.entries, &a.deleted, &b.entries, &b.deleted]
            .into_iter()
            .filter_map(|m| m.get(&id));
        let Some(first) = versions.next() else {
            continue;
        };
        let merged = versions.fold(merge_entry(first, first), |acc, e| merge_entry(&acc, e));
        match tombstones.get(&id) {
            Some(t) if t.covers(&merged) => {
                if t.hlc.wall_ms >= cutoff {
                    out.deleted.insert(id, merged);
                }
            }
            _ => {
                out.entries.insert(id, merged);
            }
        }
    }

    tombstones.retain(|_, t| t.hlc.wall_ms >= cutoff);
    out.tombstones = tombstones;

    out.site_rules = a.site_rules.clone();
    for (domain, rb) in &b.site_rules {
        match out.site_rules.get(domain) {
            Some(ra) if rule_key(ra) >= rule_key(rb) => {}
            _ => {
                out.site_rules.insert(domain.clone(), rb.clone());
            }
        }
    }
    out
}

/// The newest `wall_ms` of any timestamp in `v` (0 for an empty vault).
fn max_wall_ms(v: &Vault) -> u64 {
    let entries = v.entries.values().chain(v.deleted.values()).flat_map(|e| {
        e.field_versions()
            .into_iter()
            .map(|(_, _, h)| h.wall_ms)
            .chain(e.password_history.iter().map(|h| h.replaced_at.wall_ms))
            .chain(e.conflicts.iter().map(|c| c.hlc.wall_ms))
            .collect::<Vec<_>>()
    });
    entries
        .chain(v.tombstones.values().map(|t| t.hlc.wall_ms))
        .chain(v.site_rules.values().map(|r| r.hlc.wall_ms))
        .max()
        .unwrap_or(0)
}

/// Higher hlc wins; on an (impossible in practice) hlc tie, compare the rule itself.
fn rule_key(r: &SiteRule) -> impl Ord + '_ {
    let g = &r.rule;
    (
        r.hlc,
        (g.length, g.upper, g.lower, g.digits, g.symbols),
        (&g.symbol_set, g.exclude_lookalikes, &r.domain),
    )
}

fn merge_entry(a: &Entry, b: &Entry) -> Entry {
    let mut conflicts = Vec::new();
    let title = merge_register(FieldName::Title, a, b, |e| &e.title, &mut conflicts);
    let urls = merge_register(FieldName::Urls, a, b, |e| &e.urls, &mut conflicts);
    let username = merge_register(FieldName::Username, a, b, |e| &e.username, &mut conflicts);
    let notes = merge_register(FieldName::Notes, a, b, |e| &e.notes, &mut conflicts);

    // Password losers go to history (permanent, newest 5), not to conflicts.
    let mut password_history: Vec<HistoryItem> = a
        .password_history
        .iter()
        .chain(&b.password_history)
        .cloned()
        .collect();
    let (password, losers) = resolve(&a.password, &[], &b.password, &[], FieldName::Password);
    for l in losers.iter().filter(|l| l.value != password.value) {
        password_history.push(HistoryItem {
            password: l.value.clone(),
            replaced_at: l.hlc,
        });
    }
    normalize_history(&mut password_history);

    // Merge never creates Password conflicts; pass any through untouched.
    conflicts.extend(
        a.conflicts
            .iter()
            .chain(&b.conflicts)
            .filter(|c| c.field == FieldName::Password)
            .cloned(),
    );
    conflicts
        .sort_by(|x, y| (x.hlc, x.field, &x.value, x.seq).cmp(&(y.hlc, y.field, &y.value, y.seq)));
    conflicts.dedup();

    Entry {
        id: a.id,
        title,
        urls,
        username,
        password,
        notes,
        created_at_ms: a.created_at_ms.min(b.created_at_ms),
        password_history,
        conflicts,
    }
}

/// Merge one non-password field; every other surviving frontier value becomes a conflict.
/// Values equal to the winner are kept too (their edit identity matters for later
/// merges); [`Entry::open_conflicts`] hides them from the user.
fn merge_register<T: RegisterValue>(
    name: FieldName,
    a: &Entry,
    b: &Entry,
    get: impl Fn(&Entry) -> &Field<T>,
    conflicts: &mut Vec<Conflict>,
) -> Field<T> {
    let (field, losers) = resolve(get(a), &a.conflicts, get(b), &b.conflicts, name);
    for l in &losers {
        conflicts.push(Conflict {
            field: name,
            value: l.value.to_text(),
            hlc: l.hlc,
            seq: l.seq,
        });
    }
    field
}

/// A value on a field's frontier, written by edit `(hlc.device, seq)`.
#[derive(Clone, PartialEq)]
struct Candidate<T: Zeroize> {
    value: T,
    hlc: Hlc,
    seq: u64,
}

impl<T: Zeroize> Drop for Candidate<T> {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

trait RegisterValue: Clone + Ord + Zeroize {
    fn to_text(&self) -> String;
    fn from_text(s: &str) -> Self;
}

impl RegisterValue for String {
    fn to_text(&self) -> String {
        self.clone()
    }
    fn from_text(s: &str) -> Self {
        s.to_string()
    }
}

impl RegisterValue for Vec<String> {
    fn to_text(&self) -> String {
        self.join("\n")
    }
    fn from_text(s: &str) -> Self {
        s.split('\n').map(str::to_string).collect()
    }
}

/// Whether a version vector has seen edit `(device, seq)`. `seq == 0` (no version
/// information, e.g. legacy data) is never considered seen, so nothing is dropped.
fn seen(vv: &VersionVector, device: Uuid, seq: u64) -> bool {
    seq > 0 && vv.get(&device).copied().unwrap_or(0) >= seq
}

/// The field's current value plus its open conflicts for `name`.
fn frontier<T: RegisterValue>(
    f: &Field<T>,
    conflicts: &[Conflict],
    name: FieldName,
) -> Vec<Candidate<T>> {
    let current = Candidate {
        value: f.value.clone(),
        hlc: f.hlc,
        seq: f.vv.get(&f.hlc.device).copied().unwrap_or(0),
    };
    std::iter::once(current)
        .chain(
            conflicts
                .iter()
                .filter(|c| c.field == name)
                .map(|c| Candidate {
                    value: T::from_text(&c.value),
                    hlc: c.hlc,
                    seq: c.seq,
                }),
        )
        .collect()
}

/// Merge two frontiers. A value survives unless the other side has seen its edit and
/// no longer holds it (superseded or dismissed there). Returns the winner — highest
/// `(hlc, value)` — with vv = pointwise max, and the other survivors, sorted.
fn resolve<T: RegisterValue>(
    fa: &Field<T>,
    conf_a: &[Conflict],
    fb: &Field<T>,
    conf_b: &[Conflict],
    name: FieldName,
) -> (Field<T>, Vec<Candidate<T>>) {
    let ca = frontier(fa, conf_a, name);
    let cb = frontier(fb, conf_b, name);
    let mut kept: Vec<Candidate<T>> = Vec::new();
    for (mine, theirs, their_vv) in [(&ca, &cb, &fb.vv), (&cb, &ca, &fa.vv)] {
        for c in mine {
            let shared = theirs
                .iter()
                .any(|o| o.hlc.device == c.hlc.device && o.seq == c.seq);
            if shared || !seen(their_vv, c.hlc.device, c.seq) {
                kept.push(c.clone());
            }
        }
    }
    if kept.is_empty() {
        // Only reachable with inconsistent version data; fall back to both values.
        kept.push(ca[0].clone());
        kept.push(cb[0].clone());
    }
    kept.sort_by(|x, y| (x.hlc, &x.value, x.seq).cmp(&(y.hlc, &y.value, y.seq)));
    kept.dedup();

    let mut vv = fa.vv.clone();
    join_vv(&mut vv, &fb.vv);
    let field = match kept.pop() {
        Some(w) => Field {
            value: w.value.clone(),
            hlc: w.hlc,
            vv,
        },
        None => fa.clone(), // unreachable: `kept` is non-empty
    };
    (field, kept)
}

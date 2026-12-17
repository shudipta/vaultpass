use proptest::prelude::*;
use uuid::Uuid;
use vaultpass_core::generator::GenRule;
use vaultpass_core::hlc::{Hlc, HlcClock};
use vaultpass_core::merge::merge;
use vaultpass_core::model::{Entry, Field, FieldName, SiteRule, Tombstone, Vault};

const DAY_MS: u64 = 86_400_000;
const T0: u64 = 1_796_000_000_000; // late 2026
const WALL_2040: u64 = 2_208_988_800_000;

fn device(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn new_entry(id: Uuid, h: Hlc, password: &str) -> Entry {
    Entry {
        id,
        title: Field::new("Example".to_string(), h),
        urls: Field::new(vec!["https://example.com".to_string()], h),
        username: Field::new("alice".to_string(), h),
        password: Field::new(password.to_string(), h),
        notes: Field::new(String::new(), h),
        created_at_ms: h.wall_ms,
        password_history: vec![],
        conflicts: vec![],
    }
}

/// Raise `clock` above every timestamp in `v`, as a sync would.
fn observe_all(clock: &mut HlcClock, v: &Vault) {
    for e in v.entries.values().chain(v.deleted.values()) {
        clock.observe(e.max_hlc());
    }
    for t in v.tombstones.values() {
        clock.observe(&t.hlc);
    }
    for r in v.site_rules.values() {
        clock.observe(&r.hlc);
    }
}

struct Dev {
    clock: HlcClock,
    vault: Vault,
}

/// Device A creates one entry; device B has synced it. Both clocks are past creation.
fn two_devices() -> (Dev, Dev, Uuid) {
    let id = Uuid::from_u128(42);
    let mut ca = HlcClock::new(device(1));
    let mut va = Vault::default();
    va.entries.insert(id, new_entry(id, ca.now(T0), "p0"));
    let mut cb = HlcClock::new(device(2));
    observe_all(&mut cb, &va);
    let vb = va.clone();
    (
        Dev {
            clock: ca,
            vault: va,
        },
        Dev {
            clock: cb,
            vault: vb,
        },
        id,
    )
}

fn entry_mut(d: &mut Dev, id: Uuid) -> &mut Entry {
    d.vault.entries.get_mut(&id).unwrap()
}

fn both_ways(a: &Vault, b: &Vault) -> Vault {
    let ab = merge(a, b, T0);
    let ba = merge(b, a, T0);
    assert_eq!(ab, ba, "merge must not depend on argument order");
    ab
}

/// Delete as a device would: tombstone records what this device had seen of the entry.
fn delete(d: &mut Dev, id: Uuid, wall: u64) {
    let h = d.clock.now(wall);
    if let Some(e) = d.vault.entries.remove(&id) {
        let mut t = Tombstone::new(&e, h);
        if let Some(old) = d.vault.tombstones.get(&id) {
            t.join(old);
        }
        d.vault.tombstones.insert(id, t);
    }
}

/// `to` syncs from `from`: observe its clocks, then merge.
fn sync(from: &Dev, to: &mut Dev) {
    observe_all(&mut to.clock, &from.vault);
    to.vault = merge(&to.vault, &from.vault, T0);
}

#[test]
fn different_fields_both_survive() {
    let (mut a, mut b, id) = two_devices();
    let h = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).username.edit("bob".into(), h);
    let h = b.clock.now(T0 + 20);
    entry_mut(&mut b, id).notes.edit("note".into(), h);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.username.value, "bob");
    assert_eq!(e.notes.value, "note");
    assert!(e.conflicts.is_empty());
    assert!(e.password_history.is_empty());
}

#[test]
fn same_field_password_loser_goes_to_history() {
    let (mut a, mut b, id) = two_devices();
    let ha = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).set_password("pa".into(), ha);
    let hb = b.clock.now(T0 + 20);
    entry_mut(&mut b, id).set_password("pb".into(), hb);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.password.value, "pb");
    assert!(e
        .password_history
        .iter()
        .any(|h| h.password == "pa" && h.replaced_at == ha));
    let p0 = e
        .password_history
        .iter()
        .filter(|h| h.password == "p0")
        .count();
    assert_eq!(p0, 1, "old password listed once");
    assert!(e.conflicts.is_empty());
}

#[test]
fn same_field_notes_loser_goes_to_conflicts() {
    let (mut a, mut b, id) = two_devices();
    let ha = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).notes.edit("from a".into(), ha);
    let hb = b.clock.now(T0 + 20);
    entry_mut(&mut b, id).notes.edit("from b".into(), hb);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.notes.value, "from b");
    assert_eq!(e.conflicts.len(), 1);
    assert_eq!(e.open_conflicts().len(), 1);
    assert_eq!(e.conflicts[0].field, FieldName::Notes);
    assert_eq!(e.conflicts[0].value, "from a");
    assert_eq!(e.conflicts[0].hlc, ha);
    assert!(e.password_history.is_empty());
}

#[test]
fn delete_beats_older_edit() {
    // B had seen A's edit when it deleted the entry.
    let (mut a, mut b, id) = two_devices();
    let h = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).title.edit("edited".into(), h);
    sync(&a, &mut b);
    delete(&mut b, id, T0 + 20);
    let m = both_ways(&a.vault, &b.vault);
    assert!(!m.entries.contains_key(&id));
    assert!(m.deleted.contains_key(&id));
    assert!(m.tombstones.contains_key(&id));
}

#[test]
fn concurrent_edit_survives_later_delete() {
    // A changes the password without seeing the delete; B's clock is ahead.
    let (mut a, mut b, id) = two_devices();
    let h1 = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).set_password("new secret".into(), h1);
    delete(&mut b, id, T0 + 5_000);
    assert!(b.vault.tombstones[&id].hlc > h1);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.password.value, "new secret");
    assert!(m.deleted.is_empty());
}

#[test]
fn concurrent_equal_values_are_order_independent() {
    let (mut x, mut y, id) = two_devices();
    let mut z = Dev {
        clock: HlcClock::new(device(3)),
        vault: x.vault.clone(),
    };
    observe_all(&mut z.clock, &x.vault);
    let h = x.clock.now(T0 + 10);
    entry_mut(&mut x, id).notes.edit("same".into(), h);
    let h = y.clock.now(T0 + 20);
    entry_mut(&mut y, id).notes.edit("same".into(), h);
    let h = z.clock.now(T0 + 30);
    entry_mut(&mut z, id).notes.edit("z".into(), h);
    let (a, b, c) = (&x.vault, &y.vault, &z.vault);
    let left = merge(&merge(a, b, T0), c, T0);
    let right = merge(a, &merge(b, c, T0), T0);
    let other = merge(&merge(a, c, T0), b, T0);
    assert_eq!(left, right);
    assert_eq!(left, other);
    let e = &left.entries[&id];
    assert_eq!(e.notes.value, "z");
    let open = e.open_conflicts();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].value, "same");
    // Two equal concurrent edits alone show no conflict.
    let xy = both_ways(a, b);
    assert!(xy.entries[&id].open_conflicts().is_empty());
}

#[test]
fn edit_after_delete_resurrects() {
    let (mut a, mut b, id) = two_devices();
    delete(&mut b, id, T0 + 10);
    let h = a.clock.now(T0 + 20);
    entry_mut(&mut a, id).title.edit("edited".into(), h);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.title.value, "edited");
    assert_eq!(e.password.value, "p0");
}

#[test]
fn resurrection_is_order_independent() {
    // x: notes edit before the delete; y: title edit after the delete (unaware of it).
    let (mut x, mut y, id) = two_devices();
    let mut d = Dev {
        clock: HlcClock::new(device(3)),
        vault: x.vault.clone(),
    };
    observe_all(&mut d.clock, &x.vault);
    let h = x.clock.now(T0 + 10);
    entry_mut(&mut x, id).notes.edit("x notes".into(), h);
    delete(&mut d, id, T0 + 20);
    let h = y.clock.now(T0 + 30);
    entry_mut(&mut y, id).title.edit("y title".into(), h);
    let (a, b, c) = (&x.vault, &y.vault, &d.vault);
    let left = merge(&merge(a, b, T0), c, T0);
    let right = merge(a, &merge(b, c, T0), T0);
    let other = merge(&merge(a, c, T0), b, T0);
    assert_eq!(left, right);
    assert_eq!(left, other);
    let e = &left.entries[&id];
    assert_eq!(e.title.value, "y title");
    assert_eq!(
        e.notes.value, "x notes",
        "edit unseen by the deleter is kept"
    );
}

#[test]
fn old_tombstones_pruned_after_180_days() {
    let (mut a, b, id) = two_devices();
    delete(&mut a, id, T0 + 10);
    // Pruning needs data newer than the tombstone by 180 days: here, an entry created
    // 181 days later (the cutoff is capped by the newest timestamp in the inputs).
    let later_id = Uuid::from_u128(43);
    let mut later = Vault::default();
    let h = a.clock.now(T0 + 181 * DAY_MS);
    later.entries.insert(later_id, new_entry(later_id, h, "p1"));

    let fresh = merge(&a.vault, &later, T0 + 179 * DAY_MS);
    assert!(fresh.tombstones.contains_key(&id));
    let old = merge(&a.vault, &later, T0 + 181 * DAY_MS);
    assert!(old.tombstones.is_empty());
    // Without newer data, a clock 181 days on alone does not prune.
    let idle = merge(&a.vault, &Vault::default(), T0 + 181 * DAY_MS);
    assert!(idle.tombstones.contains_key(&id));
    // A pruned tombstone takes its soft-deleted data with it.
    let dead = merge(&a.vault, &b.vault, T0 + 179 * DAY_MS);
    assert!(!dead.entries.contains_key(&id));
    let pruned = merge(&dead, &later, T0 + 181 * DAY_MS);
    assert!(!pruned.entries.contains_key(&id));
    assert!(pruned.deleted.is_empty());
    assert!(pruned.tombstones.is_empty());
}

/// A device whose wall clock is far in the future must not prune a fresh tombstone:
/// the prune cutoff is capped by the newest timestamp in the data being merged.
#[test]
fn far_future_clock_does_not_prune_fresh_tombstone() {
    let (mut a, b, id) = two_devices();
    let stale = b.vault.clone();
    delete(&mut a, id, T0 + 10);
    // Device C, its clock in 2040, merges A's upload and re-uploads it.
    let c_upload = merge(&a.vault, &Vault::default(), WALL_2040);
    assert!(
        c_upload.tombstones.contains_key(&id),
        "fresh tombstone pruned by a far-future clock"
    );
    // A device that never saw the delete syncs C's upload: the entry stays deleted.
    let b_after = merge(&stale, &c_upload, T0 + 20);
    assert!(
        !b_after.entries.contains_key(&id),
        "deleted entry resurrected"
    );
}

#[test]
fn future_clock_device_does_not_block_later_edits() {
    let (mut a, mut b, id) = two_devices();
    let h = a.clock.now(WALL_2040);
    entry_mut(&mut a, id)
        .title
        .edit("from a (2040 clock)".into(), h);
    observe_all(&mut b.clock, &a.vault);
    b.vault = merge(&b.vault, &a.vault, T0);
    let h = b.clock.now(T0 + 50);
    entry_mut(&mut b, id).title.edit("from b".into(), h);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.title.value, "from b");
    assert!(e.conflicts.is_empty());
}

#[test]
fn sequential_edits_no_conflict() {
    let (mut a, b, id) = two_devices();
    for (i, t) in ["one", "two", "three"].into_iter().enumerate() {
        let h = a.clock.now(T0 + 10 * (i as u64 + 1));
        entry_mut(&mut a, id).title.edit(t.into(), h);
    }
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.title.value, "three");
    assert!(e.conflicts.is_empty());
    assert!(e.password_history.is_empty());
}

#[test]
fn sequential_password_change_no_duplicate_history() {
    let (mut a, b, id) = two_devices();
    let h = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).set_password("p1".into(), h);
    let m = both_ways(&a.vault, &b.vault);
    let e = &m.entries[&id];
    assert_eq!(e.password.value, "p1");
    assert_eq!(e.password_history.len(), 1);
    assert_eq!(e.password_history[0].password, "p0");
    assert!(e.conflicts.is_empty());
}

#[test]
fn dismissed_conflict_stays_dismissed() {
    let (mut a, mut b, id) = two_devices();
    let h = a.clock.now(T0 + 10);
    entry_mut(&mut a, id).notes.edit("from a".into(), h);
    let h = b.clock.now(T0 + 20);
    entry_mut(&mut b, id).notes.edit("from b".into(), h);
    a.vault = merge(&a.vault, &b.vault, T0);
    b.vault = a.vault.clone();
    assert_eq!(a.vault.entries[&id].conflicts.len(), 1);
    entry_mut(&mut a, id).conflicts.clear();
    let m = both_ways(&a.vault, &b.vault);
    assert!(m.entries[&id].conflicts.is_empty());
}

#[test]
fn site_rule_higher_hlc_wins() {
    let rule = |length: u8, wall: u64| SiteRule {
        domain: "example.com".into(),
        rule: GenRule {
            length,
            upper: true,
            lower: true,
            digits: true,
            symbols: false,
            symbol_set: String::new(),
            exclude_lookalikes: false,
        },
        hlc: Hlc {
            wall_ms: wall,
            counter: 0,
            device: device(wall as u128),
        },
    };
    let mut a = Vault::default();
    a.site_rules.insert("example.com".into(), rule(12, 5));
    let mut b = Vault::default();
    b.site_rules.insert("example.com".into(), rule(30, 9));
    let m = both_ways(&a, &b);
    assert_eq!(m.site_rules["example.com"].rule.length, 30);
}

// ---------- property tests ----------

#[derive(Debug, Clone)]
enum Op {
    Create(usize, usize),
    Edit(usize, usize, usize, usize),
    Delete(usize, usize),
    Sync(usize, usize),
    Dismiss(usize, usize),
    SetRule(usize, usize),
    Tick(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (0..3usize, 0..4usize).prop_map(|(d, e)| Op::Create(d, e)),
        6 => (0..3usize, 0..4usize, 0..5usize, 0..6usize).prop_map(|(d, e, f, v)| Op::Edit(d, e, f, v)),
        1 => (0..3usize, 0..4usize).prop_map(|(d, e)| Op::Delete(d, e)),
        4 => (0..3usize, 0..3usize).prop_map(|(f, t)| Op::Sync(f, t)),
        1 => (0..3usize, 0..4usize).prop_map(|(d, e)| Op::Dismiss(d, e)),
        1 => (0..3usize, 0..2usize).prop_map(|(d, r)| Op::SetRule(d, r)),
        1 => (0..40u64).prop_map(Op::Tick),
    ]
}

/// Simulated devices with skewed wall clocks that edit, delete, and sometimes sync
/// (merge, then observe) before editing, producing sequential and concurrent histories.
fn histories() -> impl Strategy<Value = Vec<Vault>> {
    (
        prop_oneof![1 => 1..=2usize, 3 => Just(3usize)],
        // Mostly one entry so devices keep colliding on the same fields.
        prop_oneof![3 => Just(1usize), 1 => 2..=4usize],
        prop::collection::vec(0..2_000u64, 3),
        prop::collection::vec(op(), 0..60),
    )
        .prop_map(|(n_dev, n_ent, skew, ops)| simulate(n_dev, n_ent, &skew, &ops))
}

fn simulate(n_dev: usize, n_ent: usize, skew: &[u64], ops: &[Op]) -> Vec<Vault> {
    let mut devs: Vec<Dev> = (0..n_dev)
        .map(|i| Dev {
            clock: HlcClock::new(device(i as u128 + 1)),
            vault: Vault::default(),
        })
        .collect();
    let mut created = vec![false; n_ent];
    let mut now = T0;
    for (n, op) in ops.iter().enumerate() {
        now += 1;
        let wall = |d: usize| now + skew[d];
        match *op {
            Op::Tick(dt) => now += dt,
            Op::Create(d, e) => {
                let (d, e) = (d % n_dev, e % n_ent);
                if !created[e] {
                    created[e] = true;
                    let id = Uuid::from_u128(1000 + e as u128);
                    let h = devs[d].clock.now(wall(d));
                    devs[d]
                        .vault
                        .entries
                        .insert(id, new_entry(id, h, &format!("pw{n}")));
                }
            }
            Op::Edit(d, e, f, v) => {
                // Half the edits draw from a tiny pool, so concurrent edits collide.
                let val = if v < 3 {
                    format!("pool{}", v % 2)
                } else {
                    format!("u{n}")
                };
                let (d, e) = (d % n_dev, e % n_ent);
                let id = Uuid::from_u128(1000 + e as u128);
                let dev = &mut devs[d];
                if let Some(entry) = dev.vault.entries.get_mut(&id) {
                    let h = dev.clock.now(wall(d));
                    match f {
                        0 => entry.title.edit(val, h),
                        1 => entry.urls.edit(vec![val], h),
                        2 => entry.username.edit(val, h),
                        3 => entry.set_password(val, h),
                        _ => entry.notes.edit(val, h),
                    }
                }
            }
            Op::Delete(d, e) => {
                let (d, e) = (d % n_dev, e % n_ent);
                let id = Uuid::from_u128(1000 + e as u128);
                delete(&mut devs[d], id, wall(d));
            }
            Op::Dismiss(d, e) => {
                let (d, e) = (d % n_dev, e % n_ent);
                let id = Uuid::from_u128(1000 + e as u128);
                if let Some(entry) = devs[d].vault.entries.get_mut(&id) {
                    entry.conflicts.clear();
                }
            }
            Op::SetRule(d, r) => {
                let d = d % n_dev;
                let h = devs[d].clock.now(wall(d));
                let domain = format!("site{r}.example");
                devs[d].vault.site_rules.insert(
                    domain.clone(),
                    SiteRule {
                        domain,
                        rule: GenRule {
                            length: (n % 50 + 8) as u8,
                            upper: true,
                            lower: true,
                            digits: n % 2 == 0,
                            symbols: false,
                            symbol_set: String::new(),
                            exclude_lookalikes: false,
                        },
                        hlc: h,
                    },
                );
            }
            Op::Sync(from, to) => {
                let (from, to) = (from % n_dev, to % n_dev);
                if from != to {
                    let src = devs[from].vault.clone();
                    let dst = &mut devs[to];
                    observe_all(&mut dst.clock, &src);
                    dst.vault = merge(&dst.vault, &src, 0);
                }
            }
        }
    }
    devs.into_iter().map(|d| d.vault).collect()
}

fn pick3(v: &[Vault]) -> (&Vault, &Vault, &Vault) {
    let n = v.len();
    (&v[0], &v[1 % n], &v[2 % n])
}

/// Every password in `src` (current or history) must survive in `merged`, unless it
/// fell out of the 5-item history window.
fn assert_passwords_kept(src: &Vault, merged: &Vault) -> Result<(), TestCaseError> {
    for e in src.entries.values().chain(src.deleted.values()) {
        let m = merged
            .entries
            .get(&e.id)
            .or_else(|| merged.deleted.get(&e.id));
        prop_assert!(m.is_some(), "entry {} vanished", e.id);
        let m = m.unwrap();
        // An edit the deleter never saw keeps the entry live.
        if let Some(t) = merged.tombstones.get(&e.id) {
            if !t.covers(e) {
                prop_assert!(
                    merged.entries.contains_key(&e.id),
                    "unseen edit hidden by delete"
                );
            }
        }
        let mut wanted = vec![(e.password.value.clone(), e.password.hlc)];
        wanted.extend(
            e.password_history
                .iter()
                .map(|h| (h.password.clone(), h.replaced_at)),
        );
        for (pw, at) in wanted {
            let kept =
                m.password.value == pw || m.password_history.iter().any(|h| h.password == pw);
            let windowed = m.password_history.len() == 5 && m.password_history[0].replaced_at >= at;
            prop_assert!(kept || windowed, "password lost from entry {}", e.id);
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn merge_commutative(v in histories()) {
        let (a, b, c) = pick3(&v);
        prop_assert_eq!(merge(a, b, 0), merge(b, a, 0));
        prop_assert_eq!(merge(a, c, 0), merge(c, a, 0));
        prop_assert_eq!(merge(b, c, 0), merge(c, b, 0));
    }

    #[test]
    fn merge_idempotent(v in histories()) {
        for x in &v {
            prop_assert_eq!(&merge(x, x, 0), x);
        }
        let (a, b, _) = pick3(&v);
        let m = merge(a, b, 0);
        prop_assert_eq!(merge(&m, &m, 0), m.clone());
        prop_assert_eq!(merge(&m, a, 0), m);
    }

    #[test]
    fn merge_associative(v in histories()) {
        let (a, b, c) = pick3(&v);
        prop_assert_eq!(
            merge(&merge(a, b, 0), c, 0),
            merge(a, &merge(b, c, 0), 0)
        );
    }

    #[test]
    fn no_password_lost(v in histories()) {
        let (a, b, _) = pick3(&v);
        let m = merge(a, b, 0);
        assert_passwords_kept(a, &m)?;
        assert_passwords_kept(b, &m)?;
    }
}

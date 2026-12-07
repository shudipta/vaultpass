use std::collections::BTreeMap;
use uuid::Uuid;
use vaultpass_core::generator::GenRule;
use vaultpass_core::hlc::{Hlc, HlcClock};
use vaultpass_core::model::{Conflict, Entry, Field, FieldName, SiteRule, Tombstone, Vault};

fn hlc(wall_ms: u64) -> Hlc {
    Hlc {
        wall_ms,
        counter: 0,
        device: Uuid::nil(),
    }
}

fn field<T>(value: T) -> Field<T> {
    Field::new(value, hlc(1))
}

fn entry(password: &str) -> Entry {
    Entry {
        id: Uuid::new_v4(),
        title: field("Example".to_string()),
        urls: field(vec!["https://example.com".to_string()]),
        username: field("alice".to_string()),
        password: field(password.to_string()),
        notes: field(String::new()),
        created_at_ms: 1,
        password_history: vec![],
        conflicts: vec![],
    }
}

#[test]
fn hlc_monotonic_when_wall_goes_backwards() {
    let mut c = HlcClock::new(Uuid::new_v4());
    let a = c.now(1000);
    let b = c.now(500);
    assert!(b > a);
}

#[test]
fn hlc_after_observe_exceeds_seen() {
    let mut c = HlcClock::new(Uuid::new_v4());
    let seen = Hlc {
        wall_ms: 2_208_988_800_000,
        counter: 7,
        device: Uuid::from_u128(u128::MAX),
    };
    c.observe(&seen);
    assert!(c.now(1000) > seen);
}

#[test]
fn hlc_counter_overflow_does_not_panic() {
    let mut c = HlcClock::new(Uuid::new_v4());
    let seen = Hlc {
        wall_ms: 10,
        counter: u32::MAX,
        device: Uuid::nil(),
    };
    c.observe(&seen);
    assert!(c.now(5) > seen);
}

#[test]
fn set_password_keeps_last_five() {
    let mut e = entry("p0");
    for i in 1..=7 {
        e.set_password(format!("p{i}"), hlc(10 + i));
    }
    assert_eq!(e.password.value, "p7");
    assert_eq!(e.password_history.len(), 5);
    assert_eq!(e.password_history[0].password, "p2");
    assert_eq!(e.password_history[4].password, "p6");
    assert_eq!(e.max_hlc(), &hlc(17));
}

#[test]
fn vault_cbor_roundtrip() {
    let mut e = entry("secret");
    e.conflicts.push(Conflict {
        field: FieldName::Notes,
        value: "x".into(),
        hlc: hlc(3),
        seq: 1,
    });
    let mut v = Vault::default();
    v.entries.insert(e.id, e);
    v.site_rules.insert(
        "example.com".into(),
        SiteRule {
            domain: "example.com".into(),
            rule: GenRule {
                length: 20,
                upper: true,
                lower: true,
                digits: true,
                symbols: true,
                symbol_set: "!@#".into(),
                exclude_lookalikes: false,
            },
            hlc: hlc(2),
        },
    );
    let t = Tombstone::new(&v.entries.values().next().unwrap().clone(), hlc(9));
    v.tombstones = BTreeMap::from([(Uuid::new_v4(), t)]);
    let mut buf = Vec::new();
    ciborium::into_writer(&v, &mut buf).unwrap();
    let back: Vault = ciborium::from_reader(buf.as_slice()).unwrap();
    assert_eq!(v, back);
}

#[test]
fn entry_debug_hides_password() {
    let mut e = entry("hunter2-secret");
    e.set_password("newer-secret".into(), hlc(5));
    let s = format!("{e:?}");
    assert!(!s.contains("hunter2-secret"));
    assert!(!s.contains("newer-secret"));
    assert!(s.contains("Example"));
    let f = format!("{:?}", e.password);
    assert!(!f.contains("newer-secret"));
    let h = format!("{:?}", e.password_history);
    assert!(!h.contains("hunter2-secret"));
}

#[test]
fn field_edit_bumps_version_vector() {
    let d = Uuid::from_u128(7);
    let at = |w| Hlc {
        wall_ms: w,
        counter: 0,
        device: d,
    };
    let mut f = Field::new("a".to_string(), at(1));
    assert_eq!(f.vv, BTreeMap::from([(d, 1)]));
    f.edit("b".to_string(), at(2));
    assert_eq!((f.value.as_str(), f.hlc, f.vv[&d]), ("b", at(2), 2));
    let mut e = entry("p0");
    e.set_password("p1".into(), at(3));
    assert_eq!(e.password.vv[&d], 1);
    assert_eq!(e.password.hlc, at(3));
}

#[test]
fn set_password_lists_each_old_password_once() {
    let mut e = entry("p0");
    for (i, p) in ["p1", "p0", "p2"].into_iter().enumerate() {
        e.set_password(p.into(), hlc(10 + i as u64));
    }
    let h: Vec<_> = e
        .password_history
        .iter()
        .map(|h| h.password.as_str())
        .collect();
    assert_eq!(h, ["p1", "p0"]);
    assert_eq!(e.password_history[1].replaced_at, hlc(12));
}

#[test]
fn open_conflicts_dedupes_and_hides_current_value() {
    let mut e = entry("pw");
    e.notes.value = "current".into();
    for (v, w) in [("current", 2), ("other", 3), ("other", 4)] {
        e.conflicts.push(Conflict {
            field: FieldName::Notes,
            value: v.into(),
            hlc: hlc(w),
            seq: w,
        });
    }
    let open = e.open_conflicts();
    assert_eq!(open.len(), 1);
    assert_eq!((open[0].value.as_str(), open[0].hlc), ("other", hlc(4)));
}

#[test]
fn tombstone_covers_only_seen_edits() {
    let d = Uuid::from_u128(9);
    let at = |w| Hlc {
        wall_ms: w,
        counter: 0,
        device: d,
    };
    let mut e = entry("p0");
    e.title = Field::new("t".into(), at(1));
    let t = Tombstone::new(&e, at(5));
    assert!(t.covers(&e));
    e.title.edit("t2".into(), at(2)); // lower hlc than the delete, but unseen
    assert!(!t.covers(&e));
    let mut t2 = Tombstone::new(&e, at(6));
    t2.join(&t);
    assert!(t2.covers(&e));
    assert_eq!(t2.hlc, at(6));
}

use uuid::Uuid;
use vaultpass_core::crypto::KdfParams;
use vaultpass_core::format::read_header;
use vaultpass_core::generator::GenRule;
use vaultpass_core::handle::{EntryPatch, NewEntry, VaultHandle};
use vaultpass_core::VpError;

const PW: &str = "Tq8#vL2!pZ9@rX4m";
const PW2: &str = "N7$kW3^bQ1&yH6*c";
const T0: u64 = 1_700_000_000_000;

fn new_entry(title: &str, url: &str, user: &str, pass: &str) -> NewEntry {
    NewEntry {
        title: title.to_string(),
        urls: vec![url.to_string()],
        username: user.to_string(),
        password: pass.to_string(),
        notes: String::new(),
    }
}

fn fresh() -> VaultHandle {
    VaultHandle::create(PW, KdfParams::default(), T0).unwrap().0
}

fn patch() -> EntryPatch {
    EntryPatch::default()
}

/// `EntryPatch` zeroizes on drop, so struct-update syntax is unavailable.
fn patch_with(f: impl FnOnce(&mut EntryPatch)) -> EntryPatch {
    let mut p = EntryPatch::default();
    f(&mut p);
    p
}

/// Two devices sharing one vault, each holding a copy of entry `id`.
fn two_devices() -> (VaultHandle, VaultHandle, Uuid) {
    let mut a = fresh();
    let id = a.add_entry(new_entry("Site", "https://site.com", "alice", "pw-1"), T0);
    let b = VaultHandle::unlock(&a.to_bytes().unwrap(), PW).unwrap();
    (a, b, id)
}

#[test]
fn create_unlock_roundtrip() {
    let mut h = fresh();
    assert_eq!(h.key_id(), 1);
    let id = h.add_entry(
        NewEntry {
            title: "Example".into(),
            urls: vec!["https://example.com".into()],
            username: "alice".into(),
            password: "s3cret".into(),
            notes: "note".into(),
        },
        T0 + 1,
    );
    let bytes = h.to_bytes().unwrap();
    let u = VaultHandle::unlock(&bytes, PW).unwrap();
    assert_eq!(u.vault_id(), h.vault_id());
    assert_eq!(u.key_id(), 1);
    let e = u.entry(id).unwrap();
    assert_eq!(e.id, id);
    assert_eq!(e.title, "Example");
    assert_eq!(e.urls, vec!["https://example.com".to_string()]);
    assert_eq!(e.username, "alice");
    assert_eq!(e.password, "s3cret");
    assert_eq!(e.notes, "note");
    assert!(!e.has_conflicts);
    assert_eq!(e.password_history_len, 0);
    assert_eq!(u.entries(), h.entries());
}

#[test]
fn weak_master_rejected() {
    for weak in ["password123", "", "aaaaaaaaaaaaaaaa", "Password1!"] {
        let r = VaultHandle::create(weak, KdfParams::default(), T0);
        assert_eq!(r.err(), Some(VpError::WeakPassword), "{weak:?}");
    }
    let weak_kdf = KdfParams {
        m_kib: 1024,
        t: 1,
        p: 1,
    };
    let r = VaultHandle::create(PW, weak_kdf, T0);
    assert_eq!(r.err(), Some(VpError::WeakKdfParams));
}

#[test]
fn wrong_password() {
    let bytes = fresh().to_bytes().unwrap();
    let r = VaultHandle::unlock(&bytes, PW2);
    assert_eq!(r.err(), Some(VpError::WrongPassword));
}

#[test]
fn recovery_unlock() {
    let (mut h, rk) = VaultHandle::create(PW, KdfParams::default(), T0).unwrap();
    let id = h.add_entry(new_entry("A", "a.com", "u", "p"), T0);
    let bytes = h.to_bytes().unwrap();
    let lower = rk.as_str().to_lowercase();
    let u = VaultHandle::unlock_with_recovery(&bytes, &lower).unwrap();
    assert_eq!(u.entry(id).unwrap().password, "p");
    let bad = VaultHandle::unlock_with_recovery(&bytes, "0000-0000");
    assert!(bad.is_err());
}

#[test]
fn two_devices_sync() {
    let (mut a, mut b, id) = two_devices();
    a.update_entry(
        id,
        patch_with(|p| p.title = Some("Site (A)".into())),
        T0 + 10,
    )
    .unwrap();
    b.update_entry(id, patch_with(|p| p.username = Some("bob".into())), T0 + 20)
        .unwrap();
    let b_new = b.add_entry(new_entry("Other", "other.com", "x", "y"), T0 + 21);

    let a_bytes = a.to_bytes().unwrap();
    let b_bytes = b.to_bytes().unwrap();
    a.merge_remote(&b_bytes, T0 + 30).unwrap();
    b.merge_remote(&a_bytes, T0 + 30).unwrap();

    assert_eq!(a.entries(), b.entries());
    let e = a.entry(id).unwrap();
    assert_eq!(e.title, "Site (A)");
    assert_eq!(e.username, "bob");
    assert!(!e.has_conflicts);
    assert_eq!(a.entry(b_new).unwrap().title, "Other");
}

#[test]
fn concurrent_edit_shows_conflict() {
    let (mut a, mut b, id) = two_devices();
    let set_title = |t: &str| patch_with(|p| p.title = Some(t.into()));
    a.update_entry(id, set_title("From A"), T0 + 10).unwrap();
    b.update_entry(id, set_title("From B"), T0 + 20).unwrap();
    a.merge_remote(&b.to_bytes().unwrap(), T0 + 30).unwrap();
    let e = a.entry(id).unwrap();
    assert_eq!(e.title, "From B");
    assert!(e.has_conflicts);
}

#[test]
fn dismiss_conflicts_survives_sync() {
    let (mut a, mut b, id) = two_devices();
    let set_title = |t: &str| patch_with(|p| p.title = Some(t.into()));
    a.update_entry(id, set_title("From A"), T0 + 10).unwrap();
    b.update_entry(id, set_title("From B"), T0 + 20).unwrap();
    let b_bytes = b.to_bytes().unwrap();
    a.merge_remote(&b_bytes, T0 + 30).unwrap();
    b.merge_remote(&a.to_bytes().unwrap(), T0 + 30).unwrap();
    assert!(a.entry(id).unwrap().has_conflicts);
    assert!(b.entry(id).unwrap().has_conflicts);

    a.dismiss_conflicts(id).unwrap();
    assert!(!a.entry(id).unwrap().has_conflicts);
    b.merge_remote(&a.to_bytes().unwrap(), T0 + 40).unwrap();
    assert!(!b.entry(id).unwrap().has_conflicts);
    // And B's stale copy does not bring the conflict back on A.
    a.merge_remote(&b_bytes, T0 + 50).unwrap();
    assert!(!a.entry(id).unwrap().has_conflicts);
    assert_eq!(
        a.dismiss_conflicts(Uuid::from_bytes([9; 16])).err(),
        Some(VpError::NotFound)
    );
}

#[test]
fn editing_a_field_resolves_its_conflicts() {
    let (mut a, mut b, id) = two_devices();
    let set_title = |t: &str| patch_with(|p| p.title = Some(t.into()));
    a.update_entry(id, set_title("From A"), T0 + 10).unwrap();
    b.update_entry(id, set_title("From B"), T0 + 20).unwrap();
    let b_bytes = b.to_bytes().unwrap();
    a.merge_remote(&b_bytes, T0 + 30).unwrap();
    assert!(a.entry(id).unwrap().has_conflicts);

    // Editing another field leaves the title conflict open.
    a.update_entry(id, patch_with(|p| p.notes = Some("n".into())), T0 + 35)
        .unwrap();
    assert!(a.entry(id).unwrap().has_conflicts);

    // Editing the conflicted field resolves it, also after syncing.
    a.update_entry(id, set_title("Merged"), T0 + 40).unwrap();
    assert!(!a.entry(id).unwrap().has_conflicts);
    a.merge_remote(&b_bytes, T0 + 50).unwrap();
    assert!(!a.entry(id).unwrap().has_conflicts);
    b.merge_remote(&a.to_bytes().unwrap(), T0 + 60).unwrap();
    let e = b.entry(id).unwrap();
    assert_eq!(e.title, "Merged");
    assert!(!e.has_conflicts);
}

#[test]
fn password_update_keeps_history() {
    let mut h = fresh();
    let id = h.add_entry(new_entry("A", "a.com", "u", "old"), T0);
    h.update_entry(id, patch_with(|p| p.password = Some("new".into())), T0 + 1)
        .unwrap();
    let e = h.entry(id).unwrap();
    assert_eq!(e.password, "new");
    assert_eq!(e.password_history_len, 1);
    // Re-submitting the same password is not a change.
    h.update_entry(id, patch_with(|p| p.password = Some("new".into())), T0 + 2)
        .unwrap();
    assert_eq!(h.entry(id).unwrap().password_history_len, 1);
}

#[test]
fn missing_entry_is_not_found() {
    let mut h = fresh();
    let id = Uuid::from_bytes([7; 16]);
    assert_eq!(h.entry(id).err(), Some(VpError::NotFound));
    assert_eq!(
        h.update_entry(id, patch(), T0).err(),
        Some(VpError::NotFound)
    );
    assert_eq!(h.delete_entry(id, T0).err(), Some(VpError::NotFound));
}

#[test]
fn delete_hides_entry_and_survives_stale_peer() {
    let (mut a, b, id) = two_devices();
    let keep = a.add_entry(new_entry("Keep", "keep.com", "k", "k"), T0 + 1);
    a.delete_entry(id, T0 + 10).unwrap();
    assert_eq!(a.entry(id).err(), Some(VpError::NotFound));
    assert_eq!(a.entries().len(), 1);
    assert_eq!(a.delete_entry(id, T0 + 11).err(), Some(VpError::NotFound));

    // B still has the (unedited) entry; merging it back keeps it deleted.
    a.merge_remote(&b.to_bytes().unwrap(), T0 + 20).unwrap();
    assert_eq!(a.entry(id).err(), Some(VpError::NotFound));
    assert!(a.entry(keep).is_ok());

    // Deletion survives a save/unlock and reaches B.
    let a_bytes = a.to_bytes().unwrap();
    let mut b = b;
    b.merge_remote(&a_bytes, T0 + 30).unwrap();
    assert_eq!(b.entry(id).err(), Some(VpError::NotFound));
    let c = VaultHandle::unlock(&a_bytes, PW).unwrap();
    assert_eq!(c.entry(id).err(), Some(VpError::NotFound));
    assert!(c.matches("https://site.com").is_empty());
}

#[test]
fn concurrent_edit_resurrects_deleted_entry() {
    let (mut a, mut b, id) = two_devices();
    a.delete_entry(id, T0 + 10).unwrap();
    b.update_entry(
        id,
        patch_with(|p| p.password = Some("pw-2".into())),
        T0 + 20,
    )
    .unwrap();
    a.merge_remote(&b.to_bytes().unwrap(), T0 + 30).unwrap();
    let e = a.entry(id).unwrap();
    assert_eq!(e.password, "pw-2");
    b.merge_remote(&a.to_bytes().unwrap(), T0 + 40).unwrap();
    assert_eq!(a.entries(), b.entries());
}

#[test]
fn change_password_old_stops_working() {
    let (mut h, old_rk) = VaultHandle::create(PW, KdfParams::default(), T0).unwrap();
    let id = h.add_entry(new_entry("A", "a.com", "u", "p"), T0);
    assert_eq!(
        h.change_password("password123", T0 + 1).err(),
        Some(VpError::WeakPassword)
    );
    assert_eq!(h.key_id(), 1);
    let new_rk = h.change_password(PW2, T0 + 2).unwrap();
    assert_eq!(h.key_id(), 2);
    assert_ne!(new_rk.as_str(), old_rk.as_str());
    let bytes = h.to_bytes().unwrap();
    assert_eq!(read_header(&bytes).unwrap().key_id, 2);

    assert_eq!(
        VaultHandle::unlock(&bytes, PW).err(),
        Some(VpError::WrongPassword)
    );
    assert_eq!(
        VaultHandle::unlock_with_recovery(&bytes, old_rk.as_str()).err(),
        Some(VpError::WrongPassword)
    );
    let u = VaultHandle::unlock(&bytes, PW2).unwrap();
    assert_eq!(u.entry(id).unwrap().password, "p");
    let r = VaultHandle::unlock_with_recovery(&bytes, new_rk.as_str()).unwrap();
    assert_eq!(r.key_id(), 2);
}

#[test]
fn other_device_sees_key_rotated() {
    let (mut a, mut b, id) = two_devices();
    b.update_entry(id, patch_with(|p| p.notes = Some("from B".into())), T0 + 5)
        .unwrap();
    let b_old = b.to_bytes().unwrap();
    a.change_password(PW2, T0 + 10).unwrap();
    let a_new = a.to_bytes().unwrap();

    assert_eq!(
        b.merge_remote(&a_new, T0 + 20).err(),
        Some(VpError::KeyRotated { remote_key_id: 2 })
    );
    // The rotating device can still read files under the previous key.
    a.merge_remote(&b_old, T0 + 20).unwrap();
    assert_eq!(a.entry(id).unwrap().notes, "from B");
    assert_eq!(a.key_id(), 2);
}

#[test]
fn reencrypt_old_backup_opens_with_new_password() {
    let mut h = fresh();
    let id = h.add_entry(new_entry("A", "a.com", "u", "p"), T0);
    let old_backup = h.to_bytes().unwrap();
    // Without a rotation there is no previous key, but the current key works.
    assert!(h.reencrypt_old(&old_backup).is_ok());
    h.change_password(PW2, T0 + 1).unwrap();
    let rewrapped = h.reencrypt_old(&old_backup).unwrap();
    assert_eq!(read_header(&rewrapped).unwrap().key_id, 2);
    let u = VaultHandle::unlock(&rewrapped, PW2).unwrap();
    assert_eq!(u.entry(id).unwrap().password, "p");
    assert_eq!(
        VaultHandle::unlock(&rewrapped, PW).err(),
        Some(VpError::WrongPassword)
    );
}

#[test]
fn foreign_vault_rejected() {
    let mut a = fresh();
    let other = fresh().to_bytes().unwrap();
    assert_eq!(a.merge_remote(&other, T0).err(), Some(VpError::Corrupt));
    assert_eq!(a.reencrypt_old(&other).err(), Some(VpError::Corrupt));
    assert!(a.merge_remote(b"garbage", T0).is_err());
}

#[test]
fn site_rule_persists_across_save() {
    let mut h = fresh();
    assert_eq!(h.site_rule("example.com"), GenRule::default());
    let rule = GenRule {
        length: 12,
        symbols: false,
        ..GenRule::default()
    };
    h.set_site_rule("https://login.Example.com/path", rule.clone(), T0)
        .unwrap();
    let bad = GenRule {
        length: 3,
        ..GenRule::default()
    };
    assert!(matches!(
        h.set_site_rule("example.com", bad, T0),
        Err(VpError::InvalidRule(_))
    ));
    let u = VaultHandle::unlock(&h.to_bytes().unwrap(), PW).unwrap();
    assert_eq!(u.site_rule("example.com"), rule);
    assert_eq!(u.site_rule("https://www.example.com/x"), rule);
    assert_eq!(u.site_rule(" EXAMPLE.COM "), rule);
    assert_eq!(u.site_rule("other.com"), GenRule::default());
}

#[test]
fn clock_observes_vault_after_unlock() {
    // Site rules are last-writer-wins by hlc, so a stale clock would lose the edit.
    let mut a = fresh();
    let r1 = GenRule {
        length: 30,
        ..GenRule::default()
    };
    let r2 = GenRule {
        length: 40,
        ..GenRule::default()
    };
    a.set_site_rule("example.com", r1, T0 + 1_000_000).unwrap();
    let a_bytes = a.to_bytes().unwrap();
    let mut b = VaultHandle::unlock(&a_bytes, PW).unwrap();
    // B's wall clock is far behind.
    b.set_site_rule("example.com", r2.clone(), T0).unwrap();
    b.merge_remote(&a_bytes, T0).unwrap();
    assert_eq!(b.site_rule("example.com"), r2);
    a.merge_remote(&b.to_bytes().unwrap(), T0).unwrap();
    assert_eq!(a.site_rule("example.com"), r2);
}

#[test]
fn clock_observes_remote_on_merge() {
    let (mut a, mut b, _) = two_devices();
    let r1 = GenRule {
        length: 30,
        ..GenRule::default()
    };
    let r2 = GenRule {
        length: 40,
        ..GenRule::default()
    };
    a.set_site_rule("example.com", r1, T0 + 1_000_000).unwrap();
    b.merge_remote(&a.to_bytes().unwrap(), T0).unwrap();
    b.set_site_rule("example.com", r2.clone(), T0).unwrap();
    a.merge_remote(&b.to_bytes().unwrap(), T0).unwrap();
    assert_eq!(a.site_rule("example.com"), r2);
}

#[test]
fn to_bytes_verifies() {
    let mut h = fresh();
    h.add_entry(new_entry("A", "a.com", "u", "p"), T0);
    let b1 = h.to_bytes().unwrap();
    let b2 = h.to_bytes().unwrap();
    // Same header (no KDF rerun per save), fresh body nonce.
    assert_eq!(read_header(&b1).unwrap(), read_header(&b2).unwrap());
    assert_ne!(b1, b2);
    let u = VaultHandle::unlock(&b2, PW).unwrap();
    assert_eq!(u.entries(), h.entries());
    // Tampering is detected on read.
    let mut bad = b1.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(VaultHandle::unlock(&bad, PW).is_err());
}

#[test]
fn matches_live_entries_only() {
    let mut h = fresh();
    let gh = h.add_entry(new_entry("GitHub", "https://github.com", "bob", "x"), T0);
    let ex = h.add_entry(new_entry("Example", "https://example.com", "al", "y"), T0);
    let m = h.matches("https://www.github.com/login");
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].id, gh);
    assert_eq!(m[0].password, "x");
    h.delete_entry(ex, T0 + 1).unwrap();
    assert!(h.matches("https://example.com").is_empty());
    assert!(h.matches("javascript:alert(1)").is_empty());
}

#[test]
fn csv_import_export() {
    let mut h = fresh();
    let csv = "name,url,username,password,note\n\
               Example,https://www.example.com/login,alice,pw1,hello\n\
               Bad,https://bad.com,eve,,\n\
               GitHub,https://github.com/session,bob,pw2,\n";
    let report = h.import_csv(csv, T0).unwrap();
    assert_eq!(report.imported, 2);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].0, 2);
    let entries = h.entries();
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .any(|e| e.title == "GitHub" && e.password == "pw2"));
    let out = h.export_csv();
    assert!(out.contains("Example,https://www.example.com/login,alice,pw1,hello"));
    assert!(matches!(
        h.import_csv("a,b\n1,2\n", T0),
        Err(VpError::Csv(_))
    ));
}

#[test]
fn entries_sorted_by_title() {
    let mut h = fresh();
    h.add_entry(new_entry("beta", "b.com", "u", "p"), T0);
    h.add_entry(new_entry("Alpha", "a.com", "u", "p"), T0);
    h.add_entry(new_entry("gamma", "g.com", "u", "p"), T0);
    let titles: Vec<String> = h.entries().iter().map(|e| e.title.clone()).collect();
    assert_eq!(titles, ["Alpha", "beta", "gamma"]);
}

#[test]
fn secrets_redacted_in_debug() {
    let mut h = fresh();
    let id = h.add_entry(new_entry("A", "a.com", "u", "hunter2-secret"), T0);
    let view = h.entry(id).unwrap();
    for s in [
        format!("{h:?}"),
        format!("{view:?}"),
        format!("{:?}", new_entry("A", "a.com", "u", "hunter2-secret")),
        format!(
            "{:?}",
            patch_with(|p| p.password = Some("hunter2-secret".into()))
        ),
    ] {
        assert!(!s.contains("hunter2-secret"), "{s}");
    }
    // Views serialize for the bindings.
    let json = serde_json::to_string(&view).unwrap();
    let back: vaultpass_core::handle::EntryView = serde_json::from_str(&json).unwrap();
    assert_eq!(back, view);
}

fn set_notes(n: &str) -> EntryPatch {
    patch_with(|p| p.notes = Some(n.into()))
}

fn set_user(u: &str) -> EntryPatch {
    patch_with(|p| p.username = Some(u.into()))
}

#[test]
fn adopt_rotated_keeps_local_unsynced_edits() {
    let (mut a, mut b, id) = two_devices();
    a.change_password(PW2, T0 + 10).unwrap();
    a.update_entry(id, set_notes("from A"), T0 + 11).unwrap();
    b.update_entry(id, set_user("bob"), T0 + 12).unwrap();
    let b_new = b.add_entry(new_entry("Offline", "off.com", "o", "o"), T0 + 13);
    let a_bytes = a.to_bytes().unwrap();

    assert_eq!(
        b.merge_remote(&a_bytes, T0 + 20).err(),
        Some(VpError::KeyRotated { remote_key_id: 2 })
    );
    b.adopt_rotated(&a_bytes, PW2, T0 + 20).unwrap();
    assert_eq!(b.key_id(), a.key_id());
    let e = b.entry(id).unwrap();
    assert_eq!(e.notes, "from A");
    assert_eq!(e.username, "bob");
    assert!(b.entry(b_new).is_ok());

    let b_bytes = b.to_bytes().unwrap();
    assert_eq!(
        VaultHandle::unlock(&b_bytes, PW).err(),
        Some(VpError::WrongPassword)
    );
    let c = VaultHandle::unlock(&b_bytes, PW2).unwrap();
    assert_eq!(c.entry(id).unwrap().username, "bob");
    // A reads B's file directly (same header now), and they converge.
    a.merge_remote(&b_bytes, T0 + 30).unwrap();
    assert_eq!(a.entries(), b.entries());
}

#[test]
fn adopt_rotated_with_recovery_works() {
    let (mut a, mut b, id) = two_devices();
    let rk = a.change_password(PW2, T0 + 10).unwrap();
    b.update_entry(id, set_user("bob"), T0 + 12).unwrap();
    let a_bytes = a.to_bytes().unwrap();
    b.adopt_rotated_with_recovery(&a_bytes, rk.as_str(), T0 + 20)
        .unwrap();
    assert_eq!(b.key_id(), 2);
    assert_eq!(b.entry(id).unwrap().username, "bob");
    let c = VaultHandle::unlock(&b.to_bytes().unwrap(), PW2).unwrap();
    assert_eq!(c.entry(id).unwrap().username, "bob");
}

#[test]
fn adopt_rotated_wrong_password_leaves_self_unchanged() {
    let (mut a, mut b, id) = two_devices();
    a.change_password(PW2, T0 + 10).unwrap();
    a.update_entry(id, set_notes("from A"), T0 + 11).unwrap();
    let a_bytes = a.to_bytes().unwrap();
    b.update_entry(id, set_user("bob"), T0 + 12).unwrap();
    let before = b.entries();
    let before_bytes = b.to_bytes().unwrap();

    assert_eq!(
        b.adopt_rotated(&a_bytes, PW, T0 + 20).err(),
        Some(VpError::WrongPassword)
    );
    assert!(b
        .adopt_rotated_with_recovery(&a_bytes, "0000-0000", T0 + 20)
        .is_err());
    assert_eq!(b.entries(), before);
    assert_eq!(b.key_id(), 1);
    let after_bytes = b.to_bytes().unwrap();
    assert_eq!(
        read_header(&after_bytes).unwrap(),
        read_header(&before_bytes).unwrap()
    );
    assert!(VaultHandle::unlock(&after_bytes, PW).is_ok());
}

#[test]
fn adopt_rotated_foreign_vault_is_corrupt() {
    let (mut b, _) = VaultHandle::create(PW, KdfParams::default(), T0).unwrap();
    let other = fresh().to_bytes().unwrap();
    assert_eq!(
        b.adopt_rotated(&other, PW, T0).err(),
        Some(VpError::Corrupt)
    );
    assert_eq!(b.key_id(), 1);
}

#[test]
fn concurrent_rotations_report_key_rotated() {
    const PW3: &str = "Zr5%gM8&tJ2#wE7!";
    let (mut a, mut b, id) = two_devices();
    a.change_password(PW2, T0 + 10).unwrap();
    a.update_entry(id, set_notes("from A"), T0 + 11).unwrap();
    b.change_password(PW3, T0 + 10).unwrap();
    b.update_entry(id, set_user("bob"), T0 + 12).unwrap();
    let a_bytes = a.to_bytes().unwrap();
    let b_bytes = b.to_bytes().unwrap();

    assert_eq!(
        b.merge_remote(&a_bytes, T0 + 20).err(),
        Some(VpError::KeyRotated { remote_key_id: 2 })
    );
    assert_eq!(
        a.merge_remote(&b_bytes, T0 + 20).err(),
        Some(VpError::KeyRotated { remote_key_id: 2 })
    );
    b.adopt_rotated(&a_bytes, PW2, T0 + 20).unwrap();
    let e = b.entry(id).unwrap();
    assert_eq!(e.notes, "from A");
    assert_eq!(e.username, "bob");
    a.merge_remote(&b.to_bytes().unwrap(), T0 + 30).unwrap();
    assert_eq!(a.entries(), b.entries());
    // B can still read a file it wrote under its own (now replaced) rotation.
    b.merge_remote(&b_bytes, T0 + 40).unwrap();
}

/// A device restores an old local snapshot after its edit was uploaded, then edits the
/// same field twice. Each unlock is a new session with a fresh device id, so the
/// restored session's edits cannot reuse the uploaded edit's dot.
#[test]
fn device_rollback_does_not_lose_edit() {
    let mut h = fresh();
    let id = h.add_entry(new_entry("Site", "https://site.com", "alice", "pw-1"), T0);
    let snapshot = h.to_bytes().unwrap();
    h.update_entry(
        id,
        patch_with(|p| p.notes = Some("X important".into())),
        T0 + 10,
    )
    .unwrap();
    let remote = h.to_bytes().unwrap();
    drop(h);

    let mut restored = VaultHandle::unlock(&snapshot, PW).unwrap();
    restored
        .update_entry(id, patch_with(|p| p.notes = Some("Y".into())), T0 + 20)
        .unwrap();
    restored
        .update_entry(id, patch_with(|p| p.notes = Some("Z".into())), T0 + 30)
        .unwrap();
    restored.merge_remote(&remote, T0 + 40).unwrap();

    let e = restored.entry(id).unwrap();
    assert_eq!(e.notes, "Z");
    assert!(
        e.has_conflicts,
        "the uploaded edit must be recorded as a conflict"
    );
    // The uploaded edit survives a round trip through a peer too.
    let mut peer = VaultHandle::unlock(&remote, PW).unwrap();
    peer.merge_remote(&restored.to_bytes().unwrap(), T0 + 50)
        .unwrap();
    assert_eq!(peer.entry(id).unwrap().notes, "Z");
    assert!(peer.entry(id).unwrap().has_conflicts);
}

#[test]
fn matches_web_never_offers_android_entries() {
    let mut h = fresh();
    h.add_entry(
        new_entry("Bank app", "android://x@com.bank/", "me", "pw"),
        T0,
    );
    let web = h.add_entry(new_entry("Bank", "https://bank.com", "me", "pw"), T0);
    // The Android app path still matches app credentials.
    assert_eq!(h.matches("android://x@com.bank/").len(), 1);
    // URL parsing strips tabs, newlines and leading C0 controls, so the scheme is
    // checked after parsing.
    for url in [
        "android://x@com.bank/",
        "and\troid://x@com.bank/",
        "\u{1}android://x@com.bank/",
        "andr\noid://x@com.bank/",
    ] {
        assert!(
            h.matches_web(url).is_empty(),
            "{url:?} offered an android entry"
        );
    }
    let m = h.matches_web("https://www.bank.com/login");
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].id, web);
}

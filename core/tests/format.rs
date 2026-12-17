use std::collections::BTreeMap;

use proptest::prelude::*;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use vaultpass_core::crypto::{derive_kek, KdfParams, Key32, RecoveryKey};
use vaultpass_core::format::{
    decode_body, encode, encode_deterministic, read_header, unwrap_vk_password, unwrap_vk_recovery,
    Header,
};
use vaultpass_core::generator::GenRule;
use vaultpass_core::hlc::Hlc;
use vaultpass_core::model::{
    Conflict, Entry, Field, FieldName, HistoryItem, SiteRule, Tombstone, Vault,
};
use vaultpass_core::VpError;

const PW: &str = "correct horse battery staple";

fn uuid(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn hlc(wall_ms: u64, counter: u32, dev: u8) -> Hlc {
    Hlc {
        wall_ms,
        counter,
        device: uuid(dev),
    }
}

/// Small vault touching every model type, with fixed ids and clocks.
fn sample_vault() -> Vault {
    let h1 = hlc(1_700_000_000_000, 0, 0xd1);
    let h2 = hlc(1_700_000_005_000, 1, 0xd2);
    let id = uuid(0xe1);
    let entry = Entry {
        id,
        title: Field::new("Example".to_string(), h1),
        urls: Field::new(vec!["https://example.com".to_string()], h1),
        username: Field::new("alice".to_string(), h1),
        password: Field::new("hunter2-new".to_string(), h2),
        notes: Field::new("a note".to_string(), h1),
        created_at_ms: 1_700_000_000_000,
        password_history: vec![HistoryItem {
            password: "hunter2-old".to_string(),
            replaced_at: h2,
        }],
        conflicts: vec![Conflict {
            field: FieldName::Notes,
            value: "other note".to_string(),
            hlc: h2,
            seq: 1,
        }],
    };
    let gone = uuid(0xe2);
    let seen: BTreeMap<FieldName, _> =
        BTreeMap::from([(FieldName::Title, BTreeMap::from([(uuid(0xd1), 1u64)]))]);
    let mut v = Vault::default();
    v.entries.insert(id, entry);
    v.site_rules.insert(
        "example.com".to_string(),
        SiteRule {
            domain: "example.com".to_string(),
            rule: GenRule {
                length: 24,
                upper: true,
                lower: true,
                digits: true,
                symbols: false,
                symbol_set: "!@#".to_string(),
                exclude_lookalikes: true,
            },
            hlc: h1,
        },
    );
    v.tombstones.insert(gone, Tombstone { hlc: h2, seen });
    // A soft-deleted entry, hidden by a tombstone that covers it.
    let dead_id = uuid(0xe3);
    let dead = Entry {
        id: dead_id,
        title: Field::new("Old site".to_string(), h1),
        urls: Field::new(vec!["https://old.example".to_string()], h1),
        username: Field::new("bob".to_string(), h1),
        password: Field::new("old-secret".to_string(), h1),
        notes: Field::new(String::new(), h1),
        created_at_ms: 1_700_000_000_000,
        password_history: vec![],
        conflicts: vec![],
    };
    v.tombstones.insert(dead_id, Tombstone::new(&dead, h2));
    v.deleted.insert(dead_id, dead);
    v
}

fn make(key_id: u32) -> (Header, Key32, RecoveryKey) {
    let vk = Key32::random().unwrap();
    let rk = RecoveryKey::generate().unwrap();
    let h = Header::create(
        PW,
        KdfParams::default(),
        [7u8; 16],
        uuid(0xaa),
        key_id,
        &vk,
        &rk,
    )
    .unwrap();
    (h, vk, rk)
}

#[test]
fn roundtrip() {
    let (h, vk, _) = make(1);
    let v = sample_vault();
    let bytes = encode(&h, &vk, &v).unwrap();
    assert_eq!(&bytes[..4], b"VPV1");
    let h2 = read_header(&bytes).unwrap();
    assert_eq!(h2, h);
    let vk2 = unwrap_vk_password(&h2, PW).unwrap();
    assert_eq!(decode_body(&bytes, &vk2).unwrap(), v);
}

#[test]
fn wrong_password_is_wrong_password() {
    let (h, _, _) = make(1);
    assert_eq!(
        unwrap_vk_password(&h, "not the password").unwrap_err(),
        VpError::WrongPassword
    );
}

#[test]
fn recovery_key_unlocks() {
    let (h, vk, rk) = make(1);
    let v = sample_vault();
    let bytes = encode(&h, &vk, &v).unwrap();
    let vk2 = unwrap_vk_recovery(&h, &rk).unwrap();
    assert_eq!(decode_body(&bytes, &vk2).unwrap(), v);
    let other = RecoveryKey::generate().unwrap();
    assert_eq!(
        unwrap_vk_recovery(&h, &other).unwrap_err(),
        VpError::WrongPassword
    );
}

#[test]
fn tampered_key_id_is_corrupt() {
    let (h, vk, _) = make(1);
    let bytes = encode(&h, &vk, &sample_vault()).unwrap();
    let hdr_len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    for i in 10..10 + hdr_len {
        let mut b = bytes.clone();
        b[i] ^= 1;
        let ok = match read_header(&b) {
            Err(_) => true,
            Ok(h2) => {
                // Header parses: either the wrapped key or the body must fail.
                match unwrap_vk_password(&h2, PW) {
                    Err(VpError::WrongPassword) | Err(VpError::Corrupt) => true,
                    Err(_) => true,
                    Ok(k) => decode_body(&b, &k).is_err(),
                }
            }
        };
        assert!(ok, "flip at byte {i} was accepted");
    }
}

#[test]
fn unknown_version_rejected() {
    let (h, vk, _) = make(1);
    let mut bytes = encode(&h, &vk, &sample_vault()).unwrap();
    bytes[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        read_header(&bytes).unwrap_err(),
        VpError::UnsupportedVersion(2)
    );
    assert_eq!(
        decode_body(&bytes, &vk).unwrap_err(),
        VpError::UnsupportedVersion(2)
    );
}

#[test]
fn bad_magic_corrupt() {
    let (h, vk, _) = make(1);
    let mut bytes = encode(&h, &vk, &sample_vault()).unwrap();
    bytes[0] = b'X';
    assert_eq!(read_header(&bytes).unwrap_err(), VpError::Corrupt);
}

#[test]
fn header_len_beyond_input_is_corrupt() {
    let (h, vk, _) = make(1);
    let mut bytes = encode(&h, &vk, &sample_vault()).unwrap();
    bytes[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(read_header(&bytes).unwrap_err(), VpError::Corrupt);
    assert_eq!(read_header(&bytes[..9]).unwrap_err(), VpError::Corrupt);
}

#[test]
fn weak_kdf_in_header_rejected() {
    let (mut h, vk, _) = make(1);
    h.kdf = KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    let bytes = encode(&h, &vk, &sample_vault()).unwrap();
    assert_eq!(read_header(&bytes).unwrap_err(), VpError::WeakKdfParams);
    h.kdf = KdfParams {
        m_kib: u32::MAX,
        t: 3,
        p: 1,
    };
    let bytes = encode(&h, &vk, &sample_vault()).unwrap();
    assert_eq!(read_header(&bytes).unwrap_err(), VpError::Corrupt);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn decode_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let vk = Key32::from_bytes(&[3u8; 32]);
        let _ = read_header(&data);
        let _ = decode_body(&data, &vk);
    }

    #[test]
    fn decode_never_panics_on_mutated_file(
        cut in 0usize..2000,
        flips in proptest::collection::vec((0usize..2000, 1u8..=255), 0..4),
        truncate in any::<bool>(),
    ) {
        let vk = Key32::from_bytes(&[3u8; 32]);
        let mut bytes = valid_file().clone();
        for (i, x) in flips {
            let n = bytes.len();
            bytes[i % n] ^= x;
        }
        if truncate {
            bytes.truncate(cut % (bytes.len() + 1));
        }
        let _ = read_header(&bytes);
        let _ = decode_body(&bytes, &vk);
    }
}

/// A valid file built without Argon2 (fixed bogus wrapped keys), cached.
fn valid_file() -> &'static Vec<u8> {
    use std::sync::OnceLock;
    static F: OnceLock<Vec<u8>> = OnceLock::new();
    F.get_or_init(|| {
        let h = Header {
            kdf: KdfParams::default(),
            salt: [7u8; 16],
            vault_id: uuid(0xaa),
            key_id: 1,
            wrapped_vk_pw: vec![1u8; 72],
            wrapped_vk_recovery: vec![2u8; 72],
        };
        encode(&h, &Key32::from_bytes(&[3u8; 32]), &sample_vault()).unwrap()
    })
}

/// Vector password: non-ASCII, stored in NFD in the JSON (`e` + U+0301), so the
/// known-answer KEK pins NFC normalization in `derive_kek`.
const VECTOR_PW_NFC: &str = "correct horse battery staple caf\u{e9}";
const ROTATED_PW_NFC: &str = "rotated horse battery staple na\u{ef}ve";

#[derive(serde::Deserialize)]
struct Vectors {
    password: String,
    recovery_key: String,
    salt_hex: String,
    kdf: KdfParams,
    key_id: u32,
    kek_hex: String,
    recovery_kek_hex: String,
    vk_hex: String,
    nonce_hex: String,
    vault_json: String,
    file_hex: String,
}

fn unhex(s: &str) -> Vec<u8> {
    data_encoding::HEXLOWER.decode(s.as_bytes()).unwrap()
}

fn vectors_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

fn check_vectors(name: &str, key_id: u32) {
    let v: Vectors =
        serde_json::from_str(&std::fs::read_to_string(vectors_path(name)).unwrap()).unwrap();
    let file = unhex(&v.file_hex);
    let header = read_header(&file).unwrap();
    assert_eq!(header.key_id, key_id);
    assert_eq!(v.key_id, key_id);
    assert_eq!(header.vault_id, uuid(0xaa));
    assert_eq!(header.kdf, v.kdf);
    assert_eq!(header.salt.to_vec(), unhex(&v.salt_hex));
    let vk = Key32::from_bytes(&unhex(&v.vk_hex).try_into().unwrap());
    let expected: Vault = serde_json::from_str(&v.vault_json).unwrap();
    assert!(!expected.deleted.is_empty(), "vector must cover `deleted`");

    let nonce: [u8; 24] = unhex(&v.nonce_hex).try_into().unwrap();
    assert_eq!(
        encode_deterministic(&header, &vk, &expected, nonce).unwrap(),
        file
    );
    assert_eq!(decode_body(&file, &vk).unwrap(), expected);

    // Known-answer KEKs. The stored password is NFD; derive_kek must normalize it to
    // NFC, so both forms give the same KEK.
    let nfc: String = v.password.nfc().collect();
    assert_ne!(v.password, nfc, "vector password must be stored non-NFC");
    let kek = unhex(&v.kek_hex);
    assert_eq!(
        derive_kek(&v.password, &header.salt, &header.kdf)
            .unwrap()
            .as_bytes()
            .to_vec(),
        kek
    );
    assert_eq!(
        derive_kek(&nfc, &header.salt, &header.kdf)
            .unwrap()
            .as_bytes()
            .to_vec(),
        kek
    );
    let rk = RecoveryKey::parse(&v.recovery_key).unwrap();
    assert_eq!(
        rk.to_kek().unwrap().as_bytes().to_vec(),
        unhex(&v.recovery_kek_hex)
    );

    let vk_pw = unwrap_vk_password(&header, &v.password).unwrap();
    assert_eq!(vk_pw.as_bytes(), vk.as_bytes());
    let vk_rk = unwrap_vk_recovery(&header, &rk).unwrap();
    assert_eq!(vk_rk.as_bytes(), vk.as_bytes());
}

#[test]
fn vectors_v1_match() {
    check_vectors("v1.json", 1);
}

/// The same vault after a password change: key id 2, new salt, key and passwords.
#[test]
fn vectors_v1_rotated_match() {
    check_vectors("v1_rotated.json", 2);
}

fn write_vectors(
    name: &str,
    password_nfc: &str,
    key_id: u32,
    salt: [u8; 16],
    vk: [u8; 32],
    nonce: [u8; 24],
) {
    let vk = Key32::from_bytes(&vk);
    let rk = RecoveryKey::generate().unwrap();
    let password: String = password_nfc.nfd().collect();
    let kdf = KdfParams::default();
    let header = Header::create(&password, kdf, salt, uuid(0xaa), key_id, &vk, &rk).unwrap();
    let vault = sample_vault();
    let file = encode_deterministic(&header, &vk, &vault, nonce).unwrap();
    let kek = derive_kek(&password, &salt, &kdf).unwrap();
    let hex = |b: &[u8]| data_encoding::HEXLOWER.encode(b);
    let out = serde_json::json!({
        "password": password,
        "recovery_key": rk.as_str(),
        "salt_hex": hex(&salt),
        "kdf": header.kdf,
        "key_id": key_id,
        "kek_hex": hex(kek.as_bytes()),
        "recovery_kek_hex": hex(rk.to_kek().unwrap().as_bytes()),
        "vk_hex": hex(vk.as_bytes()),
        "nonce_hex": hex(&nonce),
        "vault_json": serde_json::to_string(&vault).unwrap(),
        "file_hex": hex(&file),
    });
    std::fs::create_dir_all(vectors_path(name).parent().unwrap()).unwrap();
    std::fs::write(
        vectors_path(name),
        serde_json::to_string_pretty(&out).unwrap() + "\n",
    )
    .unwrap();
}

/// Run once with `cargo test -p vaultpass-core --test format generate_vectors --
/// --ignored` to (re)write v1.json and v1_rotated.json.
#[test]
#[ignore]
fn generate_vectors() {
    write_vectors(
        "v1.json",
        VECTOR_PW_NFC,
        1,
        [0x11; 16],
        [0x42; 32],
        [0x24; 24],
    );
    // As change_password would produce: same vault id and KDF, key id + 1, new salt,
    // vault key, password and recovery key.
    write_vectors(
        "v1_rotated.json",
        ROTATED_PW_NFC,
        2,
        [0x22; 16],
        [0x43; 32],
        [0x25; 24],
    );
}

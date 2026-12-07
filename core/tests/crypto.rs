use vaultpass_core::crypto::*;
use vaultpass_core::VpError;

fn key() -> Key32 {
    Key32::random().unwrap()
}

fn fast() -> KdfParams {
    KdfParams::default()
}

#[test]
fn seal_open_roundtrip() {
    let k = key();
    let s = seal(&k, b"hi", b"ad").unwrap();
    assert_eq!(&open(&k, &s, b"ad").unwrap()[..], b"hi");
}

#[test]
fn open_rejects_wrong_aad() {
    let k = key();
    let s = seal(&k, b"hi", b"ad").unwrap();
    assert_eq!(open(&k, &s, b"xx").unwrap_err(), VpError::Corrupt);
}

#[test]
fn open_rejects_flipped_byte() {
    let k = key();
    let mut s = seal(&k, b"hi", b"ad").unwrap();
    for i in 0..s.len() {
        s[i] ^= 1;
        assert_eq!(open(&k, &s, b"ad").unwrap_err(), VpError::Corrupt);
        s[i] ^= 1;
    }
}

#[test]
fn open_rejects_short_input() {
    let k = key();
    for n in [0, 1, 23, 24, 39] {
        assert_eq!(open(&k, &vec![0u8; n], b"").unwrap_err(), VpError::Corrupt);
    }
}

#[test]
fn seal_uses_fresh_nonce() {
    let k = key();
    assert_ne!(seal(&k, b"a", b"").unwrap(), seal(&k, b"a", b"").unwrap());
}

#[test]
fn kek_deterministic_and_salt_sensitive() {
    let p = fast();
    let a = derive_kek("pw", &[1; 16], &p).unwrap();
    let b = derive_kek("pw", &[1; 16], &p).unwrap();
    let c = derive_kek("pw", &[2; 16], &p).unwrap();
    let d = derive_kek("pw2", &[1; 16], &p).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
    assert_ne!(a.as_bytes(), c.as_bytes());
    assert_ne!(a.as_bytes(), d.as_bytes());
}

#[test]
fn kek_nfc_nfd_equal() {
    let p = fast();
    let a = derive_kek("caf\u{e9}", &[7; 16], &p).unwrap();
    let b = derive_kek("cafe\u{301}", &[7; 16], &p).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
}

#[test]
fn kdf_floor_enforced() {
    assert!(KdfParams::default().validate().is_ok());
    for (m, t) in [(32768, 3), (65536, 2)] {
        let p = KdfParams { m_kib: m, t, p: 1 };
        assert_eq!(p.validate().unwrap_err(), VpError::WeakKdfParams);
    }
    let weak = KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    assert_eq!(
        derive_kek("pw", &[0; 16], &weak).unwrap_err(),
        VpError::WeakKdfParams
    );
}

#[test]
fn recovery_key_parse_roundtrip() {
    let r = RecoveryKey::generate().unwrap();
    let s = r.as_str().to_string();
    assert_eq!(s.split('-').count(), 13);
    let lower = RecoveryKey::parse(&s.to_lowercase()).unwrap();
    let spaced = RecoveryKey::parse(&s.replace('-', " ")).unwrap();
    let k = r.to_kek().unwrap();
    assert_eq!(k.as_bytes(), lower.to_kek().unwrap().as_bytes());
    assert_eq!(k.as_bytes(), spaced.to_kek().unwrap().as_bytes());
    for bad in ["", "ABCD", "!!!!-????", &s[..s.len() - 5]] {
        assert_eq!(RecoveryKey::parse(bad).unwrap_err(), VpError::Corrupt);
    }
    assert!(!format!("{:?}", r).contains(&s));
}

#[test]
fn key_debug_redacted() {
    let k = key();
    let hex: String = k.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let dbg = format!("{:?}", k);
    assert!(!dbg.contains(&hex));
    assert!(!dbg.contains(&format!("{:?}", k.as_bytes())));
}

#[test]
fn kdf_ceiling_enforced() {
    let ok = KdfParams::default();
    let over = [
        KdfParams {
            m_kib: 1_048_577,
            ..ok
        },
        KdfParams { t: 65, ..ok },
        KdfParams { p: 17, ..ok },
        KdfParams {
            m_kib: u32::MAX,
            t: u32::MAX,
            p: u32::MAX,
        },
    ];
    for p in over {
        assert_eq!(p.validate().unwrap_err(), VpError::Corrupt);
        assert_eq!(
            derive_kek("pw", &[0; 16], &p).unwrap_err(),
            VpError::Corrupt
        );
    }
    let max = KdfParams {
        m_kib: 1_048_576,
        t: 64,
        p: 16,
    };
    assert!(max.validate().is_ok());
}

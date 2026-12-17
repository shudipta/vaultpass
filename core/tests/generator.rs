use vaultpass_core::generator::*;
use vaultpass_core::VpError;

fn lower_only(len: u8) -> GenRule {
    GenRule {
        length: len,
        upper: false,
        digits: false,
        symbols: false,
        ..GenRule::default()
    }
}

#[test]
fn default_rule_values() {
    let r = GenRule::default();
    assert_eq!(r.length, 20);
    assert!(r.upper && r.lower && r.digits && r.symbols);
    assert_eq!(r.symbol_set, "!@#$%^&*()-_=+[]{};:,.?/~");
    assert!(!r.exclude_lookalikes);
}

#[test]
fn default_rule_output_has_all_classes() {
    let r = GenRule::default();
    for _ in 0..1000 {
        let p = generate(&r).unwrap();
        assert_eq!(p.chars().count(), 20);
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| r.symbol_set.contains(c)));
    }
}

#[test]
fn respects_length() {
    for len in [8u8, 9, 20, 64] {
        let r = GenRule {
            length: len,
            ..GenRule::default()
        };
        assert_eq!(generate(&r).unwrap().chars().count(), len as usize);
    }
}

#[test]
fn respects_custom_symbol_set() {
    let r = GenRule {
        upper: false,
        lower: false,
        digits: false,
        symbol_set: "!_".into(),
        ..GenRule::default()
    };
    for _ in 0..200 {
        let p = generate(&r).unwrap();
        assert!(p.chars().all(|c| c == '!' || c == '_'), "{}", &*p);
    }
}

#[test]
fn no_symbols_when_disabled() {
    let r = GenRule {
        symbols: false,
        ..GenRule::default()
    };
    for _ in 0..200 {
        assert!(generate(&r)
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_alphanumeric()));
    }
}

#[test]
fn excludes_lookalikes() {
    let r = GenRule {
        exclude_lookalikes: true,
        symbol_set: "|!?".into(),
        ..GenRule::default()
    };
    for _ in 0..500 {
        let p = generate(&r).unwrap();
        assert!(!p.chars().any(|c| "0Oo1lI|".contains(c)), "{}", &*p);
    }
}

#[test]
fn lookalike_exclusion_emptying_a_class_is_invalid() {
    let r = GenRule {
        exclude_lookalikes: true,
        symbol_set: "|".into(),
        ..GenRule::default()
    };
    assert!(matches!(generate(&r).unwrap_err(), VpError::InvalidRule(_)));
}

#[test]
fn invalid_rules_rejected() {
    let d = GenRule::default;
    let cases = vec![
        GenRule { length: 7, ..d() },
        GenRule { length: 65, ..d() },
        GenRule {
            upper: false,
            lower: false,
            digits: false,
            symbols: false,
            ..d()
        },
        GenRule {
            symbol_set: String::new(),
            ..d()
        },
        GenRule {
            symbol_set: "!a".into(),
            ..d()
        },
        GenRule {
            symbol_set: "!5".into(),
            ..d()
        },
        GenRule {
            symbol_set: "! ".into(),
            ..d()
        },
    ];
    for c in cases {
        assert!(
            matches!(c.validate().unwrap_err(), VpError::InvalidRule(_)),
            "{c:?}"
        );
        assert!(matches!(generate(&c).unwrap_err(), VpError::InvalidRule(_)));
    }
    assert!(d().validate().is_ok());
}

#[test]
fn passphrase_has_n_words_from_list() {
    let words: std::collections::HashSet<&str> = wordlist().iter().copied().collect();
    let r = PassphraseRule {
        words: 6,
        ..PassphraseRule::default()
    };
    let p = generate_passphrase(&r).unwrap();
    let parts: Vec<&str> = p.split('-').collect();
    assert_eq!(parts.len(), 6);
    assert!(parts.iter().all(|w| words.contains(w)));
}

#[test]
fn passphrase_options_and_validation() {
    let r = PassphraseRule {
        words: 4,
        separator: " ".into(),
        capitalize: true,
        add_digit: true,
    };
    let p = generate_passphrase(&r).unwrap();
    let parts: Vec<&str> = p.split(' ').collect();
    assert_eq!(parts.len(), 4);
    assert!(parts
        .iter()
        .all(|w| w.chars().next().unwrap().is_ascii_uppercase()));
    assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1);
    for w in [2u8, 13] {
        let bad = PassphraseRule {
            words: w,
            ..PassphraseRule::default()
        };
        assert!(matches!(
            generate_passphrase(&bad).unwrap_err(),
            VpError::InvalidRule(_)
        ));
    }
}

#[test]
fn wordlist_has_7776_words() {
    let w = wordlist();
    assert_eq!(w.len(), 7776);
    let set: std::collections::HashSet<_> = w.iter().collect();
    assert_eq!(set.len(), 7776);
}

#[test]
fn entropy_formulas() {
    let p = PassphraseRule::default();
    assert!((passphrase_entropy_bits(&p) - 5.0 * 7776f64.log2()).abs() < 1e-9);
    let p2 = PassphraseRule {
        add_digit: true,
        ..p
    };
    let want = 5.0 * 7776f64.log2() + 10f64.log2() + 5f64.log2();
    assert!((passphrase_entropy_bits(&p2) - want).abs() < 1e-9);
    assert!(rule_entropy_bits(&GenRule::default()) > 100.0);
}

#[test]
fn default_rule_is_strong() {
    let p = generate(&GenRule::default()).unwrap();
    assert_eq!(strength(estimate_entropy_bits(&p)), Strength::Strong);
    assert_eq!(
        strength(rule_entropy_bits(&GenRule::default())),
        Strength::Strong
    );
}

#[test]
fn password123_is_weak() {
    assert_eq!(
        strength(estimate_entropy_bits("password123")),
        Strength::Weak
    );
}

#[test]
fn estimate_edge_cases() {
    assert_eq!(estimate_entropy_bits(""), 0.0);
    assert!(estimate_entropy_bits("aaaaaaaa") >= 0.0);
    assert!(estimate_entropy_bits("aaaaaaaa") < estimate_entropy_bits("akqzxwmr"));
    assert!(estimate_entropy_bits("abcdefgh") < estimate_entropy_bits("akqzxwmr"));
    // length counted in chars, not bytes; non-ASCII adds pool
    assert!(estimate_entropy_bits("éàüöñçßø") > estimate_entropy_bits("akqzxwmr"));
    assert_eq!(strength(49.9), Strength::Weak);
    assert_eq!(strength(50.0), Strength::Ok);
    assert_eq!(strength(79.9), Strength::Ok);
    assert_eq!(strength(80.0), Strength::Strong);
}

#[test]
fn chars_roughly_uniform() {
    let r = lower_only(64);
    let mut counts = [0f64; 26];
    let mut n = 0f64;
    while n < 100_000.0 {
        for c in generate(&r).unwrap().chars() {
            counts[(c as u8 - b'a') as usize] += 1.0;
            n += 1.0;
        }
    }
    let exp = n / 26.0;
    let chi: f64 = counts.iter().map(|o| (o - exp).powi(2) / exp).sum();
    // df=25, p=0.001 critical value ~ 52.62
    assert!(chi < 52.62, "chi-square {chi}");
}

#[test]
fn guessable_patterns_are_weak() {
    for pw in [
        "password123",
        "password1234",
        "Password123!",
        "Password1!",
        "Summer2024!",
        "iloveyou2",
        "Qwerty123!",
        "P@ssw0rd!",
    ] {
        let b = estimate_entropy_bits(pw);
        assert!(b < 50.0, "{pw} -> {b}");
        assert_eq!(strength(b), Strength::Weak);
    }
}

#[test]
fn random_mixed_password_passes_gate() {
    assert!(estimate_entropy_bits("x7#Kq9!vR2mZ") >= 50.0);
}

/// A 5-word EFF passphrase carries 5 x log2(7776) ~ 64.6 bits, so the estimate must
/// clear the 50-bit master-password gate (repeated fragments may lower it below 80).
#[test]
fn default_passphrase_passes_master_gate() {
    for _ in 0..1000 {
        let p = generate_passphrase(&PassphraseRule::default()).unwrap();
        let b = estimate_entropy_bits(&p);
        assert!(b >= 50.0, "{} -> {b}", &*p);
    }
}

#[test]
fn fixed_passphrase_passes_master_gate() {
    // Five EFF-list words sharing no 3-char fragment.
    let b = estimate_entropy_bits("lantern-pebble-walrus-granite-cobalt");
    assert!(b >= 50.0, "lantern-pebble-walrus-granite-cobalt -> {b}");
}

#[test]
fn default_generated_passwords_are_strong() {
    for _ in 0..1000 {
        let p = generate(&GenRule::default()).unwrap();
        let b = estimate_entropy_bits(&p);
        assert_eq!(strength(b), Strength::Strong, "{} -> {b}", &*p);
    }
}

#[test]
fn keyboard_walks_are_weak() {
    for pw in ["!QAZ@WSX#EDC", "1qaz2wsx3edc4rfv"] {
        let b = estimate_entropy_bits(pw);
        assert!(b < 50.0, "{pw} -> {b}");
    }
}

#[test]
fn repeated_halves_are_weak() {
    let b = estimate_entropy_bits("Password123!Password123!");
    assert!(b < 50.0, "Password123!Password123! -> {b}");
}

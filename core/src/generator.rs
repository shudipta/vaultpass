//! Password and passphrase generation and strength estimation.
//!
//! Randomness comes from the OS RNG via `getrandom`. Index selection uses
//! rejection sampling (no modulo bias) and shuffling is Fisher-Yates built on
//! the same primitive. RNG failure maps to [`VpError::Rng`].

use crate::{Result, VpError};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const DEFAULT_SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/~";
const LOOKALIKES: &str = "0Oo1lI|";
const WORDLIST_RAW: &str = include_str!("wordlist/eff_large.txt");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenRule {
    pub length: u8,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub symbol_set: String,
    pub exclude_lookalikes: bool,
}

impl Default for GenRule {
    fn default() -> Self {
        GenRule {
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            symbol_set: DEFAULT_SYMBOLS.to_string(),
            exclude_lookalikes: false,
        }
    }
}

impl GenRule {
    /// Character pools for each enabled class, lookalikes removed if requested.
    fn pools(&self) -> Result<Vec<Vec<char>>> {
        if !(8..=64).contains(&self.length) {
            return Err(VpError::InvalidRule("length must be 8..=64".into()));
        }
        if self.symbols
            && (self.symbol_set.is_empty()
                || self
                    .symbol_set
                    .chars()
                    .any(|c| c.is_alphanumeric() || c.is_whitespace() || c.is_control()))
        {
            return Err(VpError::InvalidRule(
                "symbol_set must be non-empty, non-alphanumeric, no whitespace".into(),
            ));
        }
        let mut raw: Vec<Vec<char>> = Vec::new();
        if self.lower {
            raw.push(LOWER.chars().collect());
        }
        if self.upper {
            raw.push(UPPER.chars().collect());
        }
        if self.digits {
            raw.push(DIGITS.chars().collect());
        }
        if self.symbols {
            let mut s: Vec<char> = Vec::new();
            for c in self.symbol_set.chars() {
                if !s.contains(&c) {
                    s.push(c);
                }
            }
            raw.push(s);
        }
        if raw.is_empty() || (self.length as usize) < raw.len() {
            return Err(VpError::InvalidRule(
                "no character class enabled or length below class count".into(),
            ));
        }
        if self.exclude_lookalikes {
            for p in raw.iter_mut() {
                p.retain(|c| !LOOKALIKES.contains(*c));
            }
        }
        if raw.iter().any(|p| p.is_empty()) {
            return Err(VpError::InvalidRule(
                "a character class is empty after exclusions".into(),
            ));
        }
        Ok(raw)
    }

    pub fn validate(&self) -> Result<()> {
        self.pools().map(|_| ())
    }
}

/// Uniform random integer in `0..n` (`n >= 1`) via rejection sampling.
fn rand_below(n: usize) -> Result<usize> {
    if n <= 1 {
        return Ok(0);
    }
    let n = n as u64;
    let limit = (u64::MAX / n) * n; // accept x < limit
    loop {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|_| VpError::Rng)?;
        let x = u64::from_le_bytes(b);
        if x < limit {
            return Ok((x % n) as usize);
        }
    }
}

fn pick<T: Copy>(items: &[T]) -> Result<T> {
    Ok(items[rand_below(items.len())?])
}

fn shuffle<T>(v: &mut [T]) -> Result<()> {
    for i in (1..v.len()).rev() {
        v.swap(i, rand_below(i + 1)?);
    }
    Ok(())
}

/// Generate a password: at least one char of every enabled class, rest drawn
/// uniformly from the union, then shuffled.
pub fn generate(rule: &GenRule) -> Result<Zeroizing<String>> {
    let pools = rule.pools()?;
    let mut all: Zeroizing<Vec<char>> = Zeroizing::new(pools.iter().flatten().copied().collect());
    all.sort_unstable();
    all.dedup();
    let mut out: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(rule.length as usize));
    for p in &pools {
        out.push(pick(p)?);
    }
    while out.len() < rule.length as usize {
        out.push(pick(&all)?);
    }
    shuffle(&mut out)?;
    Ok(Zeroizing::new(out.iter().collect()))
}

/// Approximate entropy of the rule's output: length x log2(union pool size).
/// Slightly overestimates (ignores the one-of-each-class constraint). 0 if invalid.
pub fn rule_entropy_bits(rule: &GenRule) -> f64 {
    match rule.pools() {
        Ok(pools) => {
            let mut all: Vec<char> = pools.into_iter().flatten().collect();
            all.sort_unstable();
            all.dedup();
            rule.length as f64 * (all.len() as f64).log2()
        }
        Err(_) => 0.0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseRule {
    pub words: u8,
    pub separator: String,
    pub capitalize: bool,
    pub add_digit: bool,
}

impl Default for PassphraseRule {
    fn default() -> Self {
        PassphraseRule {
            words: 5,
            separator: "-".to_string(),
            capitalize: false,
            add_digit: false,
        }
    }
}

impl PassphraseRule {
    pub fn validate(&self) -> Result<()> {
        if (3..=12).contains(&self.words) {
            Ok(())
        } else {
            Err(VpError::InvalidRule("words must be 3..=12".into()))
        }
    }
}

/// The embedded EFF large wordlist (7776 words).
pub fn wordlist() -> Vec<&'static str> {
    WORDLIST_RAW.lines().filter(|l| !l.is_empty()).collect()
}

pub fn generate_passphrase(rule: &PassphraseRule) -> Result<Zeroizing<String>> {
    rule.validate()?;
    let list = wordlist();
    let n = rule.words as usize;
    let digit_at = if rule.add_digit {
        Some(rand_below(n)?)
    } else {
        None
    };
    let mut out = Zeroizing::new(String::new());
    for i in 0..n {
        if i > 0 {
            out.push_str(&rule.separator);
        }
        let w = list[rand_below(list.len())?];
        let mut chars = w.chars();
        if let (true, Some(first)) = (rule.capitalize, chars.next()) {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        } else {
            out.push_str(w);
        }
        if digit_at == Some(i) {
            out.push(char::from(b'0' + rand_below(10)? as u8));
        }
    }
    Ok(out)
}

pub fn passphrase_entropy_bits(rule: &PassphraseRule) -> f64 {
    let n = rule.words as f64;
    let mut bits = n * (WORDLIST_LEN as f64).log2();
    if rule.add_digit && rule.words > 0 {
        bits += 10f64.log2() + n.log2();
    }
    bits
}

const WORDLIST_LEN: usize = 7776;

/// Estimate entropy of an arbitrary password.
///
/// Pool size: 26 per letter case present, 10 for digits, 33 for any other
/// printable ASCII symbol, +100 if any non-ASCII char is present. Base bits =
/// chars x log2(pool). Penalties (each charged at `log2(pool)` per redundant
/// char): a run of n identical chars (n >= 3) loses `(n-1)` chars' worth; a
/// +1/-1 sequence of n alphanumerics (n >= 3, e.g. `abc`, `321`) loses
/// `(n-1)` chars' worth minus 1 bit each (sequences still carry ~1 bit/step).
/// Result floors at 0.
pub fn estimate_entropy_bits(password: &str) -> f64 {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut pool = 0u32;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if chars
        .iter()
        .any(|c| c.is_ascii() && !c.is_ascii_alphanumeric())
    {
        pool += 33;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let per_char = (pool.max(2) as f64).log2();
    let mut bits = chars.len() as f64 * per_char;

    // Runs of identical characters.
    let mut i = 0;
    while i < chars.len() {
        let mut j = i + 1;
        while j < chars.len() && chars[j] == chars[i] {
            j += 1;
        }
        if j - i >= 3 {
            bits -= (j - i - 1) as f64 * per_char;
        }
        i = j;
    }
    // Ascending/descending sequences of alphanumerics.
    let seq_step = |a: char, b: char| -> Option<i32> {
        if !(a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric()) {
            return None;
        }
        match b as i32 - a as i32 {
            d @ (1 | -1) => Some(d),
            _ => None,
        }
    };
    let mut i = 0;
    while i + 1 < chars.len() {
        if let Some(d) = seq_step(chars[i], chars[i + 1]) {
            let mut j = i + 1;
            while j + 1 < chars.len() && seq_step(chars[j], chars[j + 1]) == Some(d) {
                j += 1;
            }
            let n = j - i + 1;
            if n >= 3 {
                bits -= (n - 1) as f64 * (per_char - 1.0).max(0.0);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    bits.max(0.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    Weak,
    Ok,
    Strong,
}

pub fn strength(bits: f64) -> Strength {
    if bits < 50.0 {
        Strength::Weak
    } else if bits < 80.0 {
        Strength::Ok
    } else {
        Strength::Strong
    }
}

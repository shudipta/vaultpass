//! Password and passphrase generation and strength estimation.
//!
//! Randomness comes from the OS RNG via `getrandom`. Index selection uses
//! rejection sampling (no modulo bias) and shuffling is Fisher-Yates built on
//! the same primitive. RNG failure maps to [`VpError::Rng`].

use crate::{Result, VpError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;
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

/// The embedded EFF large wordlist (7776 words; CC BY 3.0 US, see `NOTICE`).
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

const COMMON_RAW: &str = include_str!("wordlist/common_passwords.txt");

/// Dictionary: word -> cost in bits (log2 of the smallest list containing it)
/// plus the longest word length. Built once.
fn dictionary() -> &'static (HashMap<&'static str, f64>, usize) {
    static DICT: OnceLock<(HashMap<&'static str, f64>, usize)> = OnceLock::new();
    DICT.get_or_init(|| {
        let common: Vec<&str> = COMMON_RAW
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let mut map: HashMap<&'static str, f64> = HashMap::new();
        let eff_cost = (WORDLIST_LEN as f64).log2();
        let common_cost = (common.len().max(2) as f64).log2();
        for w in wordlist() {
            map.insert(w, eff_cost);
        }
        for w in common {
            let e = map.entry(w).or_insert(common_cost);
            *e = e.min(common_cost);
        }
        let max = map.keys().map(|k| k.chars().count()).max().unwrap_or(0);
        (map, max)
    })
}

/// Lowercased copy with leet substitutions undone (`one_as` is the letter used
/// for `1`: `i` or `l`).
fn leet_normalize(chars: &[char], one_as: char) -> Zeroizing<Vec<char>> {
    Zeroizing::new(
        chars
            .iter()
            .map(|&c| match c {
                '0' => 'o',
                '1' => one_as,
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                '@' => 'a',
                '$' => 's',
                _ => c.to_lowercase().next().unwrap_or(c),
            })
            .collect(),
    )
}

/// Keyboard lines (US QWERTY, unshifted): rows, then `1qaz`-style columns. Two keys
/// next to each other on one line are a keyboard-walk step.
const KEYBOARD_LINES: [&str; 14] = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik,",
    "9ol.",
    "0p;/",
];

/// The unshifted key for `c` (lowercase letter, shifted symbol to its key).
fn unshift(c: char) -> char {
    const SHIFTED: &str = "~!@#$%^&*()_+{}|:\"<>?";
    const PLAIN: &str = "`1234567890-=[]\\;',./";
    match SHIFTED.chars().position(|s| s == c) {
        Some(i) => PLAIN.chars().nth(i).unwrap_or(c),
        None => c.to_ascii_lowercase(),
    }
}

/// Directions in which `a -> b` is a sequence step, as a bit set: bit 0/1 for a
/// +1/-1 character-code step between alphanumerics, bits `2 + 2*line (+1)` for a
/// forward (backward) step along keyboard line `line` (shifted forms included).
fn step_dirs(a: char, b: char) -> u64 {
    let mut dirs = 0u64;
    if a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric() {
        match b as i32 - a as i32 {
            1 => dirs |= 1,
            -1 => dirs |= 2,
            _ => {}
        }
    }
    let (ua, ub) = (unshift(a), unshift(b));
    for (line, keys) in KEYBOARD_LINES.iter().enumerate() {
        let keys: Vec<char> = keys.chars().collect();
        if let Some(p) = keys.iter().position(|&k| k == ua) {
            if keys.get(p + 1) == Some(&ub) {
                dirs |= 1 << (2 + 2 * line);
            }
            if p > 0 && keys[p - 1] == ub {
                dirs |= 1 << (3 + 2 * line);
            }
        }
    }
    dirs
}

/// For each position `i`, the length of the longest substring starting at `i` that
/// also starts at an earlier position (overlap allowed). O(n^2) time, O(n) memory.
fn longest_repeats(chars: &[char]) -> Vec<usize> {
    let n = chars.len();
    let mut out = vec![0usize; n];
    // prev[k] = common prefix length of the suffixes at k and i+1.
    let mut prev = vec![0usize; n + 1];
    let mut cur = vec![0usize; n + 1];
    for i in (0..n).rev() {
        for k in 0..i {
            cur[k] = if chars[k] == chars[i] {
                1 + prev[k + 1]
            } else {
                0
            };
        }
        out[i] = cur[..i].iter().copied().max().unwrap_or(0);
        std::mem::swap(&mut prev, &mut cur);
    }
    out
}

/// Estimate entropy of an arbitrary password.
///
/// Pool size: 26 per letter case present, 10 for digits, 33 for any other
/// printable ASCII symbol, +100 if any non-ASCII char is present. An unmatched
/// character costs `log2(pool)` bits.
///
/// Dictionary awareness: a lowercased copy (and copies with leet digits and
/// symbols undone, `1` tried as both `i` and `l`) is searched for substrings
/// of >= 3 chars that appear in the embedded EFF wordlist or the bundled
/// common-passwords list (top 1000, Xato/SecLists, MIT). A matched span costs
/// `log2(list size)` bits, +1 if it contained any uppercase, +1 if a leet
/// substitution was needed. A 4-digit run 1900-2099 costs `log2(200)`. The
/// substring of >= 3 chars that repeats an earlier span (e.g. the second half
/// of `Password123!Password123!`) costs `log2(position) + 1`. The cheapest
/// segmentation is chosen by dynamic programming.
///
/// Penalties, applied only to characters not covered by a span: a run of n
/// identical chars (n >= 3) loses `(n-1)` chars' worth of bits; a sequence of n
/// chars (n >= 3) stepping in one direction loses `(n-1) * (log2(pool) - 1)`.
/// A step is +1/-1 between alphanumerics (`abc`, `321`) or to the next key
/// along a QWERTY row or `1qaz`-style column, shifted forms included (`qwe`,
/// `1qaz`, `!QAZ`). Result floors at 0.
pub fn estimate_entropy_bits(password: &str) -> f64 {
    let chars: Zeroizing<Vec<char>> = Zeroizing::new(password.chars().collect());
    let n = chars.len();
    if n == 0 {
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

    let (dict, max_len) = dictionary();
    let variants = [leet_normalize(&chars, 'i'), leet_normalize(&chars, 'l')];
    // Plain lowercase (no leet) so digit-bearing entries like "123456" match.
    let plain: Zeroizing<Vec<char>> = Zeroizing::new(
        chars
            .iter()
            .map(|c| c.to_lowercase().next().unwrap_or(*c))
            .collect(),
    );
    let mut buf: Zeroizing<String> = Zeroizing::new(String::new());
    let mut lookup = |src: &[char]| -> Option<f64> {
        buf.clear();
        buf.extend(src.iter());
        dict.get(buf.as_str()).copied()
    };

    let repeats = longest_repeats(&chars);

    // best[i]: cheapest cost of the first i chars; from[i]: (start, is_span).
    let mut best = vec![f64::INFINITY; n + 1];
    let mut from = vec![(0usize, false); n + 1];
    best[0] = 0.0;
    for i in 0..n {
        let base = best[i];
        if base + per_char < best[i + 1] {
            best[i + 1] = base + per_char;
            from[i + 1] = (i, false);
        }
        if i + 4 <= n && chars[i..i + 4].iter().all(|c| c.is_ascii_digit()) {
            let year: u32 = chars[i..i + 4]
                .iter()
                .fold(0, |a, c| a * 10 + c.to_digit(10).unwrap_or(0));
            if (1900..=2099).contains(&year) && base + 200f64.log2() < best[i + 4] {
                best[i + 4] = base + 200f64.log2();
                from[i + 4] = (i, true);
            }
        }
        if repeats[i] >= 3 {
            let cost = base + (i as f64).log2() + 1.0;
            for len in 3..=repeats[i] {
                if cost < best[i + len] {
                    best[i + len] = cost;
                    from[i + len] = (i, true);
                }
            }
        }
        for len in 3..=(*max_len).min(n - i) {
            let end = i + len;
            let j = end;
            let mut cost: Option<f64> = lookup(&plain[i..end]);
            if cost.is_none() {
                for v in &variants {
                    if let Some(c) = lookup(&v[i..end]) {
                        cost = Some(cost.map_or(c + 1.0, |p: f64| p.min(c + 1.0)));
                    }
                }
            }
            if let Some(c) = cost {
                let cap = chars[i..end].iter().any(|c| c.is_uppercase());
                let total = base + c + if cap { 1.0 } else { 0.0 };
                if total < best[j] {
                    best[j] = total;
                    from[j] = (i, true);
                }
            }
        }
    }
    let mut bits = best[n];

    // Mark covered chars, then apply run/sequence penalties to the rest.
    let mut covered = vec![false; n];
    let mut k = n;
    while k > 0 {
        let (start, span) = from[k];
        if span {
            covered[start..k].iter_mut().for_each(|c| *c = true);
        }
        k = start;
    }
    let free = |i: usize| !covered[i];

    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && chars[j] == chars[i] && free(j) && free(i) {
            j += 1;
        }
        if j - i >= 3 {
            bits -= (j - i - 1) as f64 * per_char;
        }
        i = j;
    }
    let seq_step = |a: usize, b: usize| -> u64 {
        if free(a) && free(b) {
            step_dirs(chars[a], chars[b])
        } else {
            0
        }
    };
    let mut i = 0;
    while i + 1 < n {
        let mut dirs = seq_step(i, i + 1);
        if dirs != 0 {
            // Extend while some direction is shared by every step so far.
            let mut j = i + 1;
            while j + 1 < n && dirs & seq_step(j, j + 1) != 0 {
                dirs &= seq_step(j, j + 1);
                j += 1;
            }
            let len = j - i + 1;
            if len >= 3 {
                bits -= (len - 1) as f64 * (per_char - 1.0).max(0.0);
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

# VaultPass Plan 1 — Rust Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `vaultpass-core`, the single Rust library holding all security-critical logic (crypto, vault file format, merge, generator, domain matching, CSV import), plus thin WASM and UniFFI wrappers that later plans consume.

**Architecture:** A Cargo workspace with three crates: `core` (pure Rust, no I/O, no network), `core-wasm` (wasm-bindgen facade for the Chrome extension), `core-ffi` (UniFFI facade for Android). Platform code never touches keys or ciphertext directly; it calls `VaultHandle`.

**Tech Stack:** Rust 1.95 (stable), `argon2`, `hkdf`, `sha2`, `chacha20poly1305` (XChaCha20-Poly1305), `zeroize`, `rand` + `getrandom`, `ciborium` (CBOR), `serde`, `uuid`, `psl`, `url`, `idna`, `unicode-normalization`, `csv`, `thiserror`, `proptest` (dev), `wasm-bindgen` + `wasm-pack`, `uniffi`.

**Spec:** `docs/superpowers/specs/2026-12-07-password-manager-design.md`

**Later plans (written after this one ships):** 2 Chrome extension (local vault), 3 Drive sync + backups, 4 extension autofill, 5 Android app + autofill, 6 public release.

## Global Constraints

- Plaintext passwords/keys never written to disk, logs, or `Debug` output. Secret-holding types implement `Zeroize`/`ZeroizeOnDrop` and have redacted `Debug`.
- No custom crypto primitives; RustCrypto crates only.
- KDF: Argon2id, 16-byte random salt, params stored in header; floor m = 65536 KiB (64 MiB), t = 3; default m = 65536, t = 3, p = 1.
- Cipher: XChaCha20-Poly1305, random 24-byte nonce per encryption; header bytes are AEAD associated data.
- Key hierarchy: Argon2id → HKDF-SHA256 → KEK; random 256-bit VK encrypts body; VK wrapped by KEK and by recovery key.
- Format magic `VPV1`, format version `1`; unknown major versions rejected.
- Tombstones kept 180 days. `password_history` keeps last 5.
- Generator default: 20 chars, upper+lower+digits+symbols, ≥1 of each enabled class; length range 8–64; passphrase default 5 words, EFF large wordlist.
- Strength buckets: weak < 50 bits, ok < 80 bits, strong ≥ 80 bits. Master password must be ≥ 50 bits.
- `core` crate: no I/O, no network, no `unsafe`, no `println!`. All public APIs return `Result<_, VpError>`; no panics on any input.
- Commit after every task; every commit must pass `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`.

## Review Focus

1. **Master password typed with accented/non-ASCII characters on different devices** (macOS gives NFD, Android gives NFC) → must unlock everywhere. Passwords are NFC-normalized before the KDF. *Test in Task 1.*
2. **Truncated or garbage vault file** (half-finished Drive download) → clean `VpError::Corrupt`, never a panic. *Proptest in Task 4.*
3. **Device clock far wrong** (phone set to 2040, or to 2001) → edits made after a sync must still win over what was seen. *Test in Task 3.*
4. **Chrome CSV quirks:** UTF-8 BOM, non-ASCII names, empty password rows, `android://…` URLs, missing `note` column (older Chrome) → import keeps valid rows, reports skipped ones. *Test in Task 7.*
5. **Phishing-style URLs:** `https://paypal.com@evil.io`, `paypal.com.evil.io`, IDN homographs (`xn--pypal-4ve.com`) → never match a `paypal.com` entry. *Test in Task 6.*

---

## File Structure

```
Cargo.toml                       workspace; [profile.dev.package.argon2] opt-level = 3
.github/workflows/core.yml       fmt, clippy, test, wasm build
core/Cargo.toml                  crate name: vaultpass-core
core/src/lib.rs                  module wiring + re-exports
core/src/error.rs                VpError
core/src/crypto.rs               KdfParams, Key32, derive_kek, seal/open, RecoveryKey
core/src/hlc.rs                  Hlc, HlcClock
core/src/model.rs                Vault, Entry, Field<T>, SiteRule, history, conflicts
core/src/format.rs               file encode/decode, header
core/src/merge.rs                merge()
core/src/generator.rs            GenRule, generate, PassphraseRule, entropy, strength
core/src/wordlist/eff_large.txt  EFF large wordlist (7776 lines)
core/src/domain.rs               registrable_domain, match_entries
core/src/csv_io.rs               import_chrome_csv, export_csv
core/src/handle.rs               VaultHandle (the public API for platforms)
core/tests/vectors/v1.json       cross-platform test vectors
core/tests/*.rs                  integration tests per module
core-wasm/                       wasm-bindgen facade + node tests
core-ffi/                        UniFFI facade
```

---

### Task 1: Workspace, errors, crypto primitives

**Files:**
- Create: `Cargo.toml`, `.gitignore` (`target/`, `config.local.json`), `.github/workflows/core.yml`, `core/Cargo.toml`, `core/src/lib.rs`, `core/src/error.rs`, `core/src/crypto.rs`
- Test: `core/tests/crypto.rs`

**Interfaces:**
- Produces:
  - `enum VpError { WrongPassword, Corrupt, UnsupportedVersion(u16), WeakKdfParams, WeakPassword, KeyRotated { remote_key_id: u32 }, NotFound, InvalidRule(String), Csv(String), Rng }` (thiserror)
  - `struct Key32(Zeroizing<[u8; 32]>)` with `Key32::random() -> Result<Key32>`, `as_bytes(&self) -> &[u8; 32]`, redacted `Debug`
  - `struct KdfParams { m_kib: u32, t: u32, p: u32 }` (serde), `Default` = 65536/3/1, `validate(&self) -> Result<()>` (`WeakKdfParams` below floor)
  - `fn derive_kek(password: &str, salt: &[u8; 16], params: &KdfParams) -> Result<Key32>` — NFC-normalize, Argon2id raw 32 bytes, then HKDF-SHA256 with `info = b"vaultpass/v1/kek"`
  - `fn seal(key: &Key32, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>>` → `nonce(24) || ciphertext+tag`
  - `fn open(key: &Key32, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>>` (`Corrupt` on failure or short input)
  - `struct RecoveryKey(Zeroizing<String>)`: `generate() -> Result<RecoveryKey>` (32 random bytes, Crockford base32, groups of 4 joined by `-`), `parse(&str) -> Result<RecoveryKey>` (case-insensitive, ignores spaces/dashes), `to_kek(&self) -> Result<Key32>` (HKDF-SHA256, `info = b"vaultpass/v1/recovery"`, no Argon2: input is already 256-bit random)

- [ ] **Step 1: Write failing tests** in `core/tests/crypto.rs`:
  - `seal_open_roundtrip`: `open(k, &seal(k, b"hi", b"ad")?, b"ad")? == b"hi"`
  - `open_rejects_wrong_aad`, `open_rejects_flipped_byte`, `open_rejects_short_input` → `Err(VpError::Corrupt)`
  - `seal_uses_fresh_nonce`: two seals of the same input differ
  - `kek_deterministic_and_salt_sensitive`
  - `kek_nfc_nfd_equal`: `derive_kek("caf\u{e9}", …) == derive_kek("cafe\u{301}", …)` *(Review Focus 1)*
  - `kdf_floor_enforced`: `KdfParams{m_kib: 32768, t: 3, p: 1}.validate()` and `{65536, 2, 1}` → `WeakKdfParams`
  - `recovery_key_parse_roundtrip`: lowercase and space-separated forms parse to the same KEK; malformed → `Corrupt`
  - `key_debug_redacted`: `format!("{:?}", key)` contains no hex of the key
- [ ] **Step 2:** `cargo test -p vaultpass-core` → FAIL (unresolved items).
- [ ] **Step 3:** Implement the items above. Add workspace profile `[profile.dev.package.argon2] opt-level = 3` and `[profile.release] lto = true, opt-level = "z", codegen-units = 1`. CI workflow runs fmt, clippy `-D warnings`, test on ubuntu-latest and macos-latest.
- [ ] **Step 4:** `cargo test -p vaultpass-core` → PASS; `cargo clippy --all-targets -- -D warnings` clean.
- [ ] **Step 5:** Commit `feat(core): crypto primitives, KDF, recovery key`.

---

### Task 2: Hybrid logical clock and vault model

**Files:**
- Create: `core/src/hlc.rs`, `core/src/model.rs`, `core/src/generator.rs` (`GenRule` struct only)
- Test: `core/tests/model.rs`

**Interfaces:**
- Produces:
  - `struct Hlc { wall_ms: u64, counter: u32, device: Uuid }` — `Ord` derived in that field order; serde.
  - `struct HlcClock { device: Uuid, last: Hlc }`: `new(device) -> Self`, `now(&mut self, wall_ms: u64) -> Hlc` (strictly greater than `last` and anything observed), `observe(&mut self, seen: &Hlc)`.
  - `struct Field<T> { value: T, hlc: Hlc }`
  - `enum FieldName { Title, Urls, Username, Password, Notes }`
  - `struct HistoryItem { password: String, replaced_at: Hlc }`, `struct Conflict { field: FieldName, value: String, hlc: Hlc }` (urls joined with `\n` in `value`)
  - `struct Entry { id: Uuid, title: Field<String>, urls: Field<Vec<String>>, username: Field<String>, password: Field<String>, notes: Field<String>, created_at_ms: u64, password_history: Vec<HistoryItem>, conflicts: Vec<Conflict> }` — `ZeroizeOnDrop` for strings holding passwords; redacted `Debug`.
  - `Entry::max_hlc(&self) -> &Hlc`
  - `struct SiteRule { domain: String, rule: GenRule, hlc: Hlc }` (`GenRule` from Task 5 — define `GenRule` struct in `generator.rs` now with fields only, generation logic in Task 5)
  - `struct Vault { entries: BTreeMap<Uuid, Entry>, site_rules: BTreeMap<String, SiteRule>, tombstones: BTreeMap<Uuid, Hlc> }` (serde, `Default`)
  - `Entry::set_password(&mut self, new: String, hlc: Hlc)` pushes old password into history (keep last 5, oldest dropped)

- [ ] **Step 1: Failing tests:** `hlc_monotonic_when_wall_goes_backwards` (now(1000), now(500) → second > first); `hlc_after_observe_exceeds_seen` (observe wall 2_208_988_800_000 then now(1000) > seen); `set_password_keeps_last_five`; `vault_cbor_roundtrip` (serialize/deserialize equal); `entry_debug_hides_password`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): HLC and vault model`.

---

### Task 3: Merge

**Files:**
- Create: `core/src/merge.rs`
- Test: `core/tests/merge.rs`

**Interfaces:**
- Consumes: Task 2 types.
- Produces: `fn merge(a: &Vault, b: &Vault, now_ms: u64) -> Vault`

Rules (algorithm, since tests alone don't pin it):
- Per entry id present in both: for each field, higher `hlc` wins. If both hlcs differ *and* values differ, the losing value is kept: `Password` → `password_history` item with `replaced_at = loser.hlc`; other fields → `Conflict`. Equal hlc ⇒ identical value (same edit) ⇒ nothing recorded.
- `password_history` and `conflicts` are unioned (dedupe on full equality), sorted by hlc, history truncated to the newest 5.
- Tombstones: union, keep max hlc per id. An entry survives only if `entry.max_hlc() > tombstone`; otherwise removed.
- Site rules: higher hlc wins per domain.
- Prune tombstones with `wall_ms < now_ms - 180 days`.
- Result must be deterministic regardless of argument order.

- [ ] **Step 1: Failing tests:**
  - `different_fields_both_survive`: A edits username, B edits notes → merged has both.
  - `same_field_password_loser_goes_to_history`
  - `same_field_notes_loser_goes_to_conflicts`
  - `delete_beats_older_edit`, `edit_after_delete_resurrects`
  - `old_tombstones_pruned_after_180_days`
  - `future_clock_device_does_not_block_later_edits` *(Review Focus 3)*: device A with wall 2040 edits; device B observes A's vault via `HlcClock::observe`, then edits with wall 2026 → B's edit wins.
  - proptest `merge_commutative`, `merge_idempotent` (`merge(a,a)==a`), `merge_associative`, `no_password_lost` (every password in a or b appears in merged entry's current value or history, unless entry deleted or beyond 5-history window). Use a small strategy: 1–3 devices, 1–4 entries, random ops.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run (`PROPTEST_CASES=2000 cargo test -p vaultpass-core --test merge`) → PASS.
- [ ] **Step 5:** Commit `feat(core): deterministic per-field merge`.

---

### Task 4: Vault file format

**Files:**
- Create: `core/src/format.rs`, `core/tests/vectors/v1.json`
- Test: `core/tests/format.rs`

**Interfaces:**
- Consumes: Task 1 crypto, Task 2 `Vault`.
- Produces:
  - `struct Header { kdf: KdfParams, salt: [u8; 16], vault_id: Uuid, key_id: u32, wrapped_vk_pw: Vec<u8>, wrapped_vk_recovery: Vec<u8> }`
  - Layout: `b"VPV1" | u16 BE format_version (=1) | u32 BE header_len | CBOR(Header) | seal(VK, CBOR(Vault), aad = all preceding bytes)`. `wrapped_vk_*` are `seal(kek, vk, aad = b"vaultpass/v1/vk" || vault_id || key_id BE)`.
  - `fn encode(header: &Header, vk: &Key32, vault: &Vault) -> Result<Vec<u8>>`
  - `fn read_header(bytes: &[u8]) -> Result<Header>` (no key needed; used to detect `key_id` changes)
  - `fn unwrap_vk_password(h: &Header, password: &str) -> Result<Key32>` (`WrongPassword` on AEAD failure)
  - `fn unwrap_vk_recovery(h: &Header, rk: &RecoveryKey) -> Result<Key32>` (`WrongPassword`)
  - `fn decode_body(bytes: &[u8], vk: &Key32) -> Result<Vault>` (`Corrupt`)
  - `#[doc(hidden)] fn encode_deterministic(header, vk, vault, nonce: [u8;24]) -> Result<Vec<u8>>` behind feature `test-vectors`, used only to produce/verify vectors.

- [ ] **Step 1: Failing tests:** `roundtrip`; `wrong_password_is_wrong_password`; `recovery_key_unlocks`; `tampered_key_id_is_corrupt` (flip byte in header region → `Corrupt` or `WrongPassword`, never Ok); `unknown_version_rejected` (version 2 → `UnsupportedVersion(2)`); `bad_magic_corrupt`; `weak_kdf_in_header_rejected` (`WeakKdfParams` — prevents a downgrade attack via a planted file); proptest `decode_never_panics` on arbitrary bytes and on random truncations/bit-flips of a valid file *(Review Focus 2)*; `vectors_v1_match` reads `v1.json` (`password`, `salt_hex`, `kdf`, `vk_hex`, `nonce_hex`, `vault_json`, `file_hex`) and checks `encode_deterministic` output equals `file_hex` and full decode returns `vault_json`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; generate `v1.json` once with a small `#[ignore]` test `generate_vectors` and commit the output.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): versioned vault file format + test vectors`.

---

### Task 5: Password generator and strength

**Files:**
- Modify: `core/src/generator.rs`
- Create: `core/src/wordlist/eff_large.txt` (download `https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt`, keep words only, one per line; verify 7776 lines)
- Test: `core/tests/generator.rs`

**Interfaces:**
- Produces:
  - `struct GenRule { length: u8, upper: bool, lower: bool, digits: bool, symbols: bool, symbol_set: String, exclude_lookalikes: bool }`, `Default` = 20, all true, `symbol_set = "!@#$%^&*()-_=+[]{};:,.?/~"`, `exclude_lookalikes = false`. Look-alikes: `0 O o 1 l I |`.
  - `fn generate(rule: &GenRule) -> Result<Zeroizing<String>>` — OsRng, unbiased (`gen_range`), ≥1 char per enabled class, then Fisher–Yates shuffle.
  - `GenRule::validate(&self) -> Result<()>`: `InvalidRule` if length ∉ 8..=64, no class enabled, `symbols` with empty `symbol_set`, `symbol_set` containing letters/digits/whitespace, or length < enabled class count.
  - `struct PassphraseRule { words: u8, separator: String, capitalize: bool, add_digit: bool }`, `Default` = 5, `"-"`, false, false; words ∈ 3..=12.
  - `fn generate_passphrase(rule: &PassphraseRule) -> Result<Zeroizing<String>>`
  - `fn rule_entropy_bits(rule: &GenRule) -> f64`, `fn passphrase_entropy_bits(rule: &PassphraseRule) -> f64` (words × log2 7776)
  - `fn estimate_entropy_bits(password: &str) -> f64` — pool size from classes present × length, minus penalties for runs ≥3 of same char and for sequences (`abc`, `123`); floor at 0.
  - `enum Strength { Weak, Ok, Strong }`, `fn strength(bits: f64) -> Strength` (<50 / <80 / ≥80)

- [ ] **Step 1: Failing tests:** `default_rule_output_has_all_classes` (1000 runs); `respects_length`; `respects_custom_symbol_set` (only `!_`); `no_symbols_when_disabled`; `excludes_lookalikes`; `invalid_rules_rejected` (each case above); `passphrase_has_n_words_from_list`; `default_rule_is_strong`; `password123_is_weak`; `chars_roughly_uniform` (100k chars, chi-square p > 0.001 for lower-only rule).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; wordlist embedded with `include_str!`.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): password and passphrase generator`.

---

### Task 6: Domain matching

**Files:**
- Create: `core/src/domain.rs`
- Test: `core/tests/domain.rs`

**Interfaces:**
- Consumes: `Vault`, `Entry`.
- Produces:
  - `fn registrable_domain(url: &str) -> Option<String>` — parse with `url`, require http/https host (or `android://` → returns the package name after `@`, prefixed `android:`); IPs and `localhost` return the exact host; otherwise eTLD+1 via `psl`, lowercased, IDN kept in punycode.
  - `struct Match { id: Uuid, exact_host: bool }`
  - `fn match_entries(vault: &Vault, page_url: &str) -> Vec<Match>` — entries whose any url shares the registrable domain; `exact_host` matches first, then by title.

- [ ] **Step 1: Failing tests:** `subdomain_matches` (`accounts.google.com` ↔ entry `https://google.com`); `exact_host_ranked_first`; `userinfo_trick_no_match` (`https://paypal.com@evil.io`); `suffix_trick_no_match` (`https://paypal.com.evil.io`); `idn_homograph_no_match` (`https://xn--pypal-4ve.com`) *(Review Focus 5)*; `public_suffix_respected` (`a.github.io` does not match `b.github.io`); `ip_exact_only`; `non_http_ignored` (`javascript:`, `file:`); `android_url_parsed`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): phishing-resistant domain matching`.

---

### Task 7: Chrome CSV import / export

**Files:**
- Create: `core/src/csv_io.rs`
- Test: `core/tests/csv_io.rs`, fixtures `core/tests/fixtures/chrome_*.csv`

**Interfaces:**
- Consumes: `Entry`, `HlcClock`.
- Produces:
  - `struct ImportReport { entries: Vec<Entry>, skipped: Vec<(usize /*1-based row*/, String /*reason*/)> }`
  - `fn import_chrome_csv(data: &str, clock: &mut HlcClock, now_ms: u64) -> Result<ImportReport>` — header-driven columns (`name,url,username,password[,note]`), strips UTF-8 BOM, quoted newlines ok; rows with empty password skipped with reason `"empty password"`; title = `name` or registrable domain of url.
  - `fn export_csv(vault: &Vault) -> Zeroizing<String>` — same column order with `note`.

- [ ] **Step 1: Failing tests** *(Review Focus 4)*: `imports_basic`; `strips_bom`; `missing_note_column_ok`; `non_ascii_preserved`; `empty_password_skipped_with_row_number`; `android_url_kept`; `quoted_newline_in_note`; `missing_required_header_is_csv_error`; `export_then_import_roundtrip`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): Chrome CSV import/export`.

---

### Task 8: VaultHandle — the platform API

**Files:**
- Create: `core/src/handle.rs`
- Test: `core/tests/handle.rs`

**Interfaces:**
- Consumes: everything above.
- Produces (`pub struct VaultHandle`, holds header, VK, `Option<prev_vk>`, `Vault`, `HlcClock`; `ZeroizeOnDrop`):
  - `fn create(password: &str, kdf: KdfParams, device: Uuid, now_ms: u64) -> Result<(VaultHandle, RecoveryKey)>` — `WeakPassword` if `estimate_entropy_bits < 50`; `key_id = 1`.
  - `fn unlock(file: &[u8], password: &str, device: Uuid) -> Result<VaultHandle>`
  - `fn unlock_with_recovery(file: &[u8], recovery: &str, device: Uuid) -> Result<VaultHandle>`
  - `fn to_bytes(&self) -> Result<Vec<u8>>` — encodes, then decodes its own output and compares to `self.vault`; `Corrupt` if mismatch (write-then-verify).
  - `fn merge_remote(&mut self, remote: &[u8], now_ms: u64) -> Result<()>` — `KeyRotated{remote_key_id}` if remote `key_id` > own; if remote `key_id` < own and `prev_vk` is set, decrypt with `prev_vk`; observes all remote hlcs into clock.
  - `fn change_password(&mut self, new_password: &str, now_ms: u64) -> Result<RecoveryKey>` — new salt, new VK, `key_id += 1`, old VK moved to `prev_vk`, new recovery key.
  - `fn reencrypt_old(&self, old_file: &[u8]) -> Result<Vec<u8>>` — decrypts a file under `prev_vk`, returns it under current header/VK (for backup rotation in Plan 3).
  - `fn key_id(&self) -> u32`, `fn vault_id(&self) -> Uuid`
  - CRUD: `add_entry(&mut self, e: NewEntry, now_ms) -> Uuid`; `update_entry(&mut self, id, patch: EntryPatch, now_ms) -> Result<()>` (`NotFound`); `delete_entry(&mut self, id, now_ms) -> Result<()>`; `entries(&self) -> Vec<EntryView>`; `entry(&self, id) -> Result<EntryView>`; `dismiss_conflicts(&mut self, id) -> Result<()>`; `matches(&self, url) -> Vec<EntryView>`; `site_rule(&self, domain) -> GenRule` (default if none); `set_site_rule(&mut self, domain, rule, now_ms) -> Result<()>` (validates); `import_csv(&mut self, data, now_ms) -> Result<ImportReport>`; `export_csv(&self) -> Zeroizing<String>`.
  - `struct NewEntry { title, urls: Vec<String>, username, password, notes }`; `struct EntryPatch` same fields as `Option<…>`; `struct EntryView { id, title, urls, username, password, notes, has_conflicts: bool, password_history_len: u8 }` (serde for bindings).

- [ ] **Step 1: Failing tests:** `create_unlock_roundtrip`; `weak_master_rejected`; `wrong_password`; `recovery_unlock`; `two_devices_sync` (device A and B each edit, exchange bytes via `merge_remote`, both converge); `change_password_old_stops_working` (old password and old recovery key → `WrongPassword` on new file); `other_device_sees_key_rotated`; `reencrypt_old_backup_opens_with_new_password`; `site_rule_persists_across_save`; `to_bytes_verifies`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): VaultHandle platform API`.

---

### Task 9: WASM facade

**Files:**
- Create: `core-wasm/Cargo.toml` (`crate-type = ["cdylib"]`), `core-wasm/src/lib.rs`, `core-wasm/tests/node.rs`
- Modify: `.github/workflows/core.yml` (add wasm job)

**Interfaces:**
- Consumes: `VaultHandle` and generator functions.
- Produces (JS, consumed by Plan 2): class `WasmVault` with static `create(password, deviceId, nowMs) -> {vault, recoveryKey}`, static `unlock(bytes: Uint8Array, password, deviceId)`, static `unlockWithRecovery(...)`, and methods mirroring every `VaultHandle` method in camelCase, taking/returning plain JS objects via `serde-wasm-bindgen`. Free functions `generate(rule)`, `generatePassphrase(rule)`, `strength(password) -> {bits, level}`, `defaultRule()`. Errors thrown as `Error` with `name` = `VpError` variant name.

- [ ] **Step 1:** `rustup target add wasm32-unknown-unknown`; `cargo install wasm-pack`. Enable getrandom's wasm JS backend per its docs for the installed version.
- [ ] **Step 2: Failing tests** (`wasm-bindgen-test`, node): `create_unlock_js`; `error_name_is_wrong_password`; `vectors_v1_decode` (loads `../core/tests/vectors/v1.json` via `include_str!`); `generate_default_len_20`.
- [ ] **Step 3:** `wasm-pack test --node core-wasm` → FAIL. **Step 4:** Implement. **Step 5:** → PASS.
- [ ] **Step 6:** `wasm-pack build core-wasm --release --target web`; check `core-wasm/pkg/*_bg.wasm` ≤ 400 KB (record actual size in the commit message; if over, report rather than strip features).
- [ ] **Step 7:** Commit `feat(core-wasm): JS bindings`.

---

### Task 10: UniFFI facade

**Files:**
- Create: `core-ffi/Cargo.toml` (`crate-type = ["cdylib", "staticlib", "lib"]`), `core-ffi/src/lib.rs`, `core-ffi/uniffi-bindgen.rs`, `core-ffi/tests/ffi.rs`

**Interfaces:**
- Consumes: `VaultHandle`, generator.
- Produces (Kotlin, consumed by Plan 5): `#[uniffi::Object] FfiVault` (internally `Mutex<VaultHandle>`) with constructors `create`, `unlock`, `unlockWithRecovery` and methods mirroring `VaultHandle`; `#[uniffi::Record]` versions of `EntryView`, `NewEntry`, `EntryPatch`, `GenRule`, `PassphraseRule`, `ImportReport`; `#[uniffi::Error] FfiError` mirroring `VpError`; free functions `generate`, `generatePassphrase`, `strength`.

- [ ] **Step 1: Failing Rust tests** calling the FFI layer directly: `ffi_create_unlock`, `ffi_error_mapping`, `ffi_vectors_v1_decode`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement with uniffi proc-macros. **Step 4:** Run → PASS.
- [ ] **Step 5:** `cargo build -p core-ffi --release && cargo run -p core-ffi --bin uniffi-bindgen -- generate --library target/release/libcore_ffi.dylib --language kotlin --out-dir core-ffi/out` → produces `vaultpass_core.kt` without error (output gitignored).
- [ ] **Step 6:** Commit `feat(core-ffi): UniFFI bindings`.

---

## Done criteria for Plan 1

- `cargo test --workspace`, `wasm-pack test --node core-wasm`, clippy and fmt clean; CI green.
- Test vectors committed and verified in Rust, WASM, and FFI layers.
- WASM size recorded.

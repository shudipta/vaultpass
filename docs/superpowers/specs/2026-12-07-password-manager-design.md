# VaultPass — Personal Password Manager: Design

Date: 2026-12-07
Status: Draft, awaiting owner approval (audience question answered: public)
Working name: `vaultpass` (rename freely)

## 1. Intent

The owner currently relies on Chrome's built-in password saver. They want to
replace it with a password manager they own and use **every day**:

- Passwords available in **Chrome on Mac/Linux** and on their **Android phone**
  (Chrome and other apps), kept in sync.
- **Backed up to Google Drive.**
- **Encrypted with a master password only they know**, so a stolen/lost device,
  a leaked backup, or a compromised Google account reveals nothing usable.
- **Public repo.** Security must come from the crypto and the master password,
  never from hiding code.

Their biggest daily pain: **creating new/reset passwords**. They don't want to
invent passwords, and each site has different rules (required symbols, banned
symbols, max length). The generator is a first-class feature, not an extra.

**Audience: the owner first, and the public.** Other people should be able to
install it from the stores and use it with their own Google Drive. Each user's
vault lives only in *their* Drive; the owner (as publisher) never sees or holds
anyone's data.

Because this replaces a daily-use tool, reliability (never lose or corrupt the
vault) and good-enough autofill matter more than feature count.

## 2. Goals

1. Encrypted vault, zero-knowledge: plaintext never leaves the device; Google
   only ever stores ciphertext.
2. Chrome extension (Manifest V3; also works in Edge/Brave) — fill logins,
   save new logins, generate passwords on sign-up/reset forms.
3. Android app — integrates with Android's system Autofill Framework so it
   fills in Chrome *and* native apps; biometric unlock.
4. Sync via one encrypted vault file in the owner's Google Drive; works offline,
   merges edits made on two devices without losing either.
5. Backups: versioned snapshots in Drive so mistakes can be undone.
6. Password generator with per-site rules that are remembered, plus a
   passphrase mode and a strength indicator.
7. Import from Chrome's password CSV export (day-one migration).
8. Public distribution: Chrome Web Store listing and Google Play listing,
   friendly first-run setup (create master password → save recovery key →
   connect Google Drive → optional Chrome CSV import), and a privacy policy.

## 3. Non-goals (v1)

- iOS, Firefox, Safari, standalone desktop app.
- Passkeys / WebAuthn credential storage.
- Sharing, multiple users, organizations.
- TOTP / 2FA codes (keeping 2FA out of the password vault is deliberate).
- Running our own sync server.
- Credit cards, identities, file attachments.
- Breach checking (HaveIBeenPwned) — possible later.

## 4. Anti-goals (failure even if it "works")

- Any plaintext password or key written to disk, logs, Drive, or analytics.
- Vault corruption or silent data loss (e.g. one device overwriting another's
  edits).
- Autofilling credentials on the wrong site (phishing lookalikes, hidden
  fields, iframes from other origins).
- Custom/home-made cryptographic primitives.
- Secrets (OAuth client secrets, keys) committed to the public repo.
- Locking the owner out with no recovery path they were warned about.

## 5. Constraints

- Android only on mobile. Mobile Chrome does not support extensions, so mobile
  autofill must go through Android's Autofill Framework (native app).
- Chrome extension must be MV3: background is a service worker (can be killed
  at any time); in-memory unlocked state must live in `chrome.storage.session`.
- Public distribution: the official extension and app use the owner's OAuth
  clients, injected by the release CI from GitHub Actions secrets. Forks build
  with their own Cloud project (documented in `docs/self-host-oauth.md`).
- Public repo: no OAuth credentials are committed. Client IDs (and the
  Desktop-client "secret", which Google documents as non-confidential for
  installed apps) are supplied at build time from a gitignored
  `config.local.json`; the repo ships `config.example.json` and setup docs.

## 6. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Shared **Go** core → WASM + gomobile; TS extension; Kotlin app | One crypto implementation; owner knows Go. But 2–3 MB WASM, slower Argon2 in browser, GC cannot reliably wipe secrets. |
| **B** | Shared **Rust** core → WASM + UniFFI; TS extension; Kotlin app | **Chosen.** One crypto implementation; ~200–400 KB WASM; faster Argon2 → stronger KDF params for same unlock time; reliable memory zeroization (`zeroize`). Cost: owner maintains Rust code. |
| C | Logic written twice (TS + Kotlin) | Simplest toolchain, but two crypto implementations that must stay byte-compatible forever. Rejected. |

Also rejected: a self-hosted sync server (more attack surface and uptime to
maintain; Drive gives sync + backup for free).

**Owner chose B** because they prioritized fastest, lightest, and most secure.
Mitigation for the Rust maintenance cost: keep the core small (~1–2k lines),
boring, and heavily tested.

## 7. Architecture

```
vaultpass/
  core/            Rust crate: crypto, vault format, merge, generator, import
  core-wasm/       wasm-bindgen wrapper → used by extension
  core-ffi/        UniFFI wrapper → Kotlin bindings for Android
  extension/       Chrome MV3 extension (TypeScript)
  android/         Android app (Kotlin, Jetpack Compose)
  docs/
```

**All security-critical logic lives in `core/`**: key derivation, encryption,
vault (de)serialization, merge, generator, CSV import, domain matching.
Platform shells handle UI, storage, Drive I/O, and autofill plumbing only.

### 7.1 Cryptography (owner's requirement: device compromise ≠ password loss)

- **KDF:** Argon2id(master password, 16-byte random salt). Parameters stored in
  the vault header so they can be raised later. Default target ≈ 1 s unlock on
  the owner's phone; starting point m = 64–128 MiB, t = 3, p = 1 (builder tunes
  on real hardware; never below m = 64 MiB, t = 3).
- **Key hierarchy:**
  - Argon2id output → HKDF-SHA256 → *Key-Encryption Key (KEK)*.
  - Random 256-bit *Vault Key (VK)* encrypts the vault body.
  - VK is stored wrapped by KEK in the header. Changing the master password
    only rewraps VK.
- **Cipher:** XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`), random
  24-byte nonce per encryption. Header bytes are AEAD associated data, so
  header tampering is detected.
- **Changing the master password rotates the Vault Key.** A new VK is
  generated, the current vault and all backup snapshots are re-encrypted
  under it, Drive revision history of `vault.vpv` is deleted via the API, and a
  new recovery key is issued (old one stops working). The header carries a
  `key_id`; a device that sees a newer `key_id` it can't open prompts for the
  new master password. This makes a password change actually revoke a leaked
  old password or recovery key.
- **Recovery key (owner should know this):** if the master password is
  forgotten, the vault is unrecoverable by design. At setup the app generates a
  random **recovery key** (shown once, to print/write down) that also wraps
  VK. Setup cannot be completed without confirming it was saved.
- **Memory hygiene:** secrets held in `zeroize`-on-drop types in Rust; the
  platform shells keep only what's needed and lock on timeout.

### 7.2 Vault format

```
VaultFile = magic "VPV1" | format_version | header | ciphertext
header    = kdf params, salt, wrapped_vk (by KEK), wrapped_vk (by recovery key),
            vault_id, key_id, nonce
plaintext = serialized Vault (CBOR or JSON — builder's call)
Vault     = { entries: [Entry], site_rules: [SiteRule], tombstones, meta }
Entry     = { id (UUIDv4), fields: { title, urls[], username, password, notes }
              each field = { value, hlc }, created_at,
              password_history[] (last 5), conflicts[] }
hlc       = hybrid logical clock (wall ms, counter, device_id) — monotonic per
            device, tolerant of wrong clocks, total order for tie-breaks
SiteRule  = { domain (eTLD+1), length, char classes on/off, required classes,
              allowed symbols, excluded chars, updated_at }
```

- Format is versioned; every reader rejects unknown major versions instead of
  guessing.
- Shared **test vectors** (fixed password + salt → exact bytes) are checked in
  and run in Rust, WASM, and Android tests.

### 7.3 Sync and backup (Google Drive)

- OAuth scope **`drive.file`** (the app only sees files it created). Files live
  in a visible Drive folder `VaultPass/` so the owner can see and download
  backups.
  - **Google Cloud project:** one project **owned by the repo owner** serves all
  users of the official builds. Both clients (extension + Android) live in the
    same Cloud project, because `drive.file` visibility is per project. The
    consent screen is set to **"In production"** (not "Testing", whose refresh
    tokens expire after 7 days). `drive.file` is a non-sensitive scope, so no
    Google verification is needed.
  - **Extension:** OAuth client of type *Desktop*, authorization-code flow with
    PKCE via `chrome.identity.launchWebAuthFlow` (works in Chrome, Edge, Brave).
    The manifest pins a `key` so the `https://<id>.chromiumapp.org/` redirect
    URI stays stable for an unpacked install. The **refresh token is stored
    encrypted with VK** in `chrome.storage.local`, so it is only usable while
    unlocked; access tokens are refreshed silently.
  - **Android:** Google Identity Services `AuthorizationClient`, with the
    Android OAuth client tied to the APK signing cert SHA-1.
- `VaultPass/vault.vpv` — the current vault.
- `VaultPass/backups/vault-YYYY-MM-DD.vpv` — one snapshot per day the vault
  changes; keep last 30 days plus the first snapshot of each month for 12
  months. Drive's own revision history is a second safety net.
- Each device keeps an **encrypted local copy**, so it works fully offline and
  syncs when back online.
- **Merge (in `core`):** **per-field** last-writer-wins by HLC, so edits to
  different fields of the same entry on two devices both survive. If the same
  field changed on both sides, the higher HLC wins and the losing value is kept:
  passwords go to `password_history`; other fields go to `conflicts[]`, which
  the UI shows as "this entry had a conflicting edit" until dismissed.
  Deletions are tombstones (kept 180 days) so deletes propagate; site rules
  merge the same way. The merge
  is deterministic and idempotent: running it twice, or in either order, gives
  the same result.
- **Write protocol:** download remote → decrypt → merge with local → encrypt →
  upload only if remote `headRevisionId` is unchanged since download; else
  repeat. Because the merge is idempotent, a rare race converges on the next
  sync. Sync runs on unlock, after each local change (debounced), and
  periodically while unlocked.
- Never upload a vault that fails to decrypt and parse locally right after
  being written (write-then-verify).

### 7.4 Password generator

- **Random mode (default):** 20 chars, upper + lower + digits + symbols, ≥1 of
  each enabled class. Uses an OS CSPRNG (`getrandom`), unbiased selection.
- **Quick tweaks:** length slider (8–64), toggle each class, edit allowed symbol
  set, exclude look-alikes (`0O1lI`).
- **Per-site rules:** whatever settings were last used for a domain are saved
  as a `SiteRule` and reused automatically on that site's next reset/sign-up.
  Rules sync like entries.
- **Passphrase mode:** EFF large wordlist, 5 words default, chosen separator,
  optional capitalize/digit — for passwords typed by hand.
- **Strength indicator:** entropy-based (bits shown as weak/ok/strong), also
  shown when the owner types their own password.

### 7.5 Chrome extension

- Popup: unlock, search, view/copy (clipboard auto-cleared after 30 s), add/
  edit, generator.
- Content script detects login and new-password forms (autocomplete hints,
  field types, heuristics).
- **Fill is user-initiated** (click the inline icon/dropdown, or keyboard
  shortcut), never automatic on page load. Fill only into visible fields in the
  top-level frame or same-origin iframes.
- **Domain matching** by eTLD+1 using the Public Suffix List; exact-host match
  shown first. Never offer credentials for a non-matching domain.
- On new-password fields: offer "Generate" using the site's saved rule.
- On form submit with an unknown/changed password: "Save / Update?" prompt.
- **Lock:** after 15 min idle (configurable), on browser close, and on system
  lock where detectable. Unlocked VK only in `chrome.storage.session`.

### 7.6 Android app

- Kotlin + Jetpack Compose; core via UniFFI (`.so` per ABI: arm64-v8a,
  x86_64 for emulator).
- **AutofillService** with inline suggestions (keyboard chips) on Android 11+
  and dropdown fallback. Works in Chrome and native apps. App-to-domain
  matching via Digital Asset Links where available; otherwise ask the owner to
  confirm the first time and remember the association.
- Save prompt on new logins via Autofill save flow.
- Generator available inside the autofill flow for new-password fields.
- **Unlock:** master password, then optional biometric; VK wrapped by an
  Android Keystore key that requires biometric auth and is invalidated if new
  fingerprints are enrolled.
- `FLAG_SECURE` on screens that show passwords (no screenshots/recents
  thumbnails). Auto-lock after 5 min in background (configurable).
- Distribution: Google Play (Play App Signing; its SHA-1 registered on the
  Android OAuth client), plus signed APKs on GitHub Releases.

### 7.7 Import / export

- Import Chrome CSV (`name,url,username,password,note`). After import, show a
  count and remind the owner to delete passwords from Chrome and the CSV file.
- Export: encrypted vault file (always available); plaintext CSV behind a
  re-enter-master-password step with a clear warning.

## 8. Threat model summary

| Threat | Protected? |
|---|---|
| Lost/stolen device (locked) | Yes — vault encrypted, Argon2id slows guessing |
| Drive / Google account compromise | Yes — Drive has ciphertext only |
| Someone reads the public repo | Yes — no secrets in repo |
| Phishing lookalike site | Mostly — strict domain match, user-initiated fill |
| Malware on device while vault is **unlocked** | **Partially** — no password manager can fully stop this; auto-lock, clipboard clearing and `FLAG_SECURE` reduce exposure |
| Weak master password | Owner's responsibility; setup enforces a minimum strength and suggests a passphrase |

## 9. Testing expectations

- `core`: unit tests, cross-platform test vectors, property tests on merge
  (commutative, idempotent, no lost entries), fuzzing of the vault parser and
  CSV importer.
- Extension: form-detection tests against saved HTML fixtures of real
  login/sign-up pages; domain-matching tests including lookalikes.
- Android: instrumented autofill tests on an emulator.
- Corruption drills: truncated file, wrong password, tampered header, two
  devices editing concurrently.

## 10. Suggested build order

1. `core`: crypto + vault format + test vectors.
2. `core`: generator, merge, CSV import.
3. Chrome extension: unlock, list, copy, generator (local vault only).
4. Drive sync + backups (extension).
5. Extension autofill + save prompts.
6. Android app: unlock + list + generator + sync.
7. Android AutofillService + biometrics.

8. Public release: Cloud project consent screen (brand verification for
   app name/logo), privacy policy page, Chrome Web Store and Play listings,
   release CI that signs and injects OAuth config.

The owner can use the extension daily after step 5, before Android is done.

**Recommendation before inviting the public:** get at least one outside
security review of `core/` and the extension's fill logic, and publish a
`SECURITY.md` with a vulnerability-reporting address.

## 11. Left to the builder

- Serialization format (CBOR vs JSON) inside the encrypted body.
- Exact Argon2 parameters within the stated floor, tuned on real devices.
- Form-detection heuristics and UI layout details.
- Crate choices beyond those named (prefer well-maintained RustCrypto crates).
- CI setup (GitHub Actions: build, test, lint for all three parts).

## 12. Calls made by Claude (owner did not explicitly decide)

- Build-time OAuth config (gitignored), Desktop-type client + PKCE so the
  extension works in Chrome/Edge/Brave and stays signed in.
- Master-password change rotates the Vault Key and re-encrypts backups.
- Per-field merge with hybrid logical clocks; losing values kept, never
  dropped.

- Recovery key at setup.
- `drive.file` scope with a visible `VaultPass/` folder; backup retention policy.
- TOTP and passkeys out of scope for v1.
- User-initiated (not automatic) fill.
- Lock timeouts: 15 min extension, 5 min Android background.
- Generator defaults: 20 chars all classes; passphrase 5 words.
- Publisher-owned shared Cloud project; Play Store + GitHub Releases APKs.
- Outside security review recommended before public launch.

# Plan 1 (Rust core) — decisions made during execution and follow-ups

Plan 1 was built task by task with an independent review after each task, then a whole-branch review and one fix wave. This file records the decisions taken during the build that changed the plan, and the work handed on to later plans.

## Decisions that changed the plan

| # | Decision | Why | Cost if wrong |
|---|---|---|---|
| R1 | `core` has a dev-dependency on itself with feature `test-vectors`, so integration tests can call `encode_deterministic`. | Standard Cargo pattern. | Minor build-config churn. |
| R2 | KDF parameters from a vault header have ceilings: m ≤ 1 GiB, t ≤ 64, p ≤ 16. Exceeding one returns `Corrupt`. | A tampered header must not hang key derivation. | Easy to relax, since the params live in the header. Reviewers suggested lowering m to about 256 MiB for phones. |
| R3 | Each field carries a per-field version vector. Only *concurrent* edits are recorded as conflicts. | The plan's rule would have flagged every ordinary sequential edit as a conflict. | Small per-field overhead. |
| R4 | Kept the merge additions `Vault.deleted` (soft delete until pruning), history dedupe by password value, and `Conflict.seq`, so that dismissals survive sync. | Each one fixes a demonstrated failure of a merge law. | Deleted passwords stay in the vault, encrypted, for up to 180 days. |
| R5 | A tombstone stores the version vectors the deleting device had seen. An edit that device never saw brings the entry back. | Spec anti-goal: no silent data loss. | A deleted entry may reappear after a concurrent edit. That is visible and recoverable. |
| R6 | The strength estimator is dictionary-aware (EFF list plus the top 1000 common passwords, leet substitutions, years) and does not use zxcvbn. | A pool × length estimate let `Password123!` pass. zxcvbn's dictionaries are too big for WASM. | Some wordy passwords score lower than before. |
| — | Infallible pure functions such as the domain matchers may return `Option`/`Vec` instead of `Result`. | The "always `Result`" rule is meant for APIs that can fail. | None. |
| R7 | Editing a field clears that field's open conflicts. | Editing the field is how the user resolves the conflict. | The user loses a conflict prompt they edited past. |
| R8 | `merge_remote` with a different `vault_id` returns `Corrupt`. Site-rule keys are normalized through `registrable_domain`. | Prevents merging foreign vaults; lets callers pass a domain or a URL. | — |
| R9 | Added `adopt_rotated` / `adopt_rotated_with_recovery`. Equal `key_id` with a different header returns `KeyRotated`. | Without these, a device could not take on a password change without losing its unsynced edits (spec §7.1). | Small extra API surface. |
| R10 | The WASM size overrun (1.8 MB raw, 639 KB gzipped, against a 400 KB target) is accepted for Plan 1. | It is not a correctness problem. The compiled `psl` tables dominate the size. | Slower extension start; misses the "lightweight" goal. **Plan 2 task.** |
| R11 | The final review was split into two parallel reviewers working on the final source. | The single review timed out twice on the 360 KB diff. | A seam between the two halves could be missed. |
| R12 | Core generates a fresh random device id for each handle session. Callers no longer pass one. | A device restored from a backup reused its id and silently lost an edit. | Version vectors grow by one entry per editing session per edited field. |
| R13 | Tombstones are pruned at `min(now, newest timestamp in the inputs) − 180 days`. | A device with its clock set years ahead pruned fresh tombstones. | A vault that never gets newer data never prunes. That only costs storage. |
| R14 | The fix wave included everything above plus the CSV row-width fix, the NOTICE file, the `android:` filter moved into core, CI `--locked`, the expanded test vectors and the rotation docs. API additions were deferred to Plans 2 and 3 (see below). | — | Plans 2 and 3 each start with a core task. |
| R15 | Generated passphrases are gated at ≥ 50 bits (the master-password minimum), not ≥ 80. Repeated fragments are penalized. | A 5-word EFF passphrase has about 64.6 bits of real entropy. | The strength meter shows some default passphrases as "Ok". |

## Must do at the start of Plan 2 (Chrome extension)
- **MV3 session resume API.** Add `export_session` and `resume` in core and both facades. The service worker can be killed at any time, and re-running Argon2 or storing the master password are not acceptable.
- **Shrink the WASM.** Replace the compiled `psl` crate with a runtime-parsed embedded Public Suffix List (for example the `publicsuffix` crate plus `include_str!`), then re-measure against the 400 KB target.
- **KDF parameters.** Add an optional `kdf` argument to `create` and `change_password` in both facades, so unlock can be tuned to about 1 s per device.
- **Cap estimator input length.** The repeat pass is O(n²): about 1.5 s at 50k characters. Score only the first 256–1024 characters when running per keystroke.
- **Extension rules:** use `matches` (which calls `matches_web` internally), never pass `android:` URLs, prefer exact-host matches when filling, warn on an `http://` page for an https entry, and have list views fetch summaries rather than every password.
- **WASM error data:** expose `version` and `detail` as properties, not only in `message`.

## Must do at the start of Plan 3 (Drive sync)
- **`seal_aux` / `open_aux`** for the Drive refresh token, using an HKDF subkey of the VK (`vaultpass/v1/aux/<purpose>`). Re-seal after rotation.
- **Rotation safety:** snapshot backups *before* `change_password`, and re-encrypt only those local snapshots. Accept a file under `prev_vk` after rotation only if its Drive revision predates the rotation. `prev_vk` lives in memory and holds one key.
- **Anti-rollback:** persist the highest `key_id` seen, and check `key_id()` after unlock.
- **Tell users:** deleted entries keep syncing, encrypted, for 180 days; a device offline for more than 180 days can bring them back; CSV export is not a backup (first URL only, no history).

## Must do in Plan 5 (Android)
- Send app identities as `android://<url-safe-base64>@<package>/`, or parse the package after the last `@`. Call the KDF-heavy methods off the main thread. Gate uniffi's `cli` feature behind a `bindgen` feature. Exclude app data from Auto Backup where possible. R12 makes a restored backup safe, but backups should still be excluded.

## Known limits, not scheduled
- A device with its clock far ahead can still prune fresh tombstones once it makes its own edits (R13 covers it only until then). Nothing is lost, but deleted entries can reappear temporarily on stale devices.
- The merge proptests use `now = 0`, so the pruning cutoff has no law coverage.
- When B changes a password once while A changes it five times, B's password can fall out of the 5-item history.
- Strings that cross into JavaScript or Kotlin cannot be wiped from Rust. Inbound secrets land in plain `String`s. A zero-on-free global allocator in the facades would cover most of this cheaply.
- CI actions are not pinned by SHA, and the WASM build has no size gate.
- Spec §7.2 lists SiteRule "excluded chars / required classes", but `GenRule` has only `exclude_lookalikes`.
- The spec text still describes a caller-supplied device id and the old pruning rule. R12 and R13 supersede it.

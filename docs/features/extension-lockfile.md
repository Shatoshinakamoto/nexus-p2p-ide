# Reproducible Extension Lockfiles

Roadmap shard **D08**. Audit (2026-12-19) item **#19**, previously **MISSING**. Module: `core/src/extension_lockfile.rs` (`p2p-ide-core`).

## 1. Overview

Settings export (`settings_io.rs`) records only extension **ids** (`namespace.name`). Importing on another machine therefore reinstalls "the latest" of each id, which may be a **different version** — or a **tampered build of the same version**. There was no way to reproduce an exact extension set or to detect that an installed extension drifted from what was expected.

This feature adds a **lockfile** that pins each extension's exact `version` and the **SHA-256 of the verified `.vsix`**, plus verification of a live install against it. An import that follows the lockfile reinstalls the pinned version; the installer re-verifies that version's published SHA-256 and Ed25519 signature; and this module cross-checks the installed hash against the pin, so a registry-side substitution of the same version number is caught too.

## 2. How it works

```mermaid
flowchart LR
  I[installed.json via ExtStore] -->|from_installed / from_store| L[ExtensionLockfile\nid, version, sha256, verified_publisher]
  L -->|to_json_bytes| F[(lockfile JSON)]
  F -->|parse + validate| L2[ExtensionLockfile]
  L2 -->|install_plan pinned versions| INSTALL[ExtStore::install re-verifies sha256 + signature]
  L2 -->|diff_against_installed / verify_store| D[LockDiff\nsatisfied / missing / version_mismatch / hash_mismatch / extra]
  D -->|is_reproduced / has_integrity_finding| UI[import result]
```

- `from_installed(&[Installed], now)` / `from_store(&ExtStore, now)` builds the lockfile. Registry extensions with a recorded hash are pinned; **local side-loaded** extensions (installed from a `.vsix` file, with no registry hash or signature) go to `skipped_local` and are never pinned as if reproducible. Entries are sorted by id for a deterministic, diff-friendly file.
- `to_json_bytes()` serialises it; `parse(bytes)` validates size, schema and every field before anything trusts it.
- `install_plan()` returns the pinned `(id, version)` pairs an importer installs — every version exact, never `latest`.
- `diff_against_installed(&[Installed])` / `verify_store(&ExtStore)` returns a `LockDiff`: `satisfied`, `missing`, `version_mismatch`, `hash_mismatch` (same version, different bytes — the integrity finding), and `extra`. `is_reproduced()` is true when there are no missing/version/hash findings; `has_integrity_finding()` isolates the serious hash mismatches.

## 3. How it is secure

Trust boundary: the installed set is first-party (still validated); a lockfile read back from a bundle or another machine is untrusted.

| Control | How | Standard / weakness |
|---|---|---|
| Reproducibility | pins exact `version` + `sha256`; `install_plan` never uses `latest` | NIST CM-2; SLSA; CISA Secure-by-Design |
| Integrity | a same-version hash mismatch is a distinct, high-severity finding, never silently accepted | NIST SI-7; CWE-345, CWE-494, CWE-829 |
| Fail-safe on side-loads | local / hashless installs are recorded as `skipped_local`, never pinned | deny-by-default |
| Strict parsing + bounds | fixed field allow-list, id/version/hex validation, duplicate-id rejection, size & count caps | CWE-20, CWE-400, CWE-694 |
| No data leakage | lockfile and `LockDiff` carry ids only; error messages are fixed strings | CWE-532, CWE-200, CWE-209 |

Defense in depth: the installer (`extensions::ExtStore::install`) already checks each `.vsix` against Open VSX's published SHA-256 and Ed25519 signature on download. The lockfile adds a second, machine-independent pin so the *expected* bytes are fixed at export time — if the registry later serves different bytes under the same version, `hash_mismatch` surfaces it. Writing to these controls is not itself a compliance certification.

## 4. How to use it

```rust
use p2p_ide_core::extension_lockfile::ExtensionLockfile;
use p2p_ide_core::extensions::ExtStore;
use std::path::PathBuf;

let store = ExtStore::new(PathBuf::from("/home/user/.p2p-ide/extensions"));

// Export: pin the current set.
let lock = ExtensionLockfile::from_store(&store, now_unix)?;
let bytes = lock.to_json_bytes()?;            // attach to the settings bundle / write alongside it

// Import on another machine: install the pinned versions, then verify.
let lock = ExtensionLockfile::parse(&bytes)?;
for (id, version) in lock.install_plan() {
    // ExtStore::install(get, namespace, name, &version) re-verifies hash + signature
}
let diff = lock.verify_store(&store)?;
if !diff.is_reproduced() {
    // show diff.missing / version_mismatch / hash_mismatch
}
assert!(!diff.has_integrity_finding(), "same-version hash mismatch = possible tampering");
```

## 5. Dependencies

`serde` / `serde_json` (lockfile shape) and `crate::extensions` (the `Installed` record and `ExtStore`) — all already in the tree. **No new dependency.** No live CVE scan was run in this change (no new dependency surface); verify with `cargo audit` on `Cargo.lock`.

## 6. Limitations & known risks

- **Not yet wired into the settings bundle.** This is the lockfile library + verification. Embedding the lockfile in the exported `Bundle` (a backward-compatible optional field) and having the import flow drive `install_plan` + show the `LockDiff` live in `settings_io.rs` and `app/src-tauri` and are a contained follow-up; the capability is verified here.
- **Local side-loaded extensions are not reproducible.** They have no registry hash/signature, so they are recorded in `skipped_local` and must be re-installed by hand; this is by design (fail-safe), not a silent omission.
- **`verified_publisher` drift is recorded, not enforced.** A change in a namespace's verified status is surfaced for audit but is not itself a hard failure; the version+hash pin is the integrity anchor.
- **The lockfile pins bytes, not availability.** If a pinned version is later unpublished from Open VSX, the importer will get `missing`; pick a still-published version or re-export.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `verify` reports `hash_mismatch` | the installed `.vsix` for a pinned version differs from the pin | treat as a possible tampering/substitution; do not accept; reinstall from a trusted source and compare |
| `verify` reports `version_mismatch` | a different version is installed than pinned | reinstall the pinned version via `install_plan` |
| `parse` returns `Bad` | wrong schema, malformed id/version/hash, or an unknown field | regenerate the lockfile from a current install |
| an extension is in `skipped_local` | it was side-loaded from a file | reinstall it from Open VSX if a reproducible pin is wanted |

## 8. Test evidence

- `HistoryTest/runs/2026-12-20_154004Z_ext-lockfile_04f7760/RUN.md` (commit `04f7760`) — `cargo test --lib extension_lockfile` 10 passed, 0 failed; `cargo test --doc` clean; `cargo fmt -p p2p-ide-core -- --check` clean; `cargo clippy --lib --all-targets -- -D warnings` clean.

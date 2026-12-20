# Zero-Trust Startup Integrity Self-Check

Roadmap shard **D08**. Audit (2026-12-19) item **#15**, previously **MISSING**. Module: `core/src/startup_integrity.rs` (`p2p-ide-core`).

## 1. Overview

Nothing checked, at startup, that the application's own critical files (configuration, policy, bundled assets) still matched a trusted baseline — a tampered or swapped file was simply loaded. This feature produces a **signed baseline manifest** of `(relative path, SHA-256, length)` for a chosen set of critical files, and verifies the live files against it at startup, **failing closed** on any missing, changed or unreadable file.

The baseline is **Ed25519-signed**, so an attacker cannot just regenerate it to match their tampered files: the app verifies the signature with a public key it trusts *before* it trusts the manifest at all.

## 2. How it works

```mermaid
flowchart LR
  subgraph build[Release time, trusted]
    F[critical files] -->|build root, rels| M[IntegrityManifest\nrel, sha256, len]
    M -->|sign release key| S[SignedManifest]
  end
  subgraph startup[Startup, zero-trust]
    B[(signed manifest bytes)] -->|parse| P[SignedManifest]
    P -->|verify expected pubkey| V{sig ok?}
    V -->|no| X[BadSignature, refuse]
    V -->|yes| C[verify_files root]
    C --> R[IntegrityReport\nmatched / missing / changed / unreadable]
    R --> OK{ok?}
  end
```

- **Build (trusted, offline):** `IntegrityManifest::build(root, rels, now)` hashes each critical file (symlink-refused, bounded) and sorts entries; `manifest.sign(&signing_key)` produces a `SignedManifest`.
- **Startup (zero-trust):** `SignedManifest::verify_and_check(bytes, &expected_pubkey, root)` parses the manifest (bounded, validated), verifies the signature against the key the app trusts, then re-hashes every baseline file and returns an `IntegrityReport`. `report.ok()` is true only when every file is present and unchanged.
- The report lists **every** problem at once: `matched`, `missing`, `changed`, `unreadable` (a symlink or read error) — all as relative paths only.

## 3. How it is secure

Trust boundary: the signed manifest and the on-disk files are untrusted at startup; the signature is verified first, then every file re-hashed.

| Control | How | Standard / weakness |
|---|---|---|
| Integrity self-check | each critical file re-hashed (SHA-256) and compared; any mismatch/missing/unreadable ⇒ not ok | NIST SI-7, SI-7(1); CWE-345, CWE-494 |
| Baseline authenticity | Ed25519 signature over a domain-separated, length-prefixed pre-image; verified against the app's trusted key | NIST IA-9; CWE-347 |
| Reject regenerated baseline | the embedded public key must equal the expected key, and the signature must verify | CWE-347 |
| Path confinement | relative paths validated (no absolute, no `..`, no NUL/control, no backslash); reads never follow a symlink | CWE-22, CWE-59 |
| Resource bounds | per-file read cap (`take`), entry-count cap, manifest-size cap | CWE-400 |
| Fail closed | any finding sets `ok() == false`; parsing never confers trust (signature check is separate) | NIST SI-7; CWE-209/532/200 (no paths/secrets in errors) |

Ed25519 and SHA-256 are vetted primitives (ed25519-dalek, the same backend as `discovery.rs`/`exec_receipt.rs`); no cryptography is hand-rolled. Writing to these controls is not itself a compliance certification.

## 4. How to use it

```rust
use p2p_ide_core::startup_integrity::{IntegrityManifest, SignedManifest};
use ed25519_dalek::SigningKey;
use std::path::Path;

// Release time (trusted): build + sign the baseline over critical files.
let rels = vec!["config/policy.json".into(), "assets/trust-roots.pem".into()];
let manifest = IntegrityManifest::build(Path::new(app_root), &rels, now_unix)?;
let signed = manifest.sign(&release_signing_key)?;    // release_signing_key: SigningKey
std::fs::write(app_root.join("integrity.manifest.json"), signed.to_json_bytes()?)?;

// Startup (zero-trust): verify against the public key baked into the app.
let bytes = std::fs::read(app_root.join("integrity.manifest.json"))?;
let report = SignedManifest::verify_and_check(&bytes, &trusted_pubkey, Path::new(app_root))?;
if !report.ok() {
    // refuse to continue / warn; report.changed, report.missing, report.unreadable list the paths
}
```

The trusted public key is embedded in the application (not read from the same place as the manifest). `verify_and_check` returns `BadSignature` if the manifest is not signed by that key.

## 5. Dependencies

`ed25519-dalek 3`, `sha2`, `base64 0.22`, `serde`/`serde_json` — all already core dependencies. **No new dependency.** No live CVE scan was run in this change (no new dependency surface); verify with `cargo audit` on `Cargo.lock`.

## 6. Limitations & known risks

- **Baseline coverage is a choice.** The check only covers the `rels` listed at build time. Choosing which files are "critical" is a deliberate step; files not listed are not checked. It does not enumerate "all app files," so it reports `missing`/`changed`, not unexpected extras.
- **Trust anchor.** Security rests on the app embedding the correct trusted public key and on the release key's custody. A compromised release key or a swapped embedded key defeats the check — out of scope here.
- **Self-check, not a sandbox.** It detects tampering of listed files; it does not prevent it. The appropriate response (warn, refuse to start, re-install) is the caller's policy.
- **Not yet wired into app launch.** This is the library primitive. Choosing the critical-file set, embedding the trusted key, generating the manifest at release, and calling `verify_and_check` on launch live in `app/src-tauri` (cannot build in the headless CI container) and are a contained follow-up; the library is verified here.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `verify_and_check` returns `BadSignature` | manifest not signed by the trusted key (or tampered after signing) | re-sign with the release key; confirm the app embeds the matching public key |
| report has `changed` entries | a listed file's bytes differ from the baseline | investigate tampering; restore the file or re-baseline from a trusted build |
| report has `unreadable` entries | the path is a symlink or could not be read | ensure critical files are regular files with read access |
| `build` returns `BadPath` | a `rel` was absolute or contained `..` | pass forward-slash relative paths under the root |

## 8. Test evidence

- `HistoryTest/runs/2026-12-20_154805Z_startup-integrity_a08c8bd/RUN.md` (commit `a08c8bd`) — `cargo test --lib startup_integrity` 11 passed, 0 failed; `cargo test --doc` clean; `cargo fmt -p p2p-ide-core -- --check` clean; `cargo clippy --lib --all-targets -- -D warnings` clean.

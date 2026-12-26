# Signed Execution Receipt Archival

Roadmap shard **D04**. Audit (2026-12-19) item **#10**, previously **MISSING**. Module: `core/src/exec_receipt.rs` (`p2p-ide-core`).

## 1. Overview

The IDE runs project tests and single commands through the sandbox runner (`core/src/runner.rs`). Until now there was no durable, verifiable record that a particular command ran with a particular outcome — the activity trail was prose only, with nothing a third party could check.

This feature adds an **append-only archive of signed execution receipts**. Every execution produces one record that is:

- **signed** with an Ed25519 key, so a later reader can prove which signer attested the record (non-repudiation), and
- **hash-chained** to the record before it, so insertion, deletion or reordering of any record is detectable.

It complements the activity audit chain (`core::audit_chain`, D02), which chains short activity labels: this module adds a cryptographic signature over the full execution outcome.

## 2. How it works

```mermaid
flowchart LR
  A[argv, cwd, exit, stdout, stderr] -->|from_parts: redact + digest| B[ExecOutcome]
  B --> C[signing pre-image\ndomain + length-prefixed fields + prev_hash]
  C -->|Ed25519 sign| D[signature]
  D --> E[record_hash = SHA256 of domain, sig, prev_hash]
  E --> F[(JSONL archive line)]
  F -.append-only.-> F
  G[ReceiptArchive::open] -->|verify_records| H{all intact?}
  H -->|yes| I[trust + tip]
  H -->|no| J[Broken verified=n, fail closed]
```

- `ExecOutcome::from_parts(argv, cwd, exit_code, duration_ms, stdout, stderr)` builds the recorded facts. The command is the joined argv passed through `secret_redactor::redact`, then stripped of control characters and length-capped. Output is reduced to a SHA-256 digest; the bytes themselves are never stored.
- `ReceiptSigner` holds the Ed25519 key. `from_seed` is deterministic (used by tests), `generate` draws a fresh random seed from the OS CSPRNG, and `load_or_create(data_dir)` persists one 32-byte seed in `<data_dir>/exec-receipt-key.json` (owner-only, created atomically, symlink-refused).
- `ReceiptArchive::open(path)` reads the JSONL file and verifies it end to end before returning; `append(signer, outcome, now_unix)` builds, signs and appends a record chained to the current tip. Time is supplied by the caller, so signing is deterministic.
- `verify_records` / `verify_file` return the records only when the whole chain is intact; otherwise they report how many records were intact before the first break. `verify_file_signed_by(path, signer_id)` additionally pins the archive to a known signer.

Each record (one JSON object per line) carries: `schema`, `seq`, `time_unix`, the `outcome`, the base64 `signer_pub`, the 40-hex `signer_id` (first 40 hex of SHA-256 of the public key), the base64 `sig`, the `prev_hash` and the `record_hash`.

## 3. How it is secure

Trust boundary: the execution facts come from the webview or from model output and are untrusted; the archive read back from disk is untrusted.

| Control | How | Standard / weakness |
|---|---|---|
| Non-repudiation | Ed25519 signature over a domain-separated, length-prefixed pre-image that includes `prev_hash` | NIST IA-9, AU-10; CWE-347, CWE-694 |
| Tamper evidence | SHA-256 hash chain; `open` fails closed on any break and will not append onto a broken history | NIST AU-9; CWE-345 |
| Signer binding | `signer_id` must derive from the record's own public key, and the signature must verify under that key | CWE-345 |
| No secrets at rest | command redacted via `secret_redactor` and length-bounded; output stored only as a digest | CWE-532, CWE-200 |
| Resource bounds | bounded line length (64 KiB), record count (1,000,000) and key-file size; `take`-capped reads | CWE-400 |
| Key file at rest | atomic create, 0600 on Unix, never follows a symlink; 32-byte seed from the OS CSPRNG | NIST SC-12/SC-28; CWE-59, CWE-276, CWE-330 |
| Deterministic time | wall-clock value supplied by the caller — no hidden clock dependency inside signing | CWE-367 |
| Generic errors | error `Display` carries no secret or path content | CWE-209 |

Ed25519 is a vetted construction (ed25519-dalek, the curve25519-dalek 5 backend already used by `discovery.rs`); no cryptography is hand-rolled. Writing code to these controls is not by itself a compliance certification — formal assessment is separate.

## 4. How to use it

```rust
use p2p_ide_core::exec_receipt::{ExecOutcome, ReceiptArchive, ReceiptSigner};
use std::path::Path;

// One signing identity per install, persisted owner-only outside the workspace.
let signer = ReceiptSigner::load_or_create(Path::new("/home/user/.p2p-ide"))?;

// After a run completes:
let outcome = ExecOutcome::from_parts(
    &["cargo".into(), "test".into()],
    "",            // cwd relative to the workspace root
    0,             // exit code
    1234,          // duration in ms
    stdout_bytes,  // hashed, not stored
    stderr_bytes,
);

let mut archive = ReceiptArchive::open(Path::new("/home/user/.p2p-ide/exec-receipts.jsonl"))?;
let record = archive.append(&signer, &outcome, now_unix)?;
println!("receipt {} chain tip {}", record.seq, archive.tip());

// Later, prove the archive was produced only by this identity:
let records = p2p_ide_core::exec_receipt::verify_file_signed_by(
    Path::new("/home/user/.p2p-ide/exec-receipts.jsonl"),
    signer.signer_id(),
)?;
```

## 5. Dependencies

All already core dependencies — **no new crate**:

| Crate | Pinned | Purpose | CVE check |
|---|---|---|---|
| ed25519-dalek | 3.0.0 | signing + verification | same version as `discovery.rs`; no live scan run in this change |
| sha2 | 0.10.9 | SHA-256 chain + output digests (FIPS 180-4) | — |
| base64 | 0.22.1 | encode signature, public key, seed | — |
| getrandom | 0.2.17 | OS CSPRNG for the key seed | — |
| serde / serde_json | 1.0.228 / 1.0.157 | JSONL record shape | — |

CVE status: dependencies were not newly introduced, so no new supply-chain surface. A live scan was not run as part of this change; verify with `cargo audit` / `osv-scanner` against `Cargo.lock`.

## 6. Limitations & known risks

- **Key custody.** Non-repudiation is only as strong as the private key's protection. The key file is owner-only; on a shared machine, OS-level access control and (ideally) full-disk encryption are assumed. Rotating to a hardware-backed key is a possible follow-up.
- **Used by the app since 2026-12-26.** Every run from "Run and test", from a check of the board and from the assistant adds a receipt to `run-receipts.jsonl` in the app's data folder; "Show the records" at the end of the Gateways view checks the chain and shows the newest 50. A receipt that cannot be added does not stop the run; the view counts it as lost.
- **The signing key lies on the same computer.** The receipts show a change by a program or person that cannot read that key. They prove nothing to somebody who does not trust this computer.
- **Command redaction is best-effort.** `secret_redactor` masks known secret shapes; an unusual secret passed as an argument may not match. Output is never stored, which bounds the exposure.
- **Archive is local.** Anchoring the tip to an external, independently held log (so even wholesale archive replacement is detectable) is out of scope here; `tip()` is exposed for that purpose.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `open` returns `Broken { verified: n }` | a record after position `n` was changed, removed or reordered | the archive is tampered or corrupt; investigate from record `n`; do not append |
| `load_or_create` returns `Io` | the key path is a symlink, or the OS random source failed | remove the planted symlink; ensure a working CSPRNG |
| `load_or_create` returns `Malformed` | the key file is not the expected schema / seed length | restore the original key file; the module never regenerates over an unreadable one |
| `append` returns `BadField`/`BadDigest` | the outcome has an empty command or a malformed digest | build the outcome with `ExecOutcome::from_parts` |

## 8. Test evidence

- `HistoryTest/runs/2026-12-20_152206Z_exec-receipt_17a5a63/RUN.md` (commit `17a5a63`) — `cargo test --lib exec_receipt` 14 passed, 0 failed; `cargo test --doc` clean; `cargo fmt -p p2p-ide-core -- --check` clean; `cargo clippy --lib --all-targets -- -D warnings` clean.

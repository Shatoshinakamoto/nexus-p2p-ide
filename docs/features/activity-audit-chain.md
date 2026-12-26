# Activity audit hash chain (`core::audit_chain`)

Roadmap **D02 — "SHA-256 Activity Audit Hash Chain"** (security-audit item #4, previously MISSING).

## 1. Overview

The IDE records security-relevant activity (workspace opened, a commit, a run started,
settings exported, a dev-orchestration step, a container action, a refused action). Until
this change the record was a single `eprintln!` line in the Tauri shell
(`app/src-tauri/src/main.rs`): it was **not persisted** and **not tamper-evident**, so an
event could be deleted, reordered or edited with no trace. That fails NIST SP 800-53
**AU-9** (protection of audit information) and **AU-10** (non-repudiation).

`core::audit_chain` is the tamper-evident backing store: an append-only, hash-chained
activity log. Each record carries the SHA-256 of the record before it, so removing,
reordering or editing any past record breaks the chain, and `verify` reports exactly how
many records still form an unbroken prefix from genesis.

## 2. How it works

```
genesis_prev = SHA256("nexus-p2p-ide-activity-audit-v1")
record[0].prev = genesis_prev
record[n].prev = record[n-1].hash
record[n].hash = SHA256( domain ‖ seq ‖ time ‖ len(event)‖event ‖ len(kind)‖kind ‖ prev )
```

- **`AuditRecord`** `{ seq, time, event, kind, prev, hash }`, one JSON object per line
  (JSON-lines file).
- **`record_hash`** builds a **length-prefixed** pre-image (domain tag, `seq`/`time` as
  little-endian `u64`, each label as `len ‖ bytes`, then the previous hex hash). Length
  prefixing removes any field-boundary ambiguity, so two different field tuples can never
  share a pre-image.
- **`AuditChain::open`** verifies an existing file **end to end** and refuses
  (`AuditError::BrokenChain`) to append onto a chain that does not fully verify — so an
  attacker cannot edit history and then hide the break by appending fresh, self-consistent
  records. A missing or empty file starts a fresh chain from genesis.
- **`append(event, kind, time)`** validates the labels, writes one append-only line, and
  advances the in-memory tip. `time` is **caller-supplied** (the caller owns the single
  clock read), so the logic is deterministic and unit-testable.
- **`verify_records` / `verify_file`** re-derive the chain and return the count of records
  that verify (`seq == index`, `prev == running tip`, `hash == recomputed`). The first
  failure stops verification.
- **`tip()`** exposes the latest hash; anchoring it externally (e.g. in settings) also
  detects tail truncation.

```mermaid
flowchart LR
  A[activity event] --> B[AuditChain::append]
  B --> C{labels valid?}
  C -- no --> X[AuditError::InvalidLabel]
  C -- yes --> D[record_hash over prev tip]
  D --> E[append JSON line]
  E --> F[advance tip]
  G[verify_file] --> H[re-derive chain] --> I[VerifyReport.verified]
```

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Delete / reorder / edit a past event | SHA-256 hash chain; `verify` locates the break | AU-9, AU-10; CWE-345 |
| Append onto tampered history to hide a break | `open()` fails closed on any non-fully-verifying file | AU-9; CWE-345 |
| Log injection / forged line breaks | `check_label` rejects ASCII control bytes and NUL | CWE-117; ASVS V7 |
| Unbounded field / file memory exhaustion | `MAX_LABEL_LEN=64`, `MAX_LINE_BYTES=1 MiB`, `MAX_RECORDS=1e6` | CWE-400 |
| Cross-use hash confusion | domain-separation tag in every pre-image | NIST SP 800-57 §5.1 |
| Secrets/PII leaking into the audit file | only `event`/`kind`/`seq`/`time`/hashes stored; errors carry no contents | CWE-532, CWE-200; AU-9 |

**Cryptography:** FIPS 180-4 SHA-256 via `sha2` (NIST SC-13). The chain gives integrity and
ordering, not confidentiality; it is not a signature, so it detects tampering by anyone who
cannot also rewrite every subsequent record **and** any externally anchored tip. Signing the
tip (Ed25519, already a `core` dep) is a noted follow-up for non-repudiation against a writer
who controls the whole file.

## 4. How to use it

```rust
use p2p_ide_core::audit_chain::{AuditChain, EVENT_SCM};

// open (verifies any existing file; errors if broken)
let mut chain = AuditChain::open(audit_path)?;
// caller owns the clock read
let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)?.as_secs();
chain.append(EVENT_SCM, "committed", now)?;

// later, audit the file
let report = p2p_ide_core::audit_chain::verify_file(audit_path)?;
println!("{} records intact", report.verified);
```

The event/kind vocabulary used by the shell's `audit(event, kind)` sink is mirrored as
constants (`EVENT_WORKSPACE`, `EVENT_SCM`, `EVENT_RUN`, `EVENT_SETTINGS`, `EVENT_DEV_ORCH`,
`EVENT_CONTAINER`, `EVENT_REFUSED`) so the shell can adopt the chain with a one-line change
per call site.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `sha2` | 0.10.9 | FIPS 180-4 SHA-256 | Already a `core` dep; `cargo audit` recommended (see §7). No new dep added. |
| `serde` / `serde_json` | 1.0.229 / 1.0.157 | JSON-lines records | Already `core` deps. |

No new third-party dependency is introduced.

## 6. Limitations & known risks

- **Used by the app since 2026-12-26** (`core/src/records.rs`, `app/src-tauri/src/records.rs`). Each start of the IDE
  writes its own chain in `activity/` of the app's data folder; the newest 50 stay. "Show the records" at the end of the Gateways view checks
  all of them and shows the last 50 lines, damaged files and records that could not be written. An old file that was
  deleted as a whole, or records cut off at the end, cannot be noticed: the tip is not stored anywhere else.
- **No signature yet.** A writer who controls the whole file and any external tip anchor can
  rewrite the entire chain. Mitigation: anchor `tip()` outside the file and/or sign it
  (Ed25519) — noted follow-up.
- **Single writer.** `append` is not safe across concurrent processes writing the same file;
  the shell owns a single audit sink.

## 7. Troubleshooting

- `AuditError::BrokenChain { verified }` on open → the file was edited/truncated after
  record `verified`; investigate, archive the file, and start a new chain rather than
  "repairing" it (repair would defeat the point).
- `AuditError::Corrupt { line }` → a line is not valid JSON or exceeds the 1 MiB cap.
- `AuditError::InvalidLabel` → an `event`/`kind` was empty, >64 bytes, or contained a
  control character.

## 8. Test evidence

`core/src/audit_chain.rs` unit tests (10): empty/well-formed verification, field tamper,
tamper-then-rehash (link still breaks), reorder, middle delete, invalid labels, file
round-trip + reopen, `open` refusal on a head-tampered and a tail-tampered file. See the
linked `HistoryTest/` run in [CHANGELOG](../CHANGELOG.md) and
[SECURITY-LOG](../SECURITY-LOG.md).

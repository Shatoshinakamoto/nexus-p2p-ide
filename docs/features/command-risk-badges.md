# Per-Command Risk Classification Badges

Roadmap shard **D04**. Audit (2026-12-19) item **#11**, previously **MISSING**. Module: `core/src/command_risk.rs` (`p2p-ide-core`).

## 1. Overview

The IDE runs a single program on request (`run_command {argv}`, see `agent.rs` / `runner.rs`), and the person approves each run. Until now the approval prompt showed only the raw argument list, with no summary of *how risky* the command is.

This feature adds an advisory classifier: `classify(argv) -> RiskReport` returns a small risk **level** (`low` / `medium` / `high`) plus human-readable **reasons**, so the UI can show a badge and the person can give informed consent. It is purely advisory — the human approval gate and the sandbox runner remain the real controls.

## 2. How it works

```mermaid
flowchart LR
  A[argv] --> B[program basename, lowercased, de-suffixed]
  A --> C[lowercased, length-bounded tokens]
  B --> D{program table}
  C --> E{subcommand / flag checks}
  D --> F[reasons]
  E --> F
  F --> G[level = max over reasons]
  G --> H[RiskReport level + reasons + badge]
```

- **Program-driven reasons:** the basename of `argv[0]` (path and `.exe`/`.bat`/`.cmd`/`.com` stripped, lowercased) is matched against fixed tables — privilege wrappers, shells, destructive tools, network tools, permission tools, interpreters.
- **Subcommand / flag reasons:** package installs (`npm/pip/cargo/go/apt/brew/... install`, detected at `argv[0]` or `argv[1]` so `sudo apt-get install` is caught), git history rewrites (`push --force`, `reset --hard`, `clean -fd`, `rebase`, `filter-branch`), fused recursive-and-force flags (`-rf`), and reads of secret files (`.env`, `id_rsa`, `*.pem`, `*.key`, ...).
- **Deny-by-default:** a program not on the read-only/build-tool allow-list is flagged `UnknownProgram` → at least `medium`. An empty argv is `medium`, never `low`.
- **Level:** the maximum implied by the reasons. `High` = destructive / privilege / shell-or-eval / remote-fetch / history-rewrite; `Medium` = network / package-install / permission-change / secret-exposure / interpreter / unknown.

## 3. How it is secure

Trust boundary: `argv` comes from the webview or model output and is untrusted. This module only reads it; it never executes anything and has no I/O.

| Control | How | Standard / weakness |
|---|---|---|
| Informed approval | surfaces a risk level + reasons before the person approves a run | NIST AC-6 (least privilege awareness); supports the existing per-run approval gate |
| Fail safe | unrecognised program and empty argv are never `low` (deny-by-default allow-list) | NIST AC-6 |
| No ReDoS | all matching is linear byte/word comparison; no regular-expression engine | CWE-1333 |
| Bounded work | per-argument scan capped (`MAX_SCAN_BYTES`, mirrors the runner's 4096-byte arg cap) | CWE-400 |
| No data leakage | reasons are fixed static strings; no argument content is echoed | CWE-532, CWE-200 |

**Not a sandbox.** This classifier is a hint for the human, not an enforcement boundary. The no-shell argument-list contract and the sandbox runner (`runner.rs`) are what actually contain a command (CWE-78). A `low` badge does not authorise anything; the person still approves each run.

## 4. How to use it

```rust
use p2p_ide_core::command_risk::{classify, RiskLevel};

let report = classify(&["rm".into(), "-rf".into(), "build".into()]);
assert_eq!(report.level, RiskLevel::High);
assert_eq!(report.badge(), "high");
for reason in &report.reasons {
    println!("- {}", reason.message()); // "Deletes, overwrites or wipes files or devices"
}
```

The UI shows `report.badge()` as the colour/label and `reason.message()` for each entry in the tooltip, next to the command, on the approval prompt.

## 5. Dependencies

`serde` only (to serialise `RiskReport` for the webview) — already a core dependency. **No new dependency.** No live CVE scan was run as part of this change (no new dependency surface); verify with `cargo audit` on `Cargo.lock`.

## 6. Limitations & known risks

- **Advisory, best-effort.** The tables cover common tools; an obscure destructive tool may be classified only as `UnknownProgram` (medium). It is designed to over-flag rather than under-flag, but it is not exhaustive and must not be treated as an allow/deny decision.
- **No argument-value analysis beyond known shapes.** It does not parse every tool's grammar; e.g. a destructive action expressed through an unusual flag of a build tool may not be caught. The human gate remains.
- **Program spoofing.** Classification is by basename, so a dangerous tool renamed to `ls` would read as `low`. The runner's no-shell contract limits what this enables, and renamed binaries are out of scope for an advisory hint.
- **Not wired into the app yet.** Showing the badge on the Tauri approval prompt lives in `app/src-tauri` (cannot build in the headless CI container) and is a follow-up; the classification library is verified here.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| A safe command shows `medium` | its program is not on the allow-list (`UnknownProgram`) | add the program to `KNOWN_LOW_PROGRAMS` if it is genuinely read-only/build tooling, with review |
| A risky command shows `low` | the program basename is on the allow-list and no escalating token matched | treat the badge as advisory; the human approval gate still applies; extend the flag checks if needed |

## 8. Test evidence

- `HistoryTest/runs/2026-12-20_152855Z_command-risk_2f6703f/RUN.md` (commit `2f6703f`) — `cargo test --lib command_risk` 15 passed, 0 failed; `cargo test --doc` clean; `cargo fmt -p p2p-ide-core -- --check` clean; `cargo clippy --lib --all-targets -- -D warnings` clean.

# Security and source audit — 2026-12-05

**Scope:** P2P-AI-IDE at `69b1cb7` (main, 2026-12-05): Rust core (`core/`), Tauri shell (`app/src-tauri`), webview
(`app/`), VS Code extension (`vscode-extension/`).
**Asked by:** the maintainer's 2026-12-05 request for a full security and source audit (thread "Finish open roadmap
goals across repos").
**Standards:** NIST SP 800-218 (PW.4, RV.1), NIST SP 800-53 (RA-5, SI-2), OWASP Top 10 2021 (A03, A06), CWE Top 25.
This review does not by itself make the IDE compliant with any standard.

**Evidence:** scans
[HistoryTest/runs/2026-12-05_144008Z_security-scan_69b1cb7](../HistoryTest/runs/2026-12-05_144008Z_security-scan_69b1cb7/RUN.md) (pass);
the fix [HistoryTest/runs/2026-12-05_143946Z_security-audit_69b1cb7](../HistoryTest/runs/2026-12-05_143946Z_security-audit_69b1cb7/RUN.md)
(pass: 8 tests, build, `npm audit` 0).

## 1. What was run

| Check | Tool | Result |
|---|---|---|
| Rust dependencies | cargo-audit 0.23.0 on `core/Cargo.lock`, `app/src-tauri/Cargo.lock` | 0 vulnerabilities; Tauri GTK3 warnings (AUD-IDE-02) |
| npm dependencies | npm 10.9.9 `audit --omit=dev` on `app/`, `vscode-extension/` | app: 42 high, one root cause (AUD-IDE-01, fixed); extension: 0 |
| Secrets | gitleaks v8.30.1 | 6 hits: test fixtures and vectors only |
| Hidden characters | bidi/zero-width scan (CWE-1007) | 0 |
| Manual review | `core/src/workspace.rs` (confinement, symlinks, atomic writes), `core/src/container.rs` (argument lists, no shell, `--network=none`, `--cap-drop=ALL`), `core/src/node_host.rs` | no issue found |

## 2. Findings

| ID | Severity | CWE | Where | Finding | Status |
|---|---|---|---|---|---|
| AUD-IDE-01 | High | CWE-79 | `app/package.json` (`dompurify` dependency and override) | DOMPurify 3.4.18 is below 3.5.0, the first release fixing GHSA-hrxw-jjj6-2g2j. npm reported it through all 41 `@codingame/monaco-vscode-*` packages that depend on it, so the count of 42 is one issue. DOMPurify sanitizes Markdown hovers, extension READMEs and chat rendering, so a sanitizer bypass is an XSS path into the webview. | **Fixed**: dependency and override 3.5.1; the build bundles 3.5.1; `npm audit` 0 |
| AUD-IDE-02 | Low | CWE-1104 | `app/src-tauri/Cargo.lock` | Tauri's Linux GTK3 stack: `glib` 0.18.5 unsound (RUSTSEC-2024-0429); unmaintained `proc-macro-error` (RUSTSEC-2024-0370), `zbus_names`, `zvariant`, `zvariant_derive` (RUSTSEC-2026-0370..0372), `chrono` (RUSTSEC-2026-0543); yanked `pin-project-lite` 0.2.17. | Done 2026-12-12 for what this repo controls: `pin-project-lite` refreshed to 0.2.19 (2026-12-08); the six GTK3-stack warnings are upstream (Tauri) and tracked as AUD-IDE-02a |
| AUD-IDE-03 | Low | CWE-354, CWE-345 | `HistoryTest/runs/` (20 runs from 2026-11-17 to 2026-11-23) | `history_test.py verify` reports changed files in 20 archived runs: the commit `e0494cc` ("normalize HistoryTest line endings to LF") rewrote their files after their `manifest.json` hashes were taken, so their integrity check (NIST AU-10) now fails. The content looks unchanged apart from line endings, but the record can no longer prove it. | Fixed 2026-12-05: 16 runs touched by `e0494cc` had their recorded bytes restored from `e0494cc^` (each checked against its manifest hash), kept byte-exact by per-file `-text` rules in `.gitattributes`, with a dated NOTES.md in each run; they verify again. The other 4 failing runs (`2026-11-23_035621Z`, `_122300Z`, `_123655Z`, `_125400Z`) were already marked INVALID on 2026-11-23 and re-recorded; they keep failing `verify` by design (append-only) |

## 3. Open findings

- [x] AUD-IDE-03 Explain or restore the 20 HistoryTest runs whose hashes no longer match after the line-ending commit (16 restored byte-exact with notes; 4 were already INVALID)
- [x] AUD-IDE-02 Refresh the yanked `pin-project-lite` (0.2.17 -> 0.2.19 done 2026-12-08). Closed 2026-12-12; remaining work: AUD-IDE-02a
- [ ] AUD-IDE-02a (HW/upstream) Six GTK3-stack warnings wait for a Tauri release that drops GTK3; re-run `cargo audit` on each Tauri bump (re-checked 2027-01-01: 0 CVEs, 7 upstream warnings in `app/src-tauri/Cargo.lock` — the 6 advisories plus yanked `field-offset` 0.3.6 via `gtk` 0.18.2)
- [x] AUD-IDE-01 DOMPurify raised to 3.5.1 (GHSA-hrxw-jjj6-2g2j)

## 4. Verify with

```bash
cd app && npm ci --ignore-scripts && npm ls dompurify && npm audit --omit=dev
cd ../core && cargo audit && cd ../app/src-tauri && cargo audit
gitleaks detect --no-git --source . --redact
```

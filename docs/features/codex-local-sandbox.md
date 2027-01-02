# Codex sandbox on this computer and the macOS Seatbelt sandbox (PRC-F-25: M8 and M12, ADR-039)

Status 2026-12-12: **core built and tested in the cloud** (`core/src/codexbox.rs`, 10 tests); opt-in, off by default.
Tauri commands (`codexbox_get/set/backends_body`), the Codex sandbox page and the `codex-local` entry in Run and test are built
(2026-12-12). Not built here: every live run on a Mac or with the real Codex helper (PC/HW list in section 6). Plan: P2P-AI `docs/features/multi-upstream-dev-orchestrators-plan.md`
phases M8, M11, M12. Linux helper: P2P-AI `docs/features/codex-linux-sandbox.md`.

## 1. Overview

The IDE's local runners cover Linux (Landlock, [local-sandbox.md](local-sandbox.md)) and Windows (AppContainer) but not
macOS. This adds (a) **macOS Seatbelt**: Apple's `/usr/bin/sandbox-exec` with a profile made at run time (the mechanism
OpenAI Codex uses; there is no standalone Codex macOS program), (b) on Linux the pinned **`p2p-codexbox-linux`**
helper (bubblewrap + seccomp) as a second host-OS runner, "Codex sandbox on this computer" (M12), and (c) the remote half
of M12: choosing a Codex backend on the gateway's nodes through the flow settings.

## 2. How it works

```mermaid
flowchart LR
  R[checked RunRequest] --> S[snapshot into an owner-only job folder: secrets and .git skipped]
  S -->|Linux| H[verify helper: path, SHA-256, rights] --> HX["p2p-codexbox-linux exec --workspace JOB --read ... -- PROG ARGV"]
  S -->|macOS| P[constant SBPL profile + -D JOB= READ_n=] --> SX["/usr/bin/sandbox-exec -p PROFILE -D ... -- PROG ARGV"]
  HX --> O[capped, cleaned output; same RunResult as the other runners]
  SX --> O
```

* Settings `codexbox.json` (app data folder): `enabled` (default false), `helper_path`, `helper_sha256` (Linux).
* The job gets a copy of the folder (dependencies copied, not linked), a cleared environment, a fixed system PATH, and
  its home, temp and caches inside the job folder (the helper's only writable place is the workspace, so caches are
  cold on every run).
* Windows keeps its AppContainer runner; Codex's Windows helper runs on nodes (remote half).
* Remote half: `flow_backends_body` builds the `linux_backends` / `windows_backends` fields for
  `PUT /v1/projects/{id}/flow/settings` from an allow-list; `offered_backends` reads `offers.sandbox.backends` from an advert.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A path injects Seatbelt rules | The profile is constant text; every path is a `-D NAME=value` parameter; quotes, backslash, control characters, `..` refused | CWE-74, CWE-94, CWE-22 |
| Sandbox allows too much | `(deny default)`, writes only to the job folder (and `/dev/null`), `.git` write denied, `(deny network*)`; tests assert these lines | NIST AC-3, AC-6, SC-7, SC-39 |
| Swapped or planted helper | Off unless the person pins an absolute path and SHA-256; re-hashed before each run; regular file only, not group/other-writable, not inside the open folder, never found on PATH | CWE-494, CWE-426, CWE-59, CWE-732 |
| Unconfined run when the sandbox is missing | Fail closed: no helper / no `sandbox-exec` / hash mismatch = the run is refused | NIST SI-6, CWE-693 |
| Secrets in the project reach the job | The agent deny list applies to the snapshot (`.env`, keys, `.git`) | CWE-200 |
| Runaway job | Wall-clock kill of the whole process group; helper limits `--mem-mb`, `--cpu-s`, `--nproc`, `--nofile`, `--fsize-mb`; output capped | CWE-400, CWE-770 |
| Shell injection | No shell; argument arrays only; cleared environment | CWE-78, CWE-526 |
| Hostile advert lists backends | Names filtered to the known allow-list, at most 16 | CWE-20 |

Accepted: `sandbox-exec` is deprecated by Apple; host-OS sandboxes are weaker than a container or VM; the SHA-256 check and
the exec are not atomic (a same-user attacker who can write the file between them is excluded only by the file-rights
check). Writing to these standards does not make the IDE "certified"; that needs an assessment.

## 4. How to use it

Core API (the Run view wiring is open, section 6): `codexbox::save(dir, &Settings{enabled:true, helper_path, helper_sha256})`,
`codexbox::availability(dir, std::env::consts::OS, Some(root))`, `codexbox::run(&ws, &req, dir, OS, Path::new(SANDBOX_EXEC), &mut stage)`.
In the window: **Browse…** picks the helper and shows its SHA-256; compare it, then **Pin this file** and **Save**.
Get the helper's SHA-256 from the P2P-AI release notes or `sha256sum p2p-codexbox-linux` on a build you trust.

## 5. Dependencies

No new crates: serde/serde_json, sha2 and libc already in `core/Cargo.lock`. Not a new CVE surface; the pinned
Codex crates are in P2P-AI (CVE-2026-87766 bubblewrap note is handled by the helper, see its page). No live CVE lookup was made for this change (no new third-party dependency).

## 6. Limitations and known risks

* **PC/HW (not run):** a real run on a Mac (`sandbox-exec` profile accepted by the OS, a write outside the job refused, a
  connect refused, `cargo`/`npm` tests inside); a real run with the pinned `p2p-codexbox-linux` and system bubblewrap.
* **Done 2026-12-12:** commands, `app/src/components/CodexboxPanel.tsx` (switch, helper pin, availability, backend choice shown as
  flow-settings text) and the runner `codex-local` in `runners_list` / `run_start` (the core re-checks switch, pin and
  `sandbox-exec` on every run; the OS comes from the build). Saving the shown body into a project's flow settings stays the existing project flow.
* **BUILD:** shipping the helper in the installer, macOS builder for node-host pins.
* Cold caches on every run; macOS has no toolchain folders under the home folder (only system folders and the program's folder).
* The profile is ours, modelled on Codex's approach; it has not been compared with Codex's policy files line by line.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| the Codex sandbox on this computer is off | turn it on (settings) |
| choose the Codex sandbox helper file and its SHA-256 first | set path and hash (Linux) |
| the helper file does not match its SHA-256 | the file changed; re-download and re-pin |
| the helper file must be a plain file that only you can change | `chmod go-w`, move it out of the project, no links |
| sandbox-exec was not found on this Mac | macOS only; the tool is part of the OS |

## 8. Test evidence

`cargo test codexbox` in `core/`: 10 tests (profile constant and deny-default, hostile paths, helper command line, settings fail-closed,
pin / change / writable / link / inside-folder refusals, off-by-default, run through a stand-in helper and a stand-in `sandbox-exec`, secrets kept out, time-limit kill, backend allow-list). Run: [core, 2026-12-12](../../HistoryTest/runs/2026-12-12_144507Z_core_82ce609/RUN.md), 235 passed in total.

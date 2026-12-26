# Pre-Commit Secret & Key Redaction Check

Roadmap domain **D02**. Audit (2026-12-19) item **#6**, previously **MISSING** — the IDE could commit a secret straight into git history. `supply_chain_gate` had a lone `-----BEGIN PRIVATE KEY-----` substring rule, but it was written for the *agent-edit pre-accept* path, not for the Source Control commit button, so a person or an agent checkpoint could stage and commit an API key, token or private key with nothing to stop it.

> **In the app since 2026-12-26:** both commit buttons ("Source control" and the agent's own commits) run this check. With a
> finding nothing is committed; the view lists file, line and kind with the value hidden, and offers "Commit anyway".

## 1. Overview

`core/src/precommit_secret_scan.rs` scans exactly what is about to be committed — the **staged diff** — for secrets, and refuses the commit **fail-closed** unless the person explicitly overrides after seeing the findings. Detection reuses the merged transcript redactor (`core::secret_redactor`), so there is one place that knows what a secret looks like.

## 2. How it works

```mermaid
flowchart TD
    A[Commit button] --> B[guarded_commit repo, msg, policy]
    B --> C[Repo::staged_diff  git diff --cached -U0]
    C --> D[scan_diff: per-file]
    D --> E[pass 1: redact each added line → precise line findings]
    D --> F[pass 2: redact file's whole added block → multi-line PEM]
    E --> G{findings?}
    F --> G
    G -->|none| H[Repo::commit]
    G -->|secrets & policy=Block| I[Err SecretsStaged — no commit]
    G -->|secrets & AllowWithOverride| H
```

- **`Repo::staged_diff`** (in `scm.rs`) returns `git diff --cached -U0 --no-color`, inheriting that module's hardening (cleared environment, hooks off, no network, output capped, timeout).
- **`scan_diff(diff)`** is pure and filesystem-free (so it is unit-tested directly). Per file it does two passes, both reusing `secret_redactor`:
  1. **Per added line** — precise line numbers for single-line secrets (tokens, JWTs, `Bearer`, sensitive `key=value`).
  2. **Over the file's whole added block** — catches a secret that *spans lines*, i.e. a PEM private-key block, which no single line reveals; it is attributed to the `-----BEGIN ` marker line.
- **`guarded_commit(repo, message, policy)`** scans, then commits only if nothing was found or the caller passed `SecretPolicy::AllowWithOverride`. `scan_repo(repo)` runs the scan alone so the UI can show findings before the person decides.

A finding carries the file path, line, secret **kind(s)**, and the redactor's **masked** preview — never the raw secret.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Committing a secret into history | Scans the staged diff and refuses the commit by default (`ScmError::SecretsStaged`). | CWE-312/CWE-540; NIST SC-28 |
| A scan error silently letting a commit through | Fail-closed: a scan/git error propagates and no commit happens; only an empty report or an explicit override proceeds. | CWE-693 |
| ReDoS from crafted staged content | Detection reuses `secret_redactor`'s linear, no-regex scanners; `scan_diff` is a single pass. | CWE-1333 |
| Huge diff exhausting memory/time | `MAX_ADDED_LINES` (200k) and `MAX_FINDINGS` (500); the diff itself is capped by `scm`'s `MAX_OUTPUT`. | CWE-400 |
| A secret leaking into the finding/log | Only the kind(s) and the redactor's masked text are kept; the raw secret is never copied out. | CWE-532/CWE-200 |
| Multi-line secret (PEM) slipping past a line scanner | Pass 2 redacts the file's whole added block. | — |

No new dependency: `std` + the in-tree `secret_redactor` and `scm`.

## 4. How to use it

Wire the Source Control commit button to `guarded_commit` (or call `scan_repo` first to show findings):

```rust
use p2p_ide_core::{scm::Repo, workspace::Workspace, precommit_secret_scan as pss};

let repo = Repo::open(&ws)?;
// stage as usual, then:
match pss::guarded_commit(&repo, &message, pss::SecretPolicy::Block) {
    Ok((id, _report)) => { /* committed `id` */ }
    Err(p2p_ide_core::scm::ScmError::SecretsStaged) => {
        let report = pss::scan_repo(&repo)?;   // show report.findings in the UI
        // if the person confirms (a deliberate test fixture, say):
        // pss::guarded_commit(&repo, &message, pss::SecretPolicy::AllowWithOverride)?;
    }
    Err(e) => { /* e.message() */ }
}
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `std` | — | string/diff parsing | n/a |
| `core::secret_redactor` | in-tree | secret detection (single source) | n/a (first-party) |
| `core::scm` | in-tree | staged diff + commit | n/a (first-party) |

No crate added.

## 6. Limitations & known risks

- **Added lines only.** It scans what the staged diff adds; it does not find a secret already in history (use server-side scanning + `gitleaks` in CI), nor one inside a binary blob (git shows only "Binary files differ").
- **Known shapes only.** It recognises what `secret_redactor` knows (PEM keys; GitHub/GitLab/Slack/Google/AWS/OpenAI tokens; JWTs; `Bearer`; sensitive `key=value`); a bespoke secret format will pass. It is a safety net, not a guarantee.
- **Override is the person's call.** `AllowWithOverride` exists for deliberate test fixtures; the UI must show the findings first and record the decision. It never redacts the file automatically — it blocks and reports.
- **Line numbers for a multi-line secret are approximate** (the `-----BEGIN ` line).

## 7. Troubleshooting

- *"the staged changes contain a secret or private key".* Run `scan_repo` / the UI panel to see the file, line and kind; remove or move the secret to an env var / secrets manager, re-stage, and commit. Only override for a value you are certain is not real.
- *A real secret was not caught.* Its shape may be outside the known set; add a detector to `secret_redactor` (one place) rather than here, and rely on CI secret scanning as well.

## 8. Test evidence

- `core/src/precommit_secret_scan.rs` unit tests (9): clean diff; single-line token with path+line; removed/context lines not flagged; line numbers across hunks; **multi-line PEM block** (pass 2); findings cap/truncation; deleted-file header; and two end-to-end tests against real git — `guarded_commit` **blocks** a staged token then **allows** with override, and **allows** a clean change. Secret-shaped fixtures are assembled at runtime so no secret literal is committed.
- Run: see [HistoryTest](../../HistoryTest/README.md), linked from `docs/CHANGELOG.md`.

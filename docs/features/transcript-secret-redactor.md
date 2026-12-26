# Transcript secret & API-key redactor (`core::secret_redactor`)

Roadmap **D05 — "Transcript Secret & API-Key Redactor"** (security-audit item #7, previously MISSING).

## 1. Overview

Chat transcripts are saved to disk under the app data folder (`core::chats::ChatStore`). Until
this change the message content was written **verbatim**, so a secret that a user or a tool
pasted into a conversation — an API key, a bearer token, a PEM private key — was stored in
**cleartext at rest** (CWE-312 / CWE-532). `core::secret_redactor` masks well-known secret
shapes before a transcript is persisted, and the chat store now calls it on every `save`.

## 2. How it works

`redact(&str) -> Redaction { text, counts }` runs a set of **linear, left-to-right scanners**
over the input — there is **no regex engine and no backtracking**, so no input can trigger
catastrophic backtracking (CWE-1333). Each scanner emits byte ranges to mask; overlapping
ranges are merged (widest-earliest wins) and the output string is rebuilt once. Each masked
span becomes `[REDACTED:<kind>]`.

Masked kinds:

| Kind | Shape (anchored prefix + minimum tail) |
|---|---|
| `private-key` | `-----BEGIN … PRIVATE KEY-----` … `-----END…-----` block |
| `github-token` | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_` + ≥20 token chars |
| `gitlab-token` | `glpat-` + ≥18 |
| `slack-token` | `xoxb-`/`xoxp-`/`xoxa-`/`xoxr-`/`xoxs-` + ≥10 |
| `api-key` | `sk-ant-`/`sk-` + ≥20 (OpenAI / Anthropic style) |
| `google-api-key` | `AIza` + ≥30 |
| `aws-access-key-id` | `AKIA`/`ASIA` + ≥16 uppercase/digit |
| `digitalocean-token` | `dop_v1_` + ≥20 |
| `bearer-token` | `Bearer ` + ≥16 |
| `jwt` | `eyJ…` with ≥2 dot-separated base64url segments |
| `assigned-secret` | the value after a name that ends in a secret word (`password`, `token`, `secret`, `api_key`, `authorization`, …), with any prefix (`DB_PASSWORD`, `stripeApiKey`), in `.env`, JSON, escaped JSON, YAML or as an option (`--password x`). From 8 characters always; a shorter one when it is quoted, follows `=` directly or has a digit |
| `url-password` | the password in `scheme://user:password@host` |

Matching is deliberately **conservative and anchored**, with minimum token lengths, so ordinary
prose is left intact (`short_lookalikes_are_not_masked` test). Each candidate scan is bounded by
`MAX_SPAN = 8192` so a hostile input of many near-matches stays linear (CWE-400).

```mermaid
flowchart LR
  A[chat message / title] --> B[ChatStore::save]
  B --> C[secret_redactor::redact]
  C --> D[linear scanners -> byte ranges]
  D --> E[merge overlaps]
  E --> F[rebuild with REDACTED placeholders]
  F --> G[write transcript to disk]
```

The bare word `pass` followed by one to three digits (`pass: 2`, a test count) is not masked; longer values after it are.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Secret stored in cleartext in a saved chat | mask before write in `ChatStore::save` | CWE-312, CWE-532; NIST SC-28 |
| ReDoS from a pathological transcript | hand-written linear scans, no regex backtracking; per-candidate span cap | CWE-1333, CWE-400 |
| Counts/logs leaking the secret | `counts` are per-kind integers only, no secret material | CWE-532; AU-9 |
| Over-long title after masking | title clamped to 120 chars so the chat still re-loads | CWE-20 (invariant preservation) |

**Scope / honesty:** this is **defence-in-depth, best-effort** masking of *known* shapes. It is
**not** a guarantee that every secret is removed, and it does not make a transcript safe to
publish. A generic high-entropy string with no known prefix or assignment context is not masked
(that would over-redact ordinary text). The model exchange itself already happened, so masking
the stored copy never changes behaviour — an over-mask costs only readability of local history.

## 4. How to use it

The chat store applies it automatically — no caller change. To use it elsewhere:

```rust
use p2p_ide_core::secret_redactor::redact;

let r = redact(user_text);
if r.total() > 0 {
    // r.text has secrets masked; r.counts says how many of each kind
    log::info!("masked {} secret(s) before storing", r.total());
}
```

## 5. Dependencies

Standard library only. **No new dependency** — in particular no `regex` crate, which keeps the
scan ReDoS-free and the dependency surface minimal (project rule). Existing `serde` derive on the
chat types is unchanged.

## 6. Limitations & known risks

- **Known shapes only.** New or vendor-specific token formats are not caught until a scanner is
  added. Generic high-entropy strings are intentionally not masked (false-positive control).
- **Stored copy only.** Redaction is at the storage boundary; it does not scrub a transcript
  already on disk from before this change (re-saving one will redact it). Chats saved before 2026-12-26 can still hold
  values that the older rules missed: a prefixed name (`DB_PASSWORD=`), JSON, options, short passwords and passwords in
  addresses. The IDE does not rewrite them by itself. It does not affect the
  live model request/response.
- **Not confidentiality for the store.** The data folder should still be protected by OS
  permissions; redaction reduces blast radius, it is not encryption.

## 7. Troubleshooting

- A legitimate string got masked → it matched a known prefix with enough following token chars
  (e.g. a word starting `sk-` followed by ≥20 token chars). Adjust the minimum tail or prefix set
  in `secret_redactor.rs` with a test if a real false positive is found.
- A secret was **not** masked → its shape is not in the table above; add a scanner + a test.

## 8. Test evidence

`core::secret_redactor` unit tests (13): prose untouched, each token family, AWS id, Slack/
Google/GitLab, bearer, JWT, PEM block, assignment values, short-lookalike negatives, overlap
counting, UTF-8 safety, idempotence. `core::chats::save_redacts_secrets_from_messages_and_title`
proves the store masks on save and the redaction survives a disk round-trip. See the linked
`HistoryTest/` run in [CHANGELOG](../CHANGELOG.md) and [SECURITY-LOG](../SECURITY-LOG.md).

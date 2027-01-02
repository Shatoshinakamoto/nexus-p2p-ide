# Transcript secret & API-key redactor (`core::secret_redactor`)

Roadmap **D05 — "Transcript Secret & API-Key Redactor"** (security-audit item #7, previously MISSING). Extended on
2026-12-26 for plan row FQK-13: the same detector now decides what may be written at all (`contains_secret`) and cleans what
leaves the computer (`redact_export`).

## 1. Overview

Chat transcripts are saved to disk under the app data folder (`core::chats::ChatStore`). Until
this change the message content was written **verbatim**, so a secret that a user or a tool
pasted into a conversation — an API key, a bearer token, a PEM private key — was stored in
**cleartext at rest** (CWE-312 / CWE-532). `core::secret_redactor` masks well-known secret
shapes before a transcript is persisted, and the chat store now calls it on every `save`.

One detector, three uses:

| Function | What it does | Used by |
|---|---|---|
| `redact` | masks secrets, keeps the rest | saved chats, terminal text for a model, checkpoint labels, answers of outside agents, notes sent to a model |
| `contains_secret` | says yes or no; the caller refuses the write | the Agent workspace board, repository notes and proposals, tasks for outside agents. In an imported hand-off it decides which texts are masked |
| `redact_export` | masks secrets, then what names a person or a computer | hand-off folders, both Develop exports |

A refused write says only that the text looks like it holds a password or key, never which part.

## 2. How it works

`redact(&str) -> Redaction { text, counts }` runs a set of **linear, left-to-right scanners**
over the input — there is **no regex engine and no backtracking**, so no input can trigger
catastrophic backtracking (CWE-1333). Each scanner emits byte ranges to mask; overlapping
ranges are merged (widest-earliest wins) and the output string is rebuilt once. Each masked
span becomes `[REDACTED:<kind>]`.

Masked kinds:

| Kind | Shape (anchored prefix + minimum tail) |
|---|---|
| `private-key` | `-----BEGIN … PRIVATE KEY-----` … `-----END…-----` block; without an end line, up to where the key text stops |
| `github-token` | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_` + ≥20 token chars |
| `gitlab-token` | `glpat-` + ≥18 |
| `slack-token` | `xoxb-`/`xoxp-`/`xoxa-`/`xoxr-`/`xoxs-` + ≥10; `hooks.slack.com/services/` + ≥20 |
| `api-key` | `sk-ant-`/`sk-` + ≥20 (OpenAI / Anthropic style) |
| `google-api-key` | `AIza` + ≥30 |
| `aws-access-key-id` | `AKIA`/`ASIA` + ≥16 uppercase/digit |
| `digitalocean-token` | `dop_v1_` + ≥20 |
| `huggingface-token` | `hf_` + ≥30 letters or digits |
| `npm-token` | `npm_` + ≥36 letters or digits |
| `pypi-token` | `pypi-` + ≥50 |
| `docker-token` | `dckr_pat_` + ≥20 |
| `stripe-key` | `sk_live_`/`sk_test_`/`rk_live_`/`rk_test_`/`whsec_` + ≥16 |
| `basic-auth` | `Basic ` + base64 of `name:password` |
| `url-password` | the password in `scheme://name:password@host` |
| `bearer-token` | `Bearer ` + ≥16 |
| `jwt` | `eyJ…` with ≥2 dot-separated base64url segments |
| `assigned-secret` | the value after a name that ends in a secret word (`password`, `token`, `secret`, `api_key`, `authorization`, …), with any prefix (`DB_PASSWORD`, `stripeApiKey`; `authtoken` only with a value that mixes letters and digits), in `.env`, JSON, escaped JSON, YAML or as an option (`--password x`). From 8 characters always; a shorter one when it is quoted, follows `=` directly or has a digit |

`redact_export` also masks: `pc-path` (`C:\…`, `\\server\…`), `home-path`, `local-path` (mounted and server folders),
`email`, `private-address`, `private-host`, `internal-id`, `reference-id` (UUIDs), `long-random-text`, and `local-name` (this
computer's account and host name; very short and common ones are left out).

**What refuses a write.** Every kind in the first table does, with three limits: a password in an address needs 6 characters,
a `Bearer` value must look made by a machine, and for `assigned-secret` it depends on the name and the value:

| Name | Refuses | Does not refuse (still masked in stored and sent copies) |
|---|---|---|
| `password`, `passwd`, `passphrase`, `passcode`, `pwd`, with any prefix; `DB_PASS=` | 6 characters or more with a letter and a digit, with a special character, or only digits; a word of 8 or more in quotes, at the end of a line, or of 12 or more after `=`; several words in quotes | a word in the middle of a sentence; a sentence in quotes that talks about passwords ("please enter your password") |
| `token`, `secret`, `api_key` and the other names | 6 characters or more with a letter and a digit; letters with capitals at random; a plain word of 8 or more in quotes or 12 or more after `=` | words such as `token: invalid-token`, `secret: production-db`, `api_key: configurable` |
| `Authorization` | a scheme (`Basic`, `Bearer`, `Digest`, `Token`, ...) with such a value | "Authorization: only members may merge" |
| the word `pass` alone ("First pass: ...") | only with a letter, a digit and a special character, or after `=` | everything else |

Placeholders (`${TOKEN}`, `$P2P_KEY`, `<your-token>`, `your-api-key`, `changeme`, `p2p-...`) and code (`parse_token(line)`,
`self.password2`, `req.headers.authorization`, `Option<&str>`, `$(cat key.txt)`) do not refuse, but only when the **whole** value has
that form. `Password123!`, `<x7...random...>` and `ab[x7...random...` refuse.

Matching is deliberately **conservative and anchored**, with minimum token lengths, so ordinary
prose is left intact (`short_lookalikes_are_not_masked`, `code_and_counts_stay_readable`). Each near-match looks at a
bounded piece of text, and a masked run is not scanned again, so a hostile input stays cheap (CWE-400, tests with
200,000 to 300,000 characters).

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
| ReDoS from a pathological transcript | hand-written linear scans, no regex backtracking; starts inside an already masked part are skipped | CWE-1333, CWE-400 |
| A secret saved in a board, note or import, and from there sent to a model or another app | the write is refused (`contains_secret`) | CWE-312, CWE-532 |
| Personal paths, addresses and names in an export | `redact_export`, and the person reads the files before they are written | CWE-200, CWE-201 |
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
- **What was stored before stays.** A transcript or board on disk from before a rule existed is not
  scrubbed; re-saving a chat redacts it, and an export masks an old board. Chats saved before 2026-12-26 can still hold
  what the older rules missed: a prefixed name (`DB_PASSWORD=`), JSON, options, short passwords and passwords in
  addresses. Chat text you send to your own gateway is not changed.
- **A line can be refused by mistake, and a weak password can pass.** `password: documentation` at the end of a line looks like
  a password; `secret: sunshine` in a sentence looks like a word. On 2026-12-26 three of about 138,000 lines in `docs/` of this
  repository were refused. The rules were improved with those lines, so expect more on other text. Rephrase the line, or write where the
  secret is kept.
- **Not confidentiality for the store.** The data folder should still be protected by OS
  permissions; redaction reduces blast radius, it is not encryption.

## 7. Troubleshooting

- A legitimate string got masked → it matched a known prefix with enough following token chars
  (e.g. a word starting `sk-` followed by ≥20 token chars). Adjust the minimum tail or prefix set
  in `secret_redactor.rs` with a test if a real false positive is found.
- A secret was **not** masked → its shape is not in the table above; add a scanner + a test.

## 8. Test evidence

`core::secret_redactor` unit tests: prose untouched, each token family, AWS id, Slack/
Google/GitLab, bearer, JWT, PEM block, assignment values, short-lookalike negatives, overlap
counting, UTF-8 safety, idempotence, paths and names of an export, hostile texts. `core/tests/secret_canaries.rs`:
352 made-up secrets of 22 families through every write and every export, 0 left in clear; 11 passwords as people make
them up, refused by the board, notes and tasks and masked in an import; the documents of this repository, at most one line in a
thousand refused; 500 sentences put together from 20 beginnings and 25 endings, 0 refused. `core::chats::save_redacts_secrets_from_messages_and_title`
proves the store masks on save and the redaction survives a disk round-trip. See the linked
`HistoryTest/` run in [CHANGELOG](../CHANGELOG.md) and [SECURITY-LOG](../SECURITY-LOG.md).

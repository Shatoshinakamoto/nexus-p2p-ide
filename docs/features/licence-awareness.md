# Licence awareness: refusals and model-licence receipts (I8b, HX-9)

* **Status:** built 2026-12-08 (owner goal G-25). Done: licence refusals as actionable messages in the app and the
  VS Code extension; the served model's licence shown after a plain chat answer in the app; the linked project's
  accepted licence set (**Missions → Allowed model licences**, from P2P-AI `GET /v1/projects/{id}/licence`, 58df9f76).
  Receipts also show after agent (tools) turns and in the VS Code extension's chat view (2026-12-08): a tools turn
  makes several model calls, so it lists every distinct licence its steps were served under (at most 8). Local
  workspace project detection (ADR-056 P3, 2026-12-24): **Missions -> Allowed model licences -> Detect folder**
  inspects `LICENSE*`/`LICENCE*`/`COPYING*`, `package.json`, `Cargo.toml` and `pyproject.toml` through the
  handle-confined `Workspace` (max 256 KiB per file, fail closed on ambiguity or conflict) and optionally sends
  **only the canonical SPDX id** via `X-P2P-Project-License` (off by default; zero file contents or paths leave).
* **Code:** `core/src/licence.rs`, `core/src/client.rs` (`check_chat_status`, `StreamEnd.licence`, `with_project_license`),
  `vscode-extension/src/gateway/licence.ts` + `client.ts`, `app/src/components/ChatView.tsx` (footer label),
  `app/src/components/ProjectLicencePanel.tsx` (`workspaceDetectLicence`), `core/src/agent.rs` +
  `vscode-extension/src/agent/tools.ts` (`TurnEnd.licences`), `vscode-extension/media/chat.js`.
  Shared cases: `core/tests/vectors/licence.json` (run by both clients).

## 1. Overview
The P2P-AI gateway checks each model's licence against the project's accepted licences (P2P-AI
`docs/features/licence-routing.md`). Before this change the IDE showed a refused request as "the gateway refused the
key" (403) or "HTTP 503". Now each licence refusal has its own sentence that says what to do, and a served answer shows
the model's licence and obligations as the gateway reported them.

## 2. How it works
| Gateway answer | IDE shows |
|---|---|
| 403 `licence_conflict` | the model's licence does not allow serving on a shared network; pick another model or use your own gateway |
| 503 `licence_denied` | no model fits the accepted licences for this use; widen the set or pick another model |
| 503 `licence_unknown` | only unknown-licence models; allow unknown for this request or pick a known one |
| 503 `licence_unsatisfied` | no model satisfies the requirements; check accepted and required licences |
| 503 `licence_pool_denied` | a dataset or component the model needs is not licensed for this use |
| 503 `no_licence_compatible` | no model in this lane is compatible; pick another gateway or widen the set |
| 503 `licence_unresolved` | the gateway could not read the project's licence settings and refuses until fixed (fail closed) |
| 200 with `X-P2P-Model-License` (+ `X-P2P-License-Obligations`) | "model licence Apache-2.0 · attribution" in the chat footer |
Any other 403 is still a key problem, any other 503 is still "HTTP 503".

### Allowed model licences (project view)

With a folder linked to a gateway project, **Missions → Allowed model licences → Show** reads
`GET /v1/projects/{id}/licence` (`core/src/licence.rs` `project_view` / `fetch_project`, Tauri `project_licence`,
`ProjectLicencePanel.tsx`) and shows the accepted licences (with SPDX id and flags from the gateway's registry),
required licences, required properties ("Must allow"), uses, whether redistribution is needed, and whether unknown
licences are allowed. `active: false` is shown as "no licence settings; built-in rules still apply". It is read-only:
the gateway enforces, and the project's flow file is where the set changes. Gateway API errors (`gwapi.rs
answer_error`) now also map licence codes, so a 503 `licence_unresolved` from this view reads as a sentence.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| Gateway text injected into the UI or logs | only the error **code** is matched; message text is never shown | CWE-209, CWE-117, CWE-79 |
| Licence hint used to mask an auth failure (or the reverse) | `licence_conflict` counts only at 403; other licence codes only at 503 | CWE-345 |
| Many receipts in one tools turn | distinct receipts only, at most 8 per turn (`MAX_TURN_LICENCES`) | CWE-400 |
| Markup in a receipt label (extension view) | label set with `textContent`, never HTML; values already allow-listed | CWE-79 |
| Header injection through receipts | SPDX characters only, ≤128 bytes; obligations `[a-z0-9-]` ≤40, ≤16 entries | CWE-20, CWE-113 |
| Memory exhaustion | refusal bodies read up to 4 KiB | CWE-400 |
| False legal assurance | the licence is shown as reported; the tooltip asks the person to check obligations | — |
| Another key reads a project's set | the gateway answers 404 to keys without a project role (checked live); the IDE only asks for the folder's linked project, id pattern-checked before the URL | CWE-639, OWASP API1, CWE-74 |
| Hostile project-view answer | only lower-case registry tokens (≤64 chars) and SPDX text kept; lists capped at 64; `object` must be `project.licence` | CWE-20, CWE-400, CWE-79 |
| The view used to change policy | GET only; no controls in the panel; the gateway answers 405 to other methods (checked live) | NIST AC-6, CM-7 |

## 4. How to use it
Nothing to set. Chat with a gateway that has licence routing on; a refusal appears as the chat's error line, a served
answer shows its licence in the footer next to the routing label (app) or under the messages (extension). After a
tools turn served by more than one model licence, the label reads, for example,
`model licences Apache-2.0 · attribution; MIT`.

## 5. Dependencies
None new. Gateway contract checked 2026-12-08 against P2P-AI 13015894 (`internal/gateway/server.go` `licenceErrorCode`,
`internal/gateway/licence_facts.go`).

## 6. Limitations
Receipts show the licence of the model the gateway says served each step; the IDE cannot check that claim. The
extension keeps one label for the last turn (a new chat clears it on the next answer). The project view
needs P2P-AI 58df9f76 or newer (older gateways: "does not show project licences yet") and a linked project. Only the
inactive case was exercised against a live gateway; the active case is covered by unit tests. If the gateway changes
its codes, unknown codes fall back to the old status text.

## 7. Troubleshooting
"HTTP 503" with no licence sentence: the refusal was not a licence one (for example no capacity). No receipt shown: the
gateway has `GATEWAY_LICENCE_RECEIPTS` off or the model's licence is unknown.

## 8. Test evidence
See the changelog entries of 2026-12-08 (licence) for the HistoryTest runs. Project view:
[`2026-12-08_082118Z_licence_cb21eb9`](../../HistoryTest/runs/2026-12-08_082118Z_licence_cb21eb9/RUN.md) (core 191 passed),
[`2026-12-08_082130Z_licence-gateway_cb21eb9`](../../HistoryTest/runs/2026-12-08_082130Z_licence-gateway_cb21eb9/RUN.md) (real gateway 4/4),
[`2026-12-08_082129Z_vscode-extension_cb21eb9`](../../HistoryTest/runs/2026-12-08_082129Z_vscode-extension_cb21eb9/RUN.md) (60 passed),
[`2026-12-08_082136Z_ui-smoke_cb21eb9`](../../HistoryTest/runs/2026-12-08_082136Z_ui-smoke_cb21eb9/RUN.md) (157 passed).
Agent-turn and extension receipts:
[`2026-12-08_092309Z_core_cded9fb`](../../HistoryTest/runs/2026-12-08_092309Z_core_cded9fb/RUN.md) (core 195 passed),
[`2026-12-08_092423Z_ui-smoke_cded9fb`](../../HistoryTest/runs/2026-12-08_092423Z_ui-smoke_cded9fb/RUN.md) (159 passed; the run before it failed on a stale build, see its note),
[`2026-12-08_092614Z_vscode-extension_f9e9394`](../../HistoryTest/runs/2026-12-08_092614Z_vscode-extension_f9e9394/RUN.md) (63 passed),
[`2026-12-08_092615Z_vscode-extension-view_f9e9394`](../../HistoryTest/runs/2026-12-08_092615Z_vscode-extension-view_f9e9394/RUN.md) (view smoke pass).

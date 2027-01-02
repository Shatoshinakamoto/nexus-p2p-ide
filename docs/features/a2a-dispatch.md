# A2A dispatch from the Agent workspace (plan A2A-3)

* **Status:** built 2026-12-21. **Off by default** twice over: the Agent workspace itself is opt-in, and every network
  call needs `NEXUS_A2A_CLIENT=1` in the IDE's environment **and** NEXUS Offline Mode off (an unreachable NEXUS
  runtime counts as on). Owner decision "Full core opt in" (Pheonix, 2026-12-21): A2A is a first-class option, NEXUS's
  own protocols stay the default. Design record: nexus-p2p-network `docs/features/a2a-protocol-support.md` (A2A-0);
  server side: nexus-p2p-network `docs/features/a2a-server.md` (A2A-1); terminal client: nexus-engine `nexus a2a`
  (A2A-2). **Adopt from directory** (A2A-4a, IDE side) built 2026-12-22: add members of a NEXUS hub's signed
  agent directory (nexus-p2p-network `GATEWAY_A2A_DIRECTORY`) without typing their keys.
* **Code:** `core/src/a2a.rs` (checks, signatures, JSON-RPC client), `app/src-tauri/src/a2a.rs` (commands, board
  notes, audit), `app/src/components/A2APanel.tsx` (the "Outside agents (A2A)" section of the Agent workspace),
  `app/src/ipc.ts`. Remove `pub mod a2a;` in `core/src/lib.rs`, `mod a2a;` and the nine `a2a::` handler lines in
  `app/src-tauri/src/main.rs`, and the `<A2APanel …/>` line to remove the feature.

## 1. Overview
[A2A (Agent2Agent) 1.0](https://a2a-protocol.org/) is the Linux Foundation protocol agents use to hand tasks to each
other. This feature lets the person hand **one Agent workspace item** (its title and body) to an outside agent they
trust: another vendor's A2A agent, or a NEXUS P2P gateway with `GATEWAY_A2A=true`. The remote task's progress comes
back as a board note, and when the remote agent wants to write something it asks, and only the person can answer.

## 2. How it works
```mermaid
sequenceDiagram
  participant P as Person (Agent workspace)
  participant S as Tauri shell (a2a.rs)
  participant R as NEXUS runtime (127.0.0.1)
  participant A as A2A agent
  P->>S: a2a_dispatch(agent, item)
  S->>S: NEXUS_A2A_CLIENT=1 ?
  S->>R: GET /v1/nexus/offline
  R-->>S: offline_mode=false
  S->>A: GET agent card
  A-->>S: card + JWS signature
  S->>S: verify with pinned key, JSON-RPC URL on card host
  S->>A: SendMessage (A2A-Version 1.0, Bearer from env)
  A-->>S: task (INPUT_REQUIRED + write question)
  S->>S: noteAdd as Actor::Model (cleaned text)
  S-->>P: task view (labelled untrusted)
  P->>S: a2a_decide(approve, approvalId, argumentsSha256)
  S->>A: SendMessage {decision, approvalId, argumentsSha256} on the same task
```
* **Allow-list** `<app data>/a2a/agents.json` (`{"version":1,"agents":[{name, card_url, key, token_env}]}`), the same
  format as NEXUS's `nexus a2a`. `a2a_add` fetches the card and checks its signature with the typed key **before**
  saving it.
* **Every call** re-fetches and re-verifies the card (JWS `alg: EdDSA` over `protected + "." + b64url(RFC 8785 form of
  the card without "signatures")`), then posts to the card's A2A 1.0 JSON-RPC interface, which must be on the card's own
  scheme, host and port.
* **Notes:** each answer becomes a note titled `A2A <agent>: <state>` written by the model actor; its body is the
  cleaned text with `[untrusted remote agent …]` labels.
* **Write questions:** a NEXUS gateway asks with `TASK_STATE_INPUT_REQUIRED` and a data part
  `{approvalId, tool, access, arguments, argumentsSha256, expiresAt}`. **Approve this write** / **Reject** send
  `{decision, approvalId, argumentsSha256}` exactly as shown.

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| A2A used without the person knowing, or while offline | off unless `NEXUS_A2A_CLIENT=1` **and** the local runtime answers `offline_mode: false`; anything else (no runtime, bad JSON, non-loopback runtime address) refuses | NIST CM-7, SC-7, CWE-1188, CISA Secure by Design |
| A fake or swapped agent card | allow-list only; card must carry an EdDSA JWS that verifies with the **pinned** Ed25519 key over its RFC 8785 form; checked on add and on every call; no `alg: none`, no key learned from the card | CWE-345, CWE-347, NIST SC-8, SC-13 |
| A card that sends the token elsewhere | JSON-RPC URL must be on the card's own scheme/host/port; no redirects followed | CWE-918, CWE-601, CWE-522 |
| Plain-text traffic | https only; http only to 127.0.0.1/localhost/::1 (no proxy for those); certificate checks stay on | CWE-319, CWE-295 |
| Credentials in addresses | user info, fragments, spaces and control characters refused | CWE-598, CWE-20 |
| Token theft or leakage | tokens only from `NEXUS_A2A_TOKEN_*` variables at call time (fixed prefix, so an entry cannot name another secret); never stored, returned, logged or typed in the view | CWE-522, CWE-532, CWE-798 |
| Prompt injection from the remote agent | remote text cleaned of control, zero-width and bidi characters, capped, labelled untrusted, rendered as text only; it only ever becomes a model-actor note, which cannot approve, record or finish work (ade.rs rules) | OWASP LLM01, CWE-74, CWE-79, CWE-150, NIST AC-6 |
| A remote write approved by a confused click | approval is a person click on the question as shown; the request quotes the approval id and arguments SHA-256, and the gateway refuses a mismatch or expired approval | CWE-345 |
| A password or key leaves with a task, or comes back and is saved | a task whose title or text looks like it holds a password or key ([the exact rules](transcript-secret-redactor.md#2-how-it-works)) is refused before anything is sent; the same shapes in an answer are masked in the note ([transcript-secret-redactor.md](transcript-secret-redactor.md)) | CWE-201, CWE-312, CWE-532 |
| Oversized or slow answers | 4 MiB answer cap read with a hard limit, 20 s connect / 90 s total timeouts; 64 KiB task cap; 64 agents | CWE-400, CWE-770 |
| Tampered allow-list | read with a size cap, links refused, any bad entry refuses the whole file; written atomically, owner-only | CWE-20, CWE-59, CWE-732 |
| A hub vouching for a fake member, or an old member list replayed | the directory must verify with the hub's **pinned** key, carry version 1, not be expired, claim at most 2 h of validity and an issue time at most 5 min ahead; any bad entry (id outside `A-Za-z0-9._-`, bad address, bad key) refuses the whole list; adopting re-reads and re-verifies the list in the shell (the view sends only hub name, member id and the new name) and saves the member only after its own card verifies with the listed key | CWE-294, CWE-345, CWE-347, CWE-613, CWE-20 |
| Log injection or leakage | audit lines carry fixed words only (`a2a_dispatch task`, `a2a_decide approve`…), never names, ids or text | NIST AU-3, CWE-117, CWE-532 |
Formal compliance with any framework needs an assessment; these are the controls this code applies.

## 4. How to use it
1. Start the IDE with `NEXUS_A2A_CLIENT=1` (and, for agents that need one, `NEXUS_A2A_TOKEN_<NAME>=<token>`) and make
   sure NEXUS Offline Mode is off (NEXUS Runtime at `http://127.0.0.1:11436` unless discovery finds another).
2. Open a folder, turn on **Agent workspace (opt-in)**, scroll to **Outside agents (A2A)**.
3. Fill **name** (a-z, 0-9, `-`), the **Agent Card address**
   (for a NEXUS gateway: `https://<gateway>/.well-known/agent-card.json`), the **card key** (64 hex digits; a NEXUS gateway
   logs it at start-up as `card_public_key_hex=…`, see nexus-p2p-network `docs/features/a2a-server.md`)
   and optionally the **token variable**. Click **Check card and add agent**; it is saved only if the signature verifies.
4. Pick the agent and an open item, click **Send**. The answer shows in the panel and lands in **Notes**.
5. **Adopt from a NEXUS hub's directory** (optional): pick an allow-listed NEXUS hub, click **Show members**, choose a
   member, type the name to add it as (and optionally a token variable), click **Check card and add**. The hub must
   run with `GATEWAY_A2A_DIRECTORY=true`. Compare the shown key start with what the member's owner tells you if you
   do not fully trust the hub: the hub decides who is listed.
6. If the agent asks to run a write, read the tool and arguments, then **Approve this write** or **Reject**.
   **Refresh** asks for the task's current state.

Tauri commands: `a2a_status()`, `a2a_agents()`, `a2a_add(name, cardUrl, key, tokenEnv?)`, `a2a_remove(name)`,
`a2a_directory(hub)`, `a2a_adopt(hub, memberId, name, tokenEnv?)`, `a2a_dispatch(agent, itemId)`, `a2a_task(agent, taskId)`, `a2a_decide(agent, taskId, approvalId, argumentsSha256,
approve)`. `a2a_agents`, `a2a_remove` and `a2a_status` work with A2A off so the person can review and prune the list.

Environment variables read: `NEXUS_A2A_CLIENT` (`1` turns it on), `NEXUS_A2A_TOKEN_*` (bearer tokens),
plus NEXUS endpoint discovery (`core/src/nexus.rs`).

## 5. Dependencies
No new dependency: ureq 3.5.2 (rustls), ed25519-dalek 3.0.0, base64 0.22.1, serde_json, getrandom 0.2.17 were already
locked; URLs are parsed with ureq's re-exported `http::Uri`. CVE check 2026-12-21: `cargo audit` 0.22.1 on
`core/Cargo.lock` and `app/src-tauri/Cargo.lock` and the npm audit gate (see Test evidence); no lockfile changed.

## 6. Limitations and known risks
* JSON-RPC binding only, A2A 1.0 only (decisions D3/D4); no streaming (`SendStreamingMessage`) or push notifications
  yet (push waits for A2A-4 behind the SSRF guard). The panel polls only when the person clicks **Refresh**.
* One task is shown at a time; earlier tasks stay as notes.
* Adopting from a directory moves trust to the hub: a hub you pinned can list any member it likes. The member's own
  card must still verify with the listed key, and the person picks each member by hand; nothing is added on its own.
  A member's key change needs a fresh adopt (remove, then adopt again).
* Trust in an agent is only as good as the key the person pins; get it from the agent's owner out of band.
* The remote agent's own behaviour after approval is outside the IDE's control; NEXUS gateways bind the approval to the
  arguments' SHA-256 and an expiry.

## 7. Troubleshooting
| Message | Cause / fix |
|---|---|
| `A2A is off; set NEXUS_A2A_CLIENT=1 to turn it on` | start the IDE with the variable set |
| `Offline Mode is on, or the NEXUS runtime cannot be asked; A2A stays off` | start NEXUS Runtime and turn Offline Mode off |
| `the Agent Card is not signed with the pinned key` | wrong key typed, or the card changed; ask the owner for the current key |
| `the card's JSON-RPC address is not on the card's own host` | the agent publishes its RPC elsewhere; refused on purpose |
| `set NEXUS_A2A_TOKEN_X to the agent's token` | the named variable is missing from the IDE's environment |
| `the hub's directory answered HTTP 404 (is GATEWAY_A2A_DIRECTORY on?)` | the hub does not publish a directory; ask its owner |
| `the directory is expired or not yet valid (check this computer's clock)` | this computer's clock is off, or the hub serves an old list |
| `that member is not in the hub's directory` | the list changed between **Show members** and **Check card and add**; show it again |
| `the agent refused (-32001): …` | A2A error from the agent (e.g. task not found) |

## 8. Test evidence
* [full CI replay for A2A-4a](../../HistoryTest/runs/2026-12-22_040852Z_ide-ci_a18e3f7/RUN.md) (2026-12-22): core fmt, clippy `-D warnings`,
  `cargo test` (lib 447 passed; `tests/a2a.rs` 6 passed incl. `hub_directory_is_verified_before_adoption` against a
  local signed hub); Tauri fmt + clippy; npm test, build, UI smoke 174/174 (incl. 2 A2A-4a checks); npm audit gate;
  `cargo audit` 0 vulnerabilities on both lockfiles.
* [core job replay](../../HistoryTest/runs/2026-12-21_041833Z_ide-core_ec45035/RUN.md): fmt, clippy `-D warnings`, full
  `cargo test` (lib 421 passed; `tests/a2a.rs` 5 passed incl. a card signed by the Go gateway).
* [shell job replay](../../HistoryTest/runs/2026-12-21_041854Z_ide-shell_ec45035/RUN.md): Tauri fmt + clippy clean.
* [webview job replay](../../HistoryTest/runs/2026-12-21_041855Z_ide-webview_ec45035/RUN.md): npm test 19/19, build,
  ui-smoke 172/172 incl. 4 A2A checks.
* Supply-chain job replay: see the changelog entry of 2026-12-21.

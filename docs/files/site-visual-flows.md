# Flow files of the Visuals page

What they are: one JSON file per panel of the Visuals page, in `site/tools/flows/<id>.json`. `site/tools/build.mjs`
reads them to write `site/visuals/index.html`; `site/tools/check.mjs` and `site/tools/check-flows.mjs` check them.
The folder `site/tools` is not uploaded to the public site (`site/.vercelignore`). JSON has no comments, so this page
is the documentation of the format. Feature page: [features/site-visual-flows.md](../features/site-visual-flows.md).

## Format

| Key | Type | Allowed values | Required | Meaning |
|---|---|---|---|---|
| `id` | text | lower-case letters, digits, dashes, 2 to 60 characters; equal to the file name | yes | Address of the panel (`#flow-<id>`). |
| `order` | whole number | 1 to 9999, unique | yes | Position on the page. |
| `title` | text | up to 70 characters | yes | Heading of the panel. |
| `summary` | text | up to 320 characters | yes | One or two sentences under the heading. |
| `cat` | text | `editor`, `security`, `sandbox`, `gateway`, `extensions` | yes | Group used by the filter buttons. |
| `status` | text | `on`, `opt-in`, `experimental`, `planned` | yes | Whether the feature is switched on. Shown as "On by default", "Off until you switch it on", "Experimental", "Partly built". |
| `statusNote` | text | up to 240 characters | yes | How to switch it on, or what is missing. |
| `zones` | list of 3 texts | up to 28 characters each | yes | Labels of the three boundary boxes: step 1, steps 2 and 3, step 4. |
| `stages` | list of 4 objects | see below | yes | The four steps. |
| `stages[].node` | text | up to 20 characters | yes | Label of the box in the diagram. |
| `stages[].title` | text | up to 60 characters | yes | Title of the step. |
| `stages[].body` | text | up to 360 characters | yes | What the code does in this step. |
| `stages[].kind` | text | `input`, `check`, `refuse`, `ask`, `store`, `run`, `send`, `show` | yes | What the step does. Shown as a short label. |
| `stages[].path` | text | a relative path to a source file of this repository; not under `site/`, `docs/` or `HistoryTest/`; not a `.md` file | yes | The file that holds the code of the step. |
| `stages[].symbols` | list of 1 to 4 names | names found in that file as whole words | yes | Functions, types, constants or keys that do the work. |

No other key is allowed. Text may not hold a line break or control character, and may not use words that claim a
measurement, a certification or a guarantee. Two steps of one flow may not cite the same file with the same names.

Security impact: these files are the only source of the page text, so a wrong entry puts a wrong statement about a
security feature on a public page. The checks above stop a statement about code that does not exist; a reviewer
has to confirm that the sentence matches the code.

## Example

```json
{
  "id": "workspace-search-confinement",
  "order": 6,
  "title": "Search stays inside the open folder",
  "summary": "A workspace search reads only regular files inside the folder you opened.",
  "cat": "editor",
  "status": "on",
  "statusNote": "Search is part of the editor and needs no switch.",
  "zones": ["App window", "Rust core", "Back in the app"],
  "stages": [
    { "node": "Query check", "title": "The core checks the query", "body": "An empty query is refused.",
      "kind": "refuse", "path": "core/src/workspace.rs", "symbols": ["search", "MAX_QUERY_BYTES"] }
  ]
}
```

(The example shows one step; a real file has four.)

## Every entry

| Flow | Title | Status | Source files cited | Why it is there, who asked | Added |
|---|---|---|---|---|---|
| `agent` | From your request to a changed file | on | `app/src-tauri/src/agent.rs`, `app/src/components/ChatView.tsx`, `core/src/agent.rs`, `core/src/agent_turn.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `ecosystem` | From your prompt to a gateway or local engine, and back | opt-in | `app/src-tauri/src/agent.rs`, `app/src-tauri/src/net.rs`, `app/src/components/ChatView.tsx`, `app/src/ipc.ts` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `extensions` | Installing an extension, from search to use | on | `app/src/components/ExtensionsView.tsx`, `app/src/extensions.ts`, `core/src/extensions.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `profiles` | Bring a saved setup to this computer | on | `app/src/components/SettingsMove.tsx`, `core/src/settings_io.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `monaco-tabs-dirty-state` | A save first checks that the file did not change on disk | on | `app/src/components/Editor.tsx`, `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `workspace-search-confinement` | Search stays inside the open folder | on | `app/src/components/SearchView.tsx`, `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `diff-before-write-queue` | The assistant proposes edits, you accept or reject them | on | `app/src-tauri/src/agent.rs`, `app/src/components/DiffReview.tsx`, `core/src/agent.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `per-run-approval-card` | The assistant asks before each run | opt-in | `app/src-tauri/src/agent.rs`, `app/src-tauri/src/run.rs`, `app/src/components/ChatView.tsx`, `core/src/runner.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `missions-autopilot-dag` | Missions: the gateway works on a goal, you review the result | experimental | `app/src-tauri/src/missions.rs`, `app/src/components/MissionsView.tsx`, `core/src/long_run.rs`, `core/src/projects.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `os-keychain-seal` | Gateway keys are kept in the system keychain | on | `app/src-tauri/src/net.rs`, `app/src/components/NetworkView.tsx`, `core/src/client.rs`, `core/src/gateways.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `signed-gateway-directory` | Public gateway entries are signature-checked before you see them | opt-in | `app/src/components/PublicGateways.tsx`, `core/src/discovery.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `openvsx-zero-telemetry` | Extensions are looked up only at Open VSX | on | `app/src/components/ExtensionsView.tsx`, `core/src/ext_detail.rs`, `core/src/extensions.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `extension-sha256-verify` | An extension is checked before it is unpacked | on | `core/src/extensions.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `node-ext-host-isolation` | Node extensions run in a separate process | opt-in | `app/src/components/NodeHostPanel.tsx`, `app/src/nodeHost.ts`, `core/src/node_host.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `git-local-hunk-stage` | Stage and commit whole files with your own Git | on | `app/src/components/SourceControlView.tsx`, `core/src/scm.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `docker-zero-egress-runner` | Test runs in a Docker or Podman container without network | opt-in | `app/src/components/RunView.tsx`, `core/src/container.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `windows-job-object-runner` | Windows sandbox for test runs on your computer | opt-in | `core/src/localbox.rs`, `core/src/localbox_win.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `gateway-remote-runner` | Test runs on a computer behind your gateway | opt-in | `core/src/projects.rs`, `core/src/runner.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `hx12-engine-routing` | Ask a gateway for a certain engine | opt-in | `app/src/components/ChatView.tsx`, `app/src/components/RoutingPanel.tsx`, `core/src/client.rs`, `core/src/routing.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `hx16-nxe-share-codes` | Move your IDE settings with a short share code | opt-in | `app/src-tauri/src/settings_io.rs`, `core/src/client.rs`, `core/src/settings_io.rs`, `core/src/settings_share.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `hx17-mcp-nx-tool-gate` | Read-only NEXUS tools, allowed one call at a time | opt-in | `app/src-tauri/src/agent.rs`, `app/src/components/ChatView.tsx`, `core/src/mcp_tools.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `g20-ade-board-sync` | Agent task board for one folder, with a text export | opt-in | `app/src-tauri/src/ade.rs`, `app/src/components/AgentWorkspaceView.tsx`, `core/src/ade.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `i8a-vscode-companion` | The chat as an extension for VS Code and VSCodium | opt-in | `vscode-extension/src/agent/tools.ts`, `vscode-extension/src/gateway/client.ts`, `vscode-extension/src/gateways.ts`, `vscode-extension/src/review.ts` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `i9-distro-profile-branding` | A build can bring its own name, links and gateway list | opt-in | `app/src-tauri/profile/profile.json`, `app/src-tauri/src/settings_io.rs`, `app/src/components/SettingsMove.tsx`, `core/src/profile.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `strict-webview-csp` | Rules for what the app window may load | on | `app/src-tauri/src/net.rs`, `app/src-tauri/tauri.conf.json`, `app/vite.config.ts` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `symlink-escape-blocker` | File access stays inside the open folder | on | `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `oversized-file-guard` | Files over 5 MiB are not opened in the editor | on | `app/src/components/Editor.tsx`, `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `secret-scrub-transcript` | Known key formats are masked in saved chats | on | `app/src/components/ChatView.tsx`, `core/src/chats.rs`, `core/src/secret_redactor.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `audit-hash-chain` | A linked activity log | on | `app/src-tauri/src/records.rs`, `core/src/audit_chain.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). Changed on 2026-12-26, when the app began to use it. | 2026-12-22 |
| `cargo-test-parser` | How Rust test results are read | on | `app/src/lib/testRail.ts`, `core/src/test_rail.rs`, `core/src/testparse.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `pytest-jest-parser` | How pytest and npm test results are read | on | `core/src/runner.rs`, `core/src/test_rail.rs`, `core/src/testparse.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `cow-workspace-draft` | Edits to many files wait in one draft | on | `core/src/agent.rs`, `core/src/agent_turn.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `stale-disk-conflict-merge` | An accepted edit is refused if the file changed meanwhile | on | `app/src/components/ChatView.tsx`, `core/src/agent.rs`, `core/src/agent_turn.rs`, `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `multi-cursor-lsp-sync` | Several cursors, and error marks from extensions | opt-in | `app/src/components/Editor.tsx`, `app/src/components/NodeHostPanel.tsx`, `core/src/node_host.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `fit-card-model-picker` | Does the model fit in this computer's memory? | opt-in | `app/src/components/ChatView.tsx`, `app/src/components/ContextRing.tsx`, `core/src/client.rs`, `core/src/context.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `licence-policy-badge` | Model licence shown, licence refusals explained | on | `app/src/components/ChatView.tsx`, `app/src/components/ProjectLicencePanel.tsx`, `core/src/licence.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `sse-stream-cancel` | Stop ends an answer that is still coming in | on | `app/src-tauri/src/net.rs`, `app/src/components/ChatView.tsx`, `core/src/client.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `context-token-budget` | Size limits on what the assistant sends to the model | on | `app/src/components/ChatView.tsx`, `core/src/agent.rs`, `core/src/client.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `symbol-outline-slicer` | A code outline below the file tree | on | `app/src/components/OutlinePanel.tsx`, `core/src/symbol_outline.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). Changed on 2026-12-26, when the app began to use it. | 2026-12-22 |
| `blind-vault-env-inject` | Saved keys are not passed to programs you run | on | `core/src/container.rs`, `core/src/localbox.rs`, `core/src/runner.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `loopback-cors-guard` | NEXUS Engine entries point only at this computer | on | `app/src/components/NexusConnect.tsx`, `core/src/gateways.rs`, `core/src/nexus.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `tls-pin-verifier` | Pin the certificate authority a gateway must use | opt-in | `app/src/components/NetworkView.tsx`, `core/src/client.rs`, `core/src/gateways.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `proxy-ssrf-cidr-block` | Web extension requests stay on public addresses | opt-in | `app/src/extNet.ts`, `core/src/discovery.rs`, `core/src/ext_net.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `prompt-injection-fence` | The model is told that file text is data, not orders | on | `app/src-tauri/src/agent.rs`, `core/src/agent.rs`, `core/src/folder_explain.rs`, `core/src/review_notes.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `terminal-pty-caps` | Long program output is cut to a fixed size | on | `app/src/components/RunView.tsx`, `core/src/localbox.rs`, `core/src/runner.rs`, `core/src/test_rail.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `tauri-ipc-allowlist` | The window can call only listed Rust commands | on | `app/src-tauri/capabilities/default.json`, `app/src-tauri/src/main.rs`, `app/src/ipc.ts`, `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `installer-sha256-manifest` | Release files get checksums and, if set up, a signed record | planned | `.github/workflows/release.yml`, `core/src/sbom_cli.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `offline-first-airgap` | Offline Mode keeps tasks away from outside agents | planned | `app/src-tauri/src/a2a.rs`, `app/src/components/A2APanel.tsx`, `core/src/a2a.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `mission-budget-limiter` | A step limit and a task budget for Agent chat | opt-in | `app/src/components/BudgetBar.tsx`, `core/src/agent.rs`, `core/src/agent_turn.rs`, `core/src/budgets.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `rollback-snapshot-stack` | Undo the file changes of a mission | on | `app/src-tauri/src/checkpoints.rs`, `core/src/mission_snapshot.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). Changed on 2026-12-26, when the app began to use it. | 2026-12-22 |
| `history-test-archiver` | How the project keeps a record of its own test runs | opt-in | `scripts/history_test.py` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `theme-dark-light-sync` | The editor remembers your colour theme | on | `app/src/components/ExtensionsView.tsx`, `app/src/lib/theme.ts`, `app/src/main.tsx`, `app/src/monaco.ts` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `multi-window-workspace-lock` | A claim on a folder for one IDE window | on | `app/src-tauri/src/lease.rs`, `core/src/workspace_lock.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). Changed on 2026-12-26, when the app began to use it. | 2026-12-22 |
| `wasm-plugin-sandbox` | Web extensions ask before they go online | on | `app/src/extNet.ts`, `app/src/extNetShim.ts`, `app/src/extensions.ts`, `core/src/ext_net.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `served-engine-attribution` | The chat shows which kind of engine answered | on | `app/src/components/ChatView.tsx`, `core/src/agent.rs`, `core/src/client.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |
| `zero-trust-startup-check` | A start-up file check that the app does not run yet | planned | `app/src-tauri/src/main.rs`, `core/src/startup_integrity.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |

## Older illustrations

No older illustration is left. `site/tools/flows-legacy.json` is gone and the checker runs in strict mode.

## Changing entries

Add, change or remove a flow in a pull request, with `node site/tools/check-flows.mjs`, the site build and
`node --test site/tools/flows.test.mjs` passing, and update the table above. The repository owner approves changes.
When code is renamed, the site check fails until the flow cites the new name: fix the flow in the same pull request
as the rename.

Risk of a wrong entry: a visual that describes a control the code does not have gives readers false confidence.
Keep each sentence to what the cited code does.

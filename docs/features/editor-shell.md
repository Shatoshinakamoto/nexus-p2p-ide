# Editor shell (phase I1)

* **Status:** built 2026-11-17. First phase of the IDE plan in the P2P-AI repository
  (`docs/restructure/agentic-ide-plan.md`, ADR-029). Requested by Pheonix, who approved the mockup on 2026-11-17.
* **Code:** `core/` (Rust core), `app/src-tauri/` (Tauri shell), `app/src/` (React webview).

## 1. Overview

The P2P-AI IDE is an end-user app for working on code with the P2P-AI network's agents. Phase I1 is the editor
itself, with no network code yet: open a folder, browse and search it, edit files in tabs with Monaco (the editor core
of VS Code) and save them. The layout copies VS Code so people feel at home, and already shows where chat, missions,
gateways and extensions will go, each marked with the phase that brings it.

What works now:

* **Open folder** through the system's folder picker.
* **Explorer** tree; folders load when expanded and stay expanded when you switch views.
* **Editor tabs**: one Monaco model per file, so each tab keeps its own undo history; an unsaved dot on the tab; a
  dirty tab needs two clicks to close.
* **Editing**: everything Monaco offers, including multi-cursor (Alt+Click, Add Cursor Below: Ctrl+Alt+Down on
  Windows, Shift+Alt+Down on Linux), column selection, find and replace, and syntax colouring for about 30
  languages (since phase I6a with VS Code's own TextMate grammars and Dark Modern theme; see
  [extensions.md](extensions.md)).
* **Save** with Ctrl+S (Cmd+S on macOS). If the file changed on disk since you opened it, the save is refused and a
  banner offers "Reload from disk" or "Keep editing".
* **Search**: plain text across the workspace, case-insensitive; click a result to open the file at that line.
* **Status bar**: cursor position, language, messages; the gateway, tools, Autopilot and Auto Improve controls are
  shown but disabled until their phases.

## 2. How it works

```mermaid
flowchart LR
  W[React webview: App, Explorer, Search, Editor] -->|invoke: 6 typed commands| S[Tauri shell main.rs]
  S -->|OS folder picker| D[tauri-plugin-dialog]
  S --> C[p2p-ide-core: Workspace]
  C -->|confined paths| F[(Workspace folder)]
```

| Command | Arguments | Returns |
|---|---|---|
| `pick_folder` | none | `{name}` or null when cancelled |
| `workspace_info` | none | `{name}` or null |
| `list_dir` | `rel` (`""` = root) | `{entries: [{name, rel, kind: file|dir|symlink, size}], truncated}` |
| `read_file` | `rel` | `{text, version}` (version = SHA-256 hex of the bytes) |
| `write_file` | `rel`, `text`, `baseVersion` (null = create) | new version |
| `search` | `query` | `{matches: [{rel, line, preview}], truncated}` |

Relative paths always use `/`. The full folder path stays in Rust; the webview only learns the folder's name.

**Window layout.** The shell fills the window and the window itself never scrolls: the title bar, the view rail, the
side bar, the editor and the status bar keep their places, and each panel scrolls by itself. Three rules in
`app/src/styles.css` and `app/src/App.tsx` keep that true for every view, old and new: the page cannot scroll
(`html, body { overflow: hidden }`), every scrolling panel holds what is positioned inside it (hidden labels for screen
readers are positioned elements and were once laid out against the page), and the side bar scrolls a view that has
no scrolling of its own. The page declares the dark colour scheme, so the parts the browser draws itself (scroll
bars, select lists, check boxes) are dark too; the scroll bar thumb uses the colour token `--color-ide-scroll`.
ui-smoke walks all views at two window heights and fails when the window can be scrolled.

## 3. How it is secure

Threat model (STRIDE, brief): the webview renders untrusted file contents (and later model output), so it is treated as
untrusted input to every command. Assets: the user's files and, later, gateway keys.

| Threat | Control | Reference |
|---|---|---|
| Path traversal out of the folder | relative paths are an allow-list of plain components: no absolute paths, `..`, `.`, empty parts, backslashes, `:`, NUL or control characters, max 1024 bytes; every open goes through a handle on the opened folder (cap-std `Dir`), which refuses any path that would leave it | CWE-22, CWE-73, ASVS V12.3.1 |
| Symlink or junction escape | files are opened beneath the folder handle, so a link that points outside is refused; listings never follow links; saves refuse to write through a link | CWE-59 |
| Folder swapped for a link mid-operation (TOCTOU) | no check-then-open on paths: the open itself is confined by the handle, and type and size come from the open file; a save writes and renames inside one parent-folder handle | CWE-367, CWE-59 |
| A page script picks another folder | the folder comes from the OS picker in Rust, never from the webview | NIST AC-6, CWE-73 |
| Too-broad scope | a drive or filesystem root cannot be opened as a workspace | NIST AC-6 |
| Lost update or half-written file | saves carry the loaded SHA-256 version and are refused on mismatch; writes go to a `create_new` temp file in the same folder, are flushed, then renamed | CWE-367, CWE-362 |
| Resource exhaustion | 5 MiB per file, 5000 entries per folder, search 200 matches / 20,000 files / 1 MiB per file / 256-byte query | CWE-400, CWE-770 |
| Saving changes who may read a file | the new file gets the Unix mode of the old one before it takes its name; until then only the owner can read it | CWE-732, CWE-281 |
| A named pipe, device or socket in the folder makes a call wait for ever | files are opened without waiting, and only regular files are read | CWE-400, CWE-834 |
| Unsaved text is lost without a question | Open folder and the Node extensions reload ask first (Save all, Discard, Go back); opening a worktree is refused until the files are saved or closed; closing the window asks in a dialog of the operating system, so a hanging page cannot keep the window open. Text typed during a save stays marked unsaved | data loss, no security control |
| ReDoS | search is a plain substring, not a regular expression | CWE-1333 |
| XSS in the webview | React and Monaco render text, never HTML; strict CSP (`script-src 'self'`, no remote sources); Monaco's vendored DOMPurify replaced by the patched 3.4.18 | CWE-79, ASVS V14.4 |
| Webview reaching OS APIs | no plugin permissions for the webview (`core:default` only); the dialog plugin is called from Rust | CWE-284, NIST AC-6 |
| Prototype pollution | not frozen: Monaco needs `Object.prototype` writable (accepted risk, SECURITY-LOG); only bundled scripts run, and the Rust commands validate every argument | CWE-1321 |
| Error details leaking | fixed short messages, no paths or OS text | CWE-209 |
| Log forging or leaking | refusals logged to stderr with a timestamp and a fixed kind, never the path | NIST AU-3, CWE-117, CWE-532 |

Closed 2026-11-17: the TOCTOU window between a path check and the open (another local program swapping a folder
for a link) is gone, because every file call opens through the folder handle. If the opened folder itself is renamed,
the IDE keeps working on it under its new name. Monaco needs `style-src 'unsafe-inline'` (accepted risk, `docs/SECURITY-LOG.md`).

## 4. How to use it

Developer build (any OS with Rust stable, Node 22 and the Tauri prerequisites; on Linux `libwebkit2gtk-4.1-dev`):

```
cd app
npm ci --ignore-scripts
npm run build              # type check + webview build into app/dist
npm run tauri dev          # window with live reload (dev server on 127.0.0.1:5174)
npm run release            # release binary in app/src-tauri/target/release (no installer)
```

In the app: **Open folder** (title bar or Explorer), click files to open them, edit, press Ctrl+S. Use the magnifier
for search.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| monaco-editor | 0.57.0 | the editor | npm audit 2026-11-17: its vendored DOMPurify 3.4.15 has advisories; replaced at build time, see SECURITY-LOG |
| dompurify | 3.5.1 | patched sanitizer used in place of Monaco's copy (raised from 3.4.18 on 2026-12-05 for GHSA-hrxw-jjj6-2g2j) | npm audit 2026-12-05: clean |
| react, react-dom | 19.3.1 | UI | npm audit 2026-11-17: clean |
| @radix-ui/react-tooltip | 1.4.1 | hover hints | clean |
| lucide-react | 1.66.0 | icons | clean |
| @tauri-apps/api, @tauri-apps/cli | 2.12.4 | IPC, build | clean |
| tailwindcss, @tailwindcss/vite | 4.3.4 | styles | clean |
| vite | 8.3.8; typescript 7.0.2 | build | clean |
| tauri | 2.12.5 | app shell | cargo audit 2026-11-17: no vulnerabilities; 2 warnings in its Linux GTK libraries (SECURITY-LOG) |
| tauri-plugin-dialog | 2.8.4 | folder picker | cargo audit 2026-11-17 |
| serde 1.0.228+, sha2 0.10.9 | | records, versions | cargo audit 2026-11-17 |
| cap-std | 4.0.3 | handle-based file access inside the open folder | OSV 2026-11-17: no advisories for it or the 17 crates it adds ([run](../../HistoryTest/runs/2026-11-17_125233Z_security-scan_6ebd731/RUN.md)) |

The same versions as the P2P-AI desktop app were chosen where both use a package.

## 6. Limitations and known risks

* No network, chat, gateways, missions or extensions yet (phases I2 to I6).
* Files over 5 MiB and non-UTF-8 files are not opened.
* On Windows a saved file takes the permissions of its folder: special rights set on the single file are lost.
* On a Mac, quitting with Cmd+Q was not tried. It may end the app without the question about unsaved text; save first.
* If the page crashes, unsaved text is lost; there is no recovery copy.
* No file create, rename or delete from the explorer yet; no file watcher (use the refresh button).
* Windows: built, tested and clicked through on a Windows 11 PC after the blank-window fix; macOS not checked yet.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| "choose an existing folder (not a whole drive)" | pick a project folder, not `C:\` or `/` |
| "that path leads outside the workspace folder" | the file is a link to somewhere outside the folder; open the real file's folder instead |
| "the file changed on disk since you opened it" | another program changed it; choose Reload from disk, or Keep editing and copy your changes |
| "the file is larger than 5 MiB" / "not UTF-8 text" | open it with another tool |
| Linux build: `webkit2gtk-4.1 not found` | install `libwebkit2gtk-4.1-dev` and `librsvg2-dev` |

## 8. Test evidence

* [Rust core: 10 tests, fmt, clippy](../../HistoryTest/runs/2026-11-17_045740Z_core_fe528ba/RUN.md)
* [Rust core after the cap-std move: 66 tests incl. folder swapped for a link, fmt, clippy](../../HistoryTest/runs/2026-11-17_125223Z_core_6ebd731/RUN.md)
* [Tauri shell: fmt, clippy, build on Linux](../../HistoryTest/runs/2026-11-17_045741Z_shell_fe528ba/RUN.md)
* [Webview: type check, 4 unit tests, build, patched DOMPurify in the bundle](../../HistoryTest/runs/2026-11-17_045746Z_webview_fe528ba/RUN.md)
* [UI smoke in headless Chromium under the shipped CSP: 16/16 (now 17 checks, see below)](../../HistoryTest/runs/2026-11-17_045806Z_ui-smoke_fe528ba/RUN.md)
* [npm audit: 0 vulnerabilities](../../HistoryTest/runs/2026-11-17_045808Z_security-scan_fe528ba/RUN.md)
* [cargo audit of both lockfiles: 0 vulnerabilities, 2 warnings in Tauri's Linux GTK stack](../../HistoryTest/runs/2026-11-17_045933Z_security-scan_fe528ba/RUN.md)
* [Windows PC: core 9 tests, webview 4 tests, build, npm audit, shell clippy, release exe](../../HistoryTest/runs/2026-11-17_051458Z_windows_ba63e5c/RUN.md)
* [Windows window blank before the fix (fail, cause found)](../../HistoryTest/runs/2026-11-17_054000Z_windows_ba63e5c/RUN.md)
* [UI smoke with the prototype freeze applied when configured: 16/16 after the fix](../../HistoryTest/runs/2026-11-17_054404Z_ui-smoke_e30cb3e/RUN.md)
* [Windows rebuild of the fix and manual click-through: 9/9](../../HistoryTest/runs/2026-11-17_054500Z_windows_e30cb3e/RUN.md)
* [Type check, unit tests, build, UI smoke 17/17 with the tab-language check](../../HistoryTest/runs/2026-11-17_055129Z_ui-smoke_e428736/RUN.md)
* [Window layout: no view lets the window scroll (13 views, two heights), dark scroll bars; ui-smoke 272 passed, 0 failed (Linux; the Windows window is PC check SHP-PC-6, recheck pending)](../../HistoryTest/runs/2026-12-22_133044Z_ide-app_8f42aef/RUN.md)

# P2P-AI IDE user guide: a screenshot tour

**Added 2026-11-17.** A picture-by-picture walk through the IDE, from opening a folder to letting an agent fix your
tests. For building and installing, see the [README](../README.md); for how each feature is protected, see the
pages in [features/](features/).

> **About these pictures.** They were taken from the real IDE interface with a small sample project ("shop-api") and a
> sample gateway (`gateway.example.org`, a made-up address). Your screens show your own files and gateways. The
> script that takes them is [described here](commands/docs-screenshots.md).

## Contents

1. [The window at a glance](#1-the-window-at-a-glance)
2. [Open a folder and edit](#2-open-a-folder-and-edit)
3. [Search](#3-search)
4. [Source control](#4-source-control)
5. [Connect to a gateway](#5-connect-to-a-gateway)
6. [Chat with the agent](#6-chat-with-the-agent)
7. [Review a proposed change](#7-review-a-proposed-change)
8. [Missions: Autopilot and Auto Improve](#8-missions-autopilot-and-auto-improve)
9. [Run and test](#9-run-and-test)
10. [Let the agent run tests, with your approval](#10-let-the-agent-run-tests-with-your-approval)
11. [How it keeps your code safe](#11-how-it-keeps-your-code-safe)

## 1. The window at a glance

If you have used VS Code, you will feel at home:

- **Activity bar** (the icons on the far left), top to bottom: Explorer, Search, Source control, Run and test, Agent
  chat, Missions, Gateways, Extensions (themes, grammars, snippets, web extensions and Node extensions from Open VSX; see
  [features/extensions.md](features/extensions.md)). Node extensions run after you trust the folder in the
  **Node extensions** panel and start the Node extension host (downloaded once, about 90 MB; optional
  Electron compatibility host in I6d on Windows x64 and Linux x64 — macOS & Linux arm64 hosts wait for a builder; see
  [features/node-extensions-design.md](features/node-extensions-design.md)).
  Four optional views (Agent workspace, Dev-Orchestrator, Routing pages, Codex sandbox) appear with the double arrow at
  the end of the bar.
- **Go to…** in the title bar, or **Ctrl+Shift+P**: type what you want to do, for example "commit", and press Enter.
- **Side panel** next to it shows the view you picked.
- **Editor** in the middle, with tabs.
- **Status bar** at the bottom: the active gateway, where tools run (Tools: Local), the latest message, the
  **Autopilot** and **Auto Improve** switches, the cursor position and the file's language.

When no file is open, the middle shows what you can do next. Without a folder, start with **Pick the project to work on**:

![The IDE with no folder open](images/welcome.png)

## 2. Open a folder and edit

1. Press **Open folder** (top right, or in the Explorer) and pick your project.
2. Click a file in the Explorer to open it in a tab. Folders open and close with a click.
3. Edit as usual: multi-cursor (Shift+Alt+Down on Linux, Ctrl+Alt+Down on Windows), find, undo. A dot on the tab
   means unsaved changes.
4. Press **Ctrl+S** to save. If someone (or another program) changed the file on disk since you opened it, the IDE
   does not overwrite it: a banner offers **Reload from disk** instead.

**Sheets and pages.** A `.nxs` file is a spreadsheet as plain text; press **Grid** above it to see and change its cells. On a
Markdown page, **Preview** shows the finished page, with numbers taken from sheets. Mistakes in sheets and JSON files get a red
line while you type; **Ctrl+.** shows a hint. See [features/sheets-and-checkers.md](features/sheets-and-checkers.md).

![Editing a file](images/editor.png)

Many fields have a small arrow: press it, or the Down key, to pick from what the IDE already knows. You can always type your
own value. More: [features/easy-use-interface.md](features/easy-use-interface.md).

**Sheets and pages.** A `.nxs` file is a spreadsheet written as text. Its calculated values stand in grey behind the cells.
Press **Grid** above the text to change cells in a table. A Markdown page can take numbers from a sheet: press **Preview** to
see the finished page.

**File checks.** Sheets and JSON files are checked while you type. A red line marks a problem; press **Ctrl+.** on it for the
hint. A file on a board card must be free of problems before the card can be done, and a larger change can be planned as a
**spec change** card. More: [sheets and checkers](features/sheets-and-checkers.md), [the board](features/ade-board.md).

## 3. Search

Click the magnifier, type a word and press **Enter**. Results are grouped by file with the line number; click one to
open the file at that line. Search is plain text (no patterns), so any word works as typed.

![Search across the folder](images/search.png)

## 4. Source control

The branch icon opens **Source control**, which uses the git already installed on your computer:

- **Changes** lists modified and new files; **+** stages one, **Stage all** stages everything.
- **Staged** lists what goes into the next commit; click a file to see its diff.
- Type a **commit message** and press **Commit**. Commits stay on your computer.
- **From the agent**: when a gateway proposes a checkpoint commit in `local` mode, review its message and diff, then press **Commit** (using your own git identity) or **Reject**.
- **History** shows the latest commits.

For safety, the IDE turns off the repository's own hooks and programs (filters, signing) when it runs git. If a
repository asks git to run such programs, the view explains that it is off for that repository.

![Source control](images/source-control.png)

## 5. Connect to a gateway

The agent's models run on a P2P-AI **gateway**. Open the **Gateways** view (the network icon):

1. **Add gateway**: give it a name, its address (`https://...`) and your key, then **Add by address**. The key goes
   into your operating system's keychain and is never shown again ("key in keychain").
2. **Check** tests the connection and lists its models (for example "12 ms, 2 models").
3. **Public gateways**: add a directory address and press **Refresh list** to see gateways that welcome new users.
   Each one is checked against its signature, and the list shows its region, models, latency, how to sign up, and
   whether it keeps prompts. **Add** saves it.
4. **TandemForge on this computer**: if you run TandemForge, it can lend the IDE its local models. In TandemForge
   open Settings, Connected apps, and press **Connect**; copy the code it shows once. Here press **Pair with
   TandemForge** and paste it. Nothing leaves your computer.
5. **NEXUS Engine on this computer**: if you run **NEXUS Proxy** (`127.0.0.1:11435`, Agent chat + Context Packer +
   Data Airlock) or **NEXUS Runtime** (`127.0.0.1:11436`, native `.nexus` chat), the **NEXUS Engine** panel detects
   them automatically (including custom ports from `~/.nexus-studio/studio-settings.json` or a manual `127.0.0.1`
   port) and connects without an API key. Note that NEXUS Runtime is chat-only; use NEXUS Proxy for Agent tools.
6. **P2P-AI accounts**: under **P2P-AI accounts**, sign in with your account service in your browser once (change any
   one-time password when asked), then press **Use account** on a gateway and enter the gateway's account id so
   short-lived 5-minute tokens are fetched automatically instead of storing a static key.
7. **Benchmark scores** (optional): choose the score files that NEXUS Engine wrote, and the model lists show how good
   each model is. You can also set a **minimum score** for chat, agent work, Autopilot and Auto Improve; a model that is
   not good enough, or that nobody measured, then gets nothing from you. See
   [features/benchmark-scores.md](features/benchmark-scores.md).

![Gateways and the public list](images/gateways.png)

## 6. Chat with the agent

Open **Agent chat** (the speech bubble). Pick a model, type your question, and press **Ctrl+Enter**.

- With **Tools** on, the assistant may look at your project: each step it takes (read a file, search) is shown as a
  small line in the chat, so you always see what it looked at.
- It never writes files itself. Any edit it suggests lands in **Changes to review** at the bottom of the panel.
- The clock button opens your **chat history**, which you can search; **+** starts a new chat.
- With benchmark files chosen (Gateways, **Benchmark scores**), a line under the model says what is known about it. A
  model below your minimum is marked in the list, and a message to it is not sent; the chat says why.
- With the **Agent workspace** on, the assistant sees the ids and titles of your cards and can propose changes to them; press
  **Apply to Agent workspace** under its answer to take them. A **Spec change** card holds a proposal, tasks and numbered
  decisions until you archive it. See [features/ade-board.md](features/ade-board.md).
- **Repository memory** (in Agent workspace) keeps Markdown notes about the repository, shared by all its worktrees. If
  you tick the box there, the assistant gets the notes that fit your message, marked as notes; it can propose a note, and
  you accept or reject it. See [features/repository-memory.md](features/repository-memory.md).
- **Rewind** on one of your prompts cuts the chat back to before it; files change only if you tick the box and type
  `rewind files`. **Fork** on an answer starts a new agent worktree with an excerpt you review first. See
  [features/rewind-and-fork.md](features/rewind-and-fork.md).
- When you open another folder (or a fork), a message you had typed but not sent is not taken along. A bar above the
  message box keeps it for you: **Put it in the message box** or **Discard**.

![Agent chat with a proposed change](images/agent-chat.png)

## 7. Review a proposed change

Click the eye icon next to a file in **Changes to review**. The left side is the file on disk, the right side the
proposed version (not written yet). Then:

- **Accept and save** writes it. An open tab of that file reloads.
- **Reject** drops it. Nothing is written.

You can also accept (tick) or reject (cross) straight from the list.

![Reviewing a change side by side](images/review-change.png)

## 8. Missions: Autopilot and Auto Improve

For a bigger goal, hand the work to the network as a **mission**. Open **Missions** (the rocket):

1. **Create project and link** makes a project on your gateway for this folder, and **Send folder to the project**
   uploads a copy. Files that may hold secrets, such as `.env`, stay on your computer.
2. Turn on the **Autopilot** switch for this project.
3. Write the **goal** (for example "add a test for the timeout setting and make every test pass"), pick a model and the
   checks that must pass (such as `pytest`), then **Start Autopilot**.
4. The mission shows its cycle, tokens, checks and tasks. When it wants to write a file, it waits: press **Review
   approval** to see exactly what it wants to write, then approve or deny. **Pause** and **Stop** are always there.
5. **Auto Improve ideas** lists suggestions (for example "Add CI") that you can accept or dismiss.
6. When work comes back, **Collect changes** and **Review changes** bring it into the same review as chat edits.

![Missions](images/missions.png)

## 9. Run and test

The flask icon opens **Run and test**. Choose **where** to run:

- **Gateway sandbox**: on a node of the linked project, with no network; changes are not kept.
- **Local sandbox** on this computer (Linux and Windows), with no network and only the copy of your folder.
- **Local container**, Docker or Podman, using pinned Red Hat UBI images (Python, Node.js, Go, Rust).

Then pick **Tests** (choose the framework, such as pytest) or **Command** (a program and its arguments, never a shell
line), and press **Run**. The result shows the exit code, tests passed and failed, the failing test names, and the
output and errors.

![Run and test](images/run-and-test.png)

## 10. Let the agent run tests, with your approval

In Agent chat, turn on **Runs** next to Tools. When the assistant wants to run something, a yellow card asks
you first and names the place of the run. Nothing happens until you press **Allow run**; **Decline** tells the assistant no.

![The run approval card](images/run-approval.png)

## 11. How it keeps your code safe

- **You approve every write and every run.** Chat edits, mission writes and test runs all wait for you.
- **Runs are sandboxed** with no network, on a copy of your folder.
- **Keys stay in your OS keychain** and never go back to the window.
- **The agent can only see the open folder**: paths outside it, and files that may hold secrets, are refused.
- **Text from models is shown as text**, never run as code, under a strict Content-Security-Policy.

Each feature page in [features/](features/) lists its threats, controls and standards. Following them does not by
itself make an installation compliant with any framework; that needs an assessment.

## Retaking the screenshots

```
cd app
npm ci --ignore-scripts && npm run build
node tests/docs-shots.mjs            # writes docs/images/*.png
```

Details: [commands/docs-screenshots.md](commands/docs-screenshots.md). Test evidence for the current pictures:
[HistoryTest run](../HistoryTest/runs/2026-12-22_174035Z_docs-shots_562eb95/RUN.md).

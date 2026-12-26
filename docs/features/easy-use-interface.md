# Easy-to-use window: start page, short bar, search and choices

Row **UIX-31** of the shared plan (nexus-engine `docs/roadmap/EASY-USE-INTERFACE-PLAN.md`). In the app since 2026-12-26.

## 1. Overview

The IDE could do a lot, and expected people to know where it is and what to type. This change makes the common path short
and keeps everything else in reach. Nothing was removed.

| Part | What it does |
|---|---|
| **Start page** | With no file open, the middle of the window asks "What do you want to do?" and offers up to six goals in plain words. Steps that need a folder are grey until one is open; a step that is done leaves the page |
| **Short view bar** | Four opt-in views (Agent workspace, Dev-Orchestrator, Routing pages, Codex sandbox) are left out of the bar while they are off. "Show all views" brings them back, and the choice is remembered |
| **Go to…** | `Ctrl+Shift+P` or the button in the title bar: type a few words and press Enter. It finds every view, also the ones the bar leaves out |
| **Choices** | Fields that only took typed text now also offer what the IDE knows: folders, models of the gateway, agents, branches, licences, likely limits, node ids, kinds of computer. Typing your own value always works |
| **Browse… and Pin this file** | A program that is pinned by path and SHA-256 can be picked in the system's file window |

## 2. How it works

```mermaid
flowchart LR
  L["src/lib/easy.ts (pure rules)"] --> P["components/pickers.tsx"]
  L --> S["StartPage.tsx"] & Q["QuickGo.tsx"] & B["view bar in App.tsx"]
  P -->|folder entries| D["list_dir (existing command)"]
  P -->|Browse…| W["pick_program: system file window"] --> C["core codexbox::pin_of"]
  C -->|path and SHA-256| P
```

- `ComboInput` is a text field with a list, built after the ARIA combobox pattern. `NumberInput` adds less and more.
  `PathCombo` lists the folder being typed. `ProgramInput` holds path, SHA-256 and the file window.
- A list shows at most `MAX_CHOICES` entries, each value once, and finds them by plain text.
- `tests/textBoxes.test.ts` fails when a new plain text box appears that is not in `tests/fixtures/text-boxes.json` with a
  reason (for example "own words", "a secret", "typed on purpose to confirm").

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Names of files, models or nodes that hold markup | Every choice is drawn as text by React; no HTML is built | CWE-79 |
| A slow or crafted search text | Plain substring search, no patterns made from input; capped lists | CWE-1333, CWE-400 |
| Pinning a planted program by one careless click | A pick fills in only the path. The SHA-256 is shown with the advice to compare it with the publisher's value, and a second click takes it. Saving is a third step | CWE-494, CWE-451 |
| A pick of a file that must not run | `pin_of` uses the same rules as the run: plain file, no link, not writable by others, not in the open folder, `.exe` on Windows | CWE-59, CWE-732, CWE-426 |
| The page asks for the digest of any file | The page sends only the word for the window's title. The path comes from the person's choice in the system's window | CWE-200, CWE-22 |
| A picked value skips a check | A choice only fills in the field. The checks in the core and on the gateway are the same as for typed text | CWE-602, CWE-20 |
| A hidden view hides that something runs | The bar always shows the open view and an Agent workspace that is on; switches and states in the status bar did not change | CWE-451 |
| A changed value in the page's storage | `p2p-ide.bar` is read against two allowed words; anything else means the short bar | CWE-20 |

## 4. How to use it

1. Start the IDE and press **Pick the project to work on**, then one of the other cards.
2. Press `Ctrl+Shift+P`, type for example `commit` or `sandbox`, and press Enter.
3. In a field with a small arrow, press the arrow or the Down key to see the choices; pick with Enter, close with Esc.
   In a field for several values, a pick replaces the word you are typing and keeps the others.
4. To pin a program: **Browse…**, compare the SHA-256 with the one from its publisher, **Pin this file**, **Save**.

## 5. Dependencies

None added. The file window is `tauri-plugin-dialog`, which the app already used for **Open folder**.

## 6. Limitations and known risks

- The SHA-256 of a picked file says which file it is, not that it is a good one. Only the comparison with the publisher's
  value does.
- The list of models needs an active gateway that answered **Check**. Without it the field takes typed text.
- `Ctrl+Shift+P` finds views and goals. It is not a list of editor commands.
- The file window itself was not clicked in a real window yet; the test replaces it. This is on the list of PC checks.

## 7. Troubleshooting

| You see | Do this |
|---|---|
| A view you used is not in the bar | Press the double arrow at the end of the bar, or find it with `Ctrl+Shift+P` |
| "choose a plain program file that only you can change, outside the open folder" | The file is a link, can be changed by others, is in the project, or is no `.exe` on Windows. Copy the real file to a folder of your own |
| No list opens | Nothing is known yet for that field, for example because no folder is open. Type the value |

## 8. Test evidence

`app/tests/easy.test.ts`, `app/tests/textBoxes.test.ts`, the "UIX-31" checks of `app/tests/ui-smoke.mjs`, and the pin test in
`core/src/codexbox.rs`. Run: [2026-12-26_143501Z_ide-app_4b98ac2](../../HistoryTest/runs/2026-12-26_143501Z_ide-app_4b98ac2/RUN.md).

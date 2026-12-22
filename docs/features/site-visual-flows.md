# Visuals page of the documentation site

## 1. Overview

The page `site/visuals/index.html` of the public documentation site walks one feature of the IDE per panel, in four
steps. Before 2026-12-22 the text of all 60 panels lived inside the page script and nothing compared it with the code:
32 file names it showed (for example `core/src/fs.rs` and `core/src/sandbox.rs`) are not in this repository, and
most panels repeated the same four generic steps. Since then a panel is a **flow file** that names, for every step,
a source file of this repository and the names in it that do the work. The site build and the site checker refuse a
flow that names a file or a name that is not there.

Today 1 flow(s) are written from the code. 59 older illustration(s) are still listed in `site/tools/flows-legacy.json`. They were written before this format, were never checked against the code, and are shown with the label "Not checked against the code". Each one is rewritten as a flow file or removed. The file is deleted when none is left.

## 2. How it works

```mermaid
flowchart LR
  A[site/tools/flows/ID.json] --> B[flows.mjs: validate]
  L[flows-legacy.json] --> B
  B --> C[build.mjs: write visuals/index.html]
  B --> D[check.mjs and check-flows.mjs: cited files and names exist]
  C --> E[ide-visuals.js: draws the diagram from the page]
```

- `site/tools/flows/<id>.json`: one flow. Format and every entry: [files/site-visual-flows.md](../files/site-visual-flows.md).
- `site/tools/flows.mjs`: the rules. `validateFlow` checks shape, vocabulary, length and wording.
  `checkFlowSources` opens each cited file and looks for each cited name as a whole word. `flowPanelHtml` and
  `flowsPageHtml` write the page markup. `pageFlows` returns the flows in page order: flow files first, then older
  illustrations that have no file.
- `site/tools/build.mjs`: stops with exit code 1 when a flow file is malformed, otherwise writes the page. Each
  panel is plain HTML: a heading, the status, and an ordered list of the four steps with a link to each source file.
  The page reads completely with JavaScript off.
- `site/assets/ide-visuals.js`: reads that list and draws the diagram (left to right on a wide screen, top to bottom
  below 640 px), the step buttons, "Play the steps", the group filter and the text filter. It holds no flow text.
- `site/tools/check.mjs`: runs `checkFlows` on every site check and confirms that the built page holds every flow.
  `FLOWS_STRICT` is `false` while older illustrations remain; set it to `true` when the last one is gone.
- `site/tools/check-flows.mjs`: the same check from the command line: [commands/site-check-flows.md](../commands/site-check-flows.md).

A step has a kind from a fixed list (`input`, `check`, `refuse`, `ask`, `store`, `run`, `send`, `show`). The kind is
shown as a short label ("Refuses", "Asks you first") in place of the old "metric" badges, which claimed counts that
nothing measured.

## 3. How it is secure

Threat model: a flow file is text that reaches a public page. A wrong or hostile file could inject markup, could make
the checker read a file outside the repository, or could describe code that does not exist.

| Threat | Control | Standard |
|---|---|---|
| Markup or script in flow text | Every value is escaped by `esc` before it enters HTML. The page script uses `textContent` and `createElement` only. The site keeps `script-src 'self'; style-src 'self'`. | CWE-79, OWASP ASVS V5.3 |
| A cited path that leaves the repository | `cleanPath` allows a plain relative path with an allow-listed file type and no `..`. `checkFlowSources` resolves the real location and refuses one outside the repository, including through a link. | CWE-22, CWE-59 |
| Malformed or oversized input | Unknown keys, wrong types, unknown vocabulary and over-long text are refused. At most 200 flow files of 16 KiB; a cited source file over 2 MiB is not read. A malformed file stops the build. | CWE-20, CWE-400, NIST SP 800-53 SI-10 |
| A page that describes code that is not there | Every step must cite an existing file and names found in it. Words that claim a measurement, a certification or a guarantee are refused, and so is the name of the private repository. | NIST SP 800-53 SA-11, NIST SSDF PW.7 |
| A link that opens another site | The only link is this repository's fixed address plus a checked path, with `rel="noopener"`. | CWE-1022 |

Passing these checks does not make the site certified against any standard. The checker proves that a cited name
exists in a cited file. It does not prove that the sentence about it is right: that is what review is for.

## 4. How to use it

Add or change a visual:

1. Copy `site/tools/flows/workspace-search-confinement.json` to `site/tools/flows/<new-id>.json` and edit it.
2. `node site/tools/check-flows.mjs --only <new-id>`
3. `node site/tools/build.mjs && node site/tools/check.mjs`
4. `node --test site/tools/flows.test.mjs`
5. Add the row to [files/site-visual-flows.md](../files/site-visual-flows.md) and open a pull request.

Remove a visual: delete its flow file (and its entry in `flows-legacy.json` if it has one), rebuild, and remove its
row from the files page.

## 5. Dependencies

Node.js built-in modules only (`node:fs`, `node:path`, `node:test`). No package was added, so there is no new
third-party version to check for CVEs. Checked 2026-12-22.

## 6. Limitations and known risks

- The checker cannot tell whether a sentence describes the code correctly. Mitigation: each flow is written from the
  source and read against it a second time before it is merged.
- A cited name is matched as a whole word anywhere in the file, including in a comment.
- A flow has exactly four steps and three boundary boxes (step 1, steps 2 and 3, step 4).
- 59 older illustration(s) are still listed in `site/tools/flows-legacy.json`. They were written before this format, were never checked against the code, and are shown with the label "Not checked against the code". Each one is rewritten as a flow file or removed. The file is deleted when none is left.
- No visual shows a measurement.

## 7. Troubleshooting

| Message | Meaning | Fix |
|---|---|---|
| `stages[N].path: X is not in the repository` | The file was renamed, removed or mistyped. | Cite the file that holds the code now. |
| `stages[N].symbols: "X" is not in FILE` | The name is not in that file as a whole word. | Use the exact name from the code. |
| `claims a measurement` / `claims a guarantee` | The wording check refused a word. | Say what the code does, without a claim about results. |
| `missing from visuals/index.html (run the site build)` | The page is older than the flow files. | `node site/tools/build.mjs` |
| The build prints `flow ID: ...` and stops | A flow file is malformed. | Fix the fields it lists. |

## 8. Test evidence

- [`HistoryTest/runs/2026-12-22_133045Z_site_92d0f97`](../../HistoryTest/runs/2026-12-22_133045Z_site_92d0f97/RUN.md)

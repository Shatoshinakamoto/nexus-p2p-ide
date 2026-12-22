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
| `workspace-search-confinement` | Search stays inside the open folder | on | `app/src/components/SearchView.tsx`, `core/src/workspace.rs` | Written from the code. Requested by the owner (review of every visual, 2026-12-22). | 2026-12-22 |

## Older illustrations

59 older illustration(s) are still listed in `site/tools/flows-legacy.json`. They were written before this format, were never checked against the code, and are shown with the label "Not checked against the code". Each one is rewritten as a flow file or removed. The file is deleted when none is left.

## Changing entries

Add, change or remove a flow in a pull request, with `node site/tools/check-flows.mjs`, the site build and
`node --test site/tools/flows.test.mjs` passing, and update the table above. The repository owner approves changes.
When code is renamed, the site check fails until the flow cites the new name: fix the flow in the same pull request
as the rename.

Risk of a wrong entry: a visual that describes a control the code does not have gives readers false confidence.
Keep each sentence to what the cited code does.

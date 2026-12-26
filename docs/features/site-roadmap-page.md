# Roadmap page of the documentation site

## 1. Overview

The page `site/roadmap/index.html` shows what is built, partly built and still open in the IDE. It is written from
the repository's own plan files each time the site is built.

Before 2026-12-22 the page was typed by hand. It showed totals of the generated idea lists ("1,652,200 goals",
"Verified & Released"). The audit note of 2026-12-19 at the top of the `UNIVERSAL-*` files says that "verified" in
them only means that the rows were counted. The page now shows the plan's own rows and says what the idea lists are,
without a total.

## 2. How it works

```mermaid
flowchart LR
  A["docs/ROADMAP.md"] --> D["roadmap.mjs"]
  B["docs/roadmap/HYBRID-IDE-ADE-PLAN.md"] --> D
  C["HistoryTest/INDEX.csv"] --> D
  D --> E["build.mjs writes roadmap/index.html"]
```

- `parseChecklist` reads the checkbox items of `docs/ROADMAP.md`, `parseTasks` the task table of the hybrid plan and
  `countRuns` the verdicts of the archived test runs.
- `plain` turns one item into one short line of plain text (at most 170 characters). `publicLine` leaves out a row
  that is about the private repository.
- `roadmapPageHtml` writes the page: open and partly done rows first, then every list, then the test runs.
- "Done" on the page means that the plan marks the row as done. The page says so. It is not a second check of the code.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Markup in a plan file reaches the page | Every value goes through `esc` or `escAttr`; the site allows no inline script | CWE-79, OWASP ASVS V5.3 |
| The page claims that nothing is open because a file moved or its format changed | A missing file or an empty list stops the build | CWE-754 (fail closed) |
| A very long or hostile line | Fixed text length, patterns without nested repeats | CWE-400, CWE-1333 |
| Internal names reach the page | `publicLine` drops the row, and `hidePrivate` in `ecosystem.mjs` runs over every page that is written | CWE-200, NIST SP 800-53 AC-22 |

## 4. How to use it

Change the plan file, then build and check:

```sh
node site/tools/build.mjs
node site/tools/check.mjs
node --test site/tools/roadmap.test.mjs
```

Do not edit `site/roadmap/index.html`: the next build replaces it.

## 5. Dependencies

Node.js standard library only. Nothing was added, so there was no package to look up.

## 6. Limitations and known risks

- The page is only as true as the plan files. A row that is marked done too early shows as done.
- Rows are shortened. The link to the plan file leads to the full text.
- The task table must keep its columns; the build stops when it finds no row.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| the build stops and names a plan file | The file is missing or its list has another form. Restore the file or adapt the matching reader in `roadmap.mjs`. |
| a row is missing on the page | It names the private repository. Reword the row in the plan if it belongs on the public page. |

## 8. Test evidence

[HistoryTest/runs/2026-12-22_141051Z_site_362212e](../../HistoryTest/runs/2026-12-22_141051Z_site_362212e/RUN.md): 36 tests passed, 0 failed; site checker, flow checker and cross-site link checker without problems.

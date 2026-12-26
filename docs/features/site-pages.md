# Pages of the documentation site

## 1. Overview

The guides, tutorials, examples, the screenshot page and the credits page of
[the public site](https://nexus-p2p-ide-docs.vercel.app/) are text files in `site/content/`. The builder
`site/tools/build.mjs` turns them into HTML. The same build puts the documents of this repository under **Reference**,
draws their diagrams and writes a search index.

Until 2026-12-22 each page was one long text inside the builder's own code. Nobody could check it against the app, and it
showed: pages named scripts that do not exist, said that the screenshots came from live runs of the finished app, and
offered an installer that was never published. The menu button did nothing on a phone, and the choice between light and
dark was forgotten on every page. The site now uses the builder of the NEXUS Engine and NEXUS Database sites, with
one extra rule: a button name on a page has to stand in the source of the app.

## 2. How it works

```mermaid
flowchart LR
  P["site/content/SECTION/ID.page"] --> L["lib/pages.mjs: header, links, button names"]
  A["app, core, vscode-extension: source"] --> G["lib/gen.mjs: constants, files, visuals"]
  G --> L
  D["README, CREDITS, docs"] --> F["lib/docs.mjs: list of public documents"]
  F --> S["lib/scrub.mjs: keys, paths, addresses"]
  S --> M["lib/md.mjs: Markdown to HTML"]
  L --> M
  M --> X["lib/mermaid.mjs: diagrams as SVG, light and dark"]
  M --> O["site/SECTION/ID.html, search index, sitemap"]
  X --> O
  O --> K["check.mjs"]
  P --> K
```

A page starts with a header between two lines of `---`:

| Header key | Required | Meaning |
|---|---|---|
| `title`, `description` | yes | The title in lists and in the browser tab; one sentence for cards and search results |
| `group` | all but index pages | One of the groups in `site/content/<section>/_section.json` |
| `order` | no | Number, sorts pages inside a group |
| `status` | guides | `tested`, `untested`, `partial` or `planned`. Shown as a badge under the title |
| `status_note` | no | What the badge leaves out, for example what was never tried on Windows |
| `flow`, `tutorial`, `ref` | no | Comma-separated visuals, tutorials and repository documents, shown as links under the title |
| `kicker`, `nav`, `keywords`, `toc`, `layout` | no | Small line above the title, short name for menus, extra search words, table of contents on or off, wide page |

Any other key stops the build. The body is Markdown with these additions:

| Written as | Gives |
|---|---|
| `:::plain`, `:::honest`, `:::secure`, `:::code`, `:::note`, `:::warn` ... `:::` | A box. Every guide needs `plain` (the subject in plain words) and `honest` (what does not work or was not tried) |
| `::::step Title` ... `::::` | One step of a tutorial with its own tick box |
| `[[Accept and save]]` | The name of a button, view or field. The text must stand in the source of the app |
| `[text](repo:core/src/agent.rs)` | A link to the file on GitHub. The path must exist |
| `[text](doc:docs/features/missions.md)` | A link to that document's page on the site |
| `{{flows.count}}` and other facts | A number counted while building. An unknown name stops the build |
| a code block `gen flow id=agent` | One drawing of the [Visuals page](site-visual-flows.md) with its steps |
| `gen consts names=A,B file=core/src/x.rs` | Constants with their value and comment |
| `gen source path=site/examples/files/x.py` | A real file of the repository, whole or `from=` ... `to=` |
| `gen document path=CREDITS.md` | A whole repository document, so the page never falls behind it |
| `gen pages`, `gen docs`, `gen shots`, `gen credits` | Cards of the pages of a group, a list of documents, the screenshots, the table of project licences |

Diagrams are drawn once with a headless browser and kept in `site/diagrams/` under the hash of their source, so a
build without a browser reuses them. Which documents appear on the site is described in
[files/site-documents.md](../files/site-documents.md).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Script or markup in a document reaches a reader | Raw HTML in repository documents is shown as text; page text is escaped; the policy of the site allows no inline script or style | CWE-79, OWASP ASVS V5.3 |
| A diagram runs script | Diagrams are drawn in advance with Mermaid's strict mode, cleaned, and served as pictures under a policy that allows nothing but their own style | CWE-79, CWE-1021 |
| A page or generator reads a file outside its folder | Fixed patterns for every path, no `..`, links in the file system are not followed, size limits | CWE-22, CWE-59, CWE-400 |
| A link leads somewhere harmful | Only `https:`, `mailto:`, `repo:`, `doc:` and relative links | CWE-601 |
| A page promises a button, command or protection that is not there | Button names are looked up in the source, commands in the `package.json` files, files in the repository | CWE-1104, NIST SP 800-53 SA-11 |
| An internal document, a private name, an inner address or a key is published | A list of public documents, `scrub.mjs` over every document, `hidePrivate` over every written file, and a second look at the finished pages in `check.mjs` | CWE-200, CWE-532, CWE-798, NIST SP 800-53 AC-22 |
| A changed package | Exact versions and integrity hashes in `site/tools/package-lock.json`, installed without install scripts | NIST SP 800-161, SLSA |

## 4. How to use it

```sh
cd site/tools && npm ci --ignore-scripts && cd ../..        # once
node site/tools/check-pages.mjs --only docs/missions        # while writing one page
node site/tools/build.mjs                                   # writes the HTML and draws new diagrams
node site/tools/check.mjs                                   # everything, before a merge
node --test site/tools/*.test.mjs
```

To add a page, create `site/content/<section>/<id>.page`, run the commands and commit the page together with the built
files. To remove one, delete its file: the next build removes the HTML. Add a redirect in
[`site/vercel.json`](../configuration/site-vercel.md) if people may have linked to it. All commands with their options:
[commands/site-tools.md](../commands/site-tools.md).

## 5. Dependencies

Listed with versions, purpose and check date in
[configuration/site-tools-package.md](../configuration/site-tools-package.md). They run only while building; a reader's
browser loads none of them.

## 6. Limitations and known risks

- The checker knows that a button name is somewhere in the source, not that the button does what the page says. Every
  page was read against the code by a second reviewer when it was written; a later change can make a sentence wrong.
- Commands on a page are not run by the build.
- The checks for wording and for keys are pattern lists. They catch the usual mistakes, not every one.
- The guides rest on the code and on the interface opened in a browser with a stand-in for the Rust side. Few steps were
  followed in the real window on Windows or Linux; the status note of each page says which.
- Drawing a new diagram needs a Chromium browser on the machine that builds.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `Cannot find package 'markdown-it'` | Run `npm ci --ignore-scripts` in `site/tools`. |
| `unknown header line` | A typing mistake in the header of the page. |
| `the app has no button or text "..."` | Copy the text exactly as the interface shows it, or remove the brackets. |
| `npm script does not exist` | Look at `app/package.json`, `vscode-extension/package.json` and `site/tools/package.json`. |
| `link to an unpublished document` | The document is not on the list in `site/tools/lib/docs.mjs`; use a `repo:` link. |
| `this diagram could not be drawn and shows as raw text` | Put labels with brackets or slashes in quotes, take semicolons out of messages, then build again. |

## 8. Test evidence

- [2026-12-26_125240Z_site_496a72b](../../HistoryTest/runs/2026-12-26_125240Z_site_496a72b/RUN.md): 56 tests of the site tools, the link and page
  checks, and all 168 pages opened in a browser at desktop and phone size, without a problem.
- [2026-12-26_142640Z_site_b11f188](../../HistoryTest/runs/2026-12-26_142640Z_site_b11f188/RUN.md): site tests, all pages and step
  pictures against the code, and every page in a browser at desktop and phone size, after the changes of 26 December.
- [2026-12-26_142437Z_ide-app_b11f188](../../HistoryTest/runs/2026-12-26_142437Z_ide-app_b11f188/RUN.md): the CI jobs webview and supply
  chain on the same commit.
- [2026-12-26_125239Z_core_496a72b](../../HistoryTest/runs/2026-12-26_125239Z_core_496a72b/RUN.md): the core library tests the guides cite (528 passed, 2 left out).
- [2026-12-22_184801Z_site_90ffe1b](../../HistoryTest/runs/2026-12-22_184801Z_site_90ffe1b/RUN.md): the same checks, and every page opened in a browser at desktop and phone size
  with [`browse.mjs`](../commands/site-browse.md).
- [2026-12-22_175141Z_site_1ba38af](../../HistoryTest/runs/2026-12-22_175141Z_site_1ba38af/RUN.md): site tests, `check.mjs` and
  `check-ecosystem.mjs` on the built site.

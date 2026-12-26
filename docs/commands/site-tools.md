# Commands of the documentation site

Command page. Feature: [features/site-pages.md](../features/site-pages.md).

All commands run from the root of the repository as an ordinary user. They need Node.js 22 or newer and, once,
`npm ci --ignore-scripts` in `site/tools` ([packages](../configuration/site-tools-package.md)).

| Command | What it does | Writes |
|---|---|---|
| `node site/tools/build.mjs` | Builds every page, the search index and the site map, and draws new diagrams | `site/` |
| `node site/tools/check-pages.mjs` | Checks the pages in `site/content/` without building | nothing |
| `node site/tools/check.mjs` | Checks the built site: links, search, pages, diagrams, visuals, links to the other NEXUS sites, response headers | nothing |
| `node site/tools/browse.mjs` | Opens every page in a real browser, desktop and phone, and reports what does not work or does not fit | nothing; with `--shots` pictures in the folder you name |
| `node site/tools/serve.mjs` | Shows the built site on your own computer | nothing |
| `node --test site/tools/*.test.mjs` | Runs the tests of the builder | a temporary folder that is removed |

Three checks have pages of their own: [site-check-flows.md](site-check-flows.md),
[site-check-ecosystem.md](site-check-ecosystem.md) and [site-browse.md](site-browse.md). In `site/tools`, `npm run build`, `npm run check` and `npm test` are
short names for the first, third and fourth command.

## `build.mjs`

```text
node site/tools/build.mjs
```

No options. It reads the repository, never the network. The line at the foot of each page names the commit it was built
from. In the folders of the sections (`docs`, `tutorials`, `examples`, `gallery`, `credits`, `reference`, `visuals`,
`roadmap`) it **deletes every `.html` file that it did not just write**, so that an old address cannot keep old text. Never
put a hand-made HTML file there; write a `.page` file.

Drawing a new diagram starts the Chromium browser of Playwright. Playwright is not a dependency of this folder; it has to
be installed on the computer. Without it a build that needs a new drawing stops. Diagrams that are already in
`site/diagrams/` need no browser.

| Environment variable | Effect |
|---|---|
| `APPDATA` (Windows only) | Folder of npm's global packages, where Playwright is looked for |

| Exit code | Meaning |
|---|---|
| 0 | Everything was built. The last lines count diagrams, pages and search entries |
| 1 | A page, visual, fact, link or generator is wrong. The message names the file |

## `check-pages.mjs`

```text
node site/tools/check-pages.mjs [--only <section>/<id>] [--json]
```

| Flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--only` | `<section>/<id>`: lower-case letters, digits and dashes, for example `docs/missions` | all pages | Checks one page. An unknown page is a problem | The value must match a fixed pattern, so it can never be a path outside the folder (CWE-22) |
| `--json` | none | off | Prints `{"checked": [...], "problems": [{"file", "msg"}]}` | Messages quote at most the word that was refused |

There are no short forms and no dangerous flags. Environment variables read: none. Exit codes: 0 no problem, 1 at least
one problem, 2 wrong usage.

| Rule | Why |
|---|---|
| A name in `[[...]]` that is nowhere in the source of the app | Readers would look for a button that is not there |
| An npm script or script file that does not exist | Older pages named two scripts that never existed |
| A guide without a status, without the boxes `:::plain` and `:::honest`, or without a link to its source file | A reader must see what is tested and where the code is |
| Wording that promises too much, claims of certification, long dashes, row names of plans | The pages describe what is there |
| A private project name, an address that is not loopback or reserved for examples, a value that looks like a key | CWE-200, CWE-798 |
| More than 2,200 words | Split the page |

## `check.mjs`

```text
node site/tools/check.mjs
```

No options, no environment variables. Exit code 0 means no problem, 1 at least one. Besides the rules above it fails on
inline script or style, a dead link, a search entry that opens nothing, a diagram that could not be drawn, text that
looks like a key, a private address or a personal path in a finished page, and a weaker Content-Security-Policy in
[`site/vercel.json`](../configuration/site-vercel.md).

## `serve.mjs`

```text
node site/tools/serve.mjs [--port 8080] [--host 127.0.0.1]
```

Shows the built site at `http://localhost:8080/` with the headers and redirects of `site/vercel.json`, so that a page that works
here works on the public site. Like Vercel, it puts the missing slash behind a folder address before it looks at the redirects.

| Flag | Allowed | Default | Security note |
|---|---|---|---|
| `--port` | 1024 to 65535 | 8080 | None |
| `--host` | `127.0.0.1`, `localhost` | `127.0.0.1` | Anything else is refused, so no other computer can reach it (NIST SC-7) |

Only `GET` and `HEAD` are answered. Dot-files and everything in `site/.vercelignore` are never served (CWE-22). Exit codes: 0
stopped with Ctrl-C, 1 the port is in use, 2 wrong usage.

## Examples

```sh
# Basic: is everything in order?
node site/tools/check.mjs

# Common: write a page, look at it
node site/tools/check-pages.mjs --only docs/missions
node site/tools/build.mjs
node site/tools/serve.mjs --port 8104

# Advanced: a list of pages with problems, for a script
node site/tools/check-pages.mjs --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log([...new Set(JSON.parse(s).problems.map(p=>p.file))].join("\n")))'
```

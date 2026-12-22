# Documents of this repository on the public site

*Added 2026-12-22 for the site review.*

`site/tools/lib/docs.mjs` holds the list of repository documents that the public site shows under **Reference**. It is an
allow-list: a document that no rule names stays on GitHub, and a link to it opens GitHub. `site/tools/build.mjs` reads
the list.

## Entries

| Entry | On the site | Why |
|---|---|---|
| `README.md`, `CREDITS.md`, `docs/README.md`, `docs/user-guide.md`, `docs/ROADMAP.md`, `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `HistoryTest/README.md` | Reference, group Project | The documents a visitor looks for first |
| every `*.md` in `docs/features/`, `docs/commands/`, `docs/configuration/`, `docs/files/` | one group each | One document per feature, command, configuration file and format |
| `docs/roadmap/` `HYBRID-IDE-ADE-PLAN.md`, `SHEPRD-CONCEPTS-PLAN.md`, `COMMUNITY-SHARING-HUB.md`, `NETWORK-BENCHMARK-SCORING.md`, `LTX-CONCEPTS-PLAN.md`, `FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md`, `OMASHEET-CONCEPTS.md` | group Plans | Plans written by hand |

Left out on purpose:

| Document | Why |
|---|---|
| `docs/features/project-memory-snapshot.md`, `docs/commands/sync-project-memory.md` (`DOC_SKIP`), `docs/project-memory/` | About how the project is run, not about the editor |
| the generated idea lists in `docs/roadmap/` | Thousands of lines of wishes. The [Roadmap page](../features/site-roadmap-page.md) counts what is built |
| `HistoryTest/runs/` | Records with raw logs. Pages link single runs on GitHub |
| a document over 256 KiB | A page of that size does not open well on a phone |

## What happens to a document before it is shown

1. Keys, private addresses, personal paths and e-mail addresses are replaced (`lib/scrub.mjs`, CWE-200, CWE-532).
2. A link to a repository of the project that is not public loses its address and keeps its words. The list of
   public repositories is `PUBLIC_REPOS` in `site/tools/ecosystem.mjs` ([site-ecosystem.md](site-ecosystem.md)).
3. Raw HTML is shown as text, never run (CWE-79).
4. The name of a private repository is replaced in every written file (`hidePrivate`, CWE-200).

`node site/tools/check.mjs` looks at the finished pages again and fails if step 1 would still change something.

## How to change the list

- A new document in one of the four folders appears by itself. Read it once with a stranger's eyes before you commit it.
- For another document add a line to `DOC_FILES` with its address and group, build, and look at the page.
- To hide one from a folder, add it to `DOC_SKIP`.

The owner approves a new folder or a document that was left out on purpose. The risk of a rule that is too wide is that
an internal note becomes public (NIST SP 800-53 AC-22); `pages.test.mjs` therefore fails when the project's memory, a run
folder or an environment file matches.

# Files behind the examples of the documentation site

`site/examples/files/` holds the files that the example and tutorial pages show. A page prints the real file with a
`gen source` block (see [features/site-pages.md](../features/site-pages.md)), so the text on the site and the file here
are always the same. The app never reads these files, and no build of the app contains them.

## Every file

| File | Page that shows it | Why it is there | Added |
|---|---|---|---|
| `basket.py` | `tutorials/first-reviewed-change` | A practice file with one fault on purpose; the reader lets the assistant fix it | 2026-12-22 |
| `p2p-ide-settings.json` | `examples/settings-file` | An example of the file that **Export** writes ([ide-settings-v1.md](ide-settings-v1.md)) | 2026-12-22 |
| `check_settings.py` | `examples/settings-file` | Says what importing a settings file would add, before it is imported | 2026-12-22 |
| `profile.json` | `examples/distribution-profile` | An example profile for a school or a team | 2026-12-22 |
| `project-notes/MEMORY.md`, `order-rules.md`, `run-and-test.md` | `examples/project-notes-folder` | Three notes of an invented project, in the form the app stores | 2026-12-22 |
| `project-notes/check_notes.py` | `examples/project-notes-folder` | Checks a folder of notes with the app's rules. Since 2026-12-26 it also knows the app's new key forms (Hugging Face, npm, PyPI, Docker, Stripe, Slack addresses). It still reports placeholders such as `<your-token>`, which the app now lets pass | 2026-12-22 |
| `rust-core/Cargo.toml`, `rust-core/src/main.rs` | `examples/rust-core` | Uses the core library without the window. Since 2026-12-26 through `Workspace::guarded`, as the assistant does | 2026-12-22 |

All of them were added by the review of the documentation site that the owner asked for on 2026-12-22. Names, addresses
and projects in them are invented (`example.org`). They hold no key and no real address.

## The programs

None of them needs administrator rights, changes a file on its own, or uses the network.

### check_settings.py

`python3 site/examples/files/check_settings.py FILE [MINE]`

| Argument | Type | Required | What it does |
|---|---|---|---|
| `FILE` | path, at most 256 KiB | yes | The settings file you were given |
| `MINE` | path, at most 256 KiB | no | A file you exported on this computer; gateways you already have are then named |

No options and no environment variables. Output: a short list. Exit codes: 0 right form, 1 wrong form, 2 wrong use or a
file that cannot be read.

### project-notes/check_notes.py

`python3 site/examples/files/project-notes/check_notes.py [FOLDER] [--ask MESSAGE] [--store-name REPOSITORY]`

| Argument | Type | Default | What it does |
|---|---|---|---|
| `FOLDER` | path | none | The folder with the notes (`*.md`); needed unless `--store-name` is given |
| `--ask MESSAGE` | text, first 4,000 characters are used | none | Shows which notes the app would add to this message (five at most) |
| `--store-name REPOSITORY` | path | none | Prints the name of the folder in which the app keeps the notes of that repository (Linux) |
| `-h`, `--help` | flag | off | Shows the options |

Exit codes: 0 every note is fine, 1 at least one problem, 2 wrong use.

### rust-core

```bash
cp core/Cargo.lock site/examples/files/rust-core/
cargo run --manifest-path site/examples/files/rust-core/Cargo.toml -- FOLDER OLD-TEXT NEW-TEXT
```

It searches the folder for the old text, shows one proposed edit and writes it only after `y`. Exit codes: 0 written, or
left alone because you said no, 1 refused, 2 wrong use. Copying `core/Cargo.lock` first keeps the exact versions the core
is tested with. The copy and the `target/` folder stay out of Git.

## Security

| Risk | What the files do about it |
|---|---|
| A settings file or a note from somebody else is hostile | Both programs treat it as data: size limits (CWE-400), links and devices refused (CWE-59), unknown fields refused (CWE-20), control characters removed before printing (CWE-150) |
| A secret in a note ends up in a log | `check_notes.py` prints the number of the line, never its text (CWE-532) |
| The example program changes a file by surprise | It uses the core's own checked workspace and writes after `y` only |
| A reader copies an unsafe habit | Example addresses are `https` and on `example.org`; no key appears anywhere |

A copy of a rule can fall behind the app. Both Python programs say so in their header: if they disagree with the app, the
app is right.

## Change a file

1. Edit the file here, never the generated page.
2. Run the program once and compare its output with the output on the page (the page shows it as a plain block).
3. `node site/tools/build.mjs && node site/tools/check.mjs`; the check refuses a page that names a file which is gone.
4. Changes are reviewed like code, by the maintainer of this repository.

Misconfiguration risk: an example with a real address or a real key would be public at once. Run
`gitleaks dir site --no-banner` before every commit.

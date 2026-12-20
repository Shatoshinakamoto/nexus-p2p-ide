# Gitignore-Aware Fast File Indexing

Roadmap domain **D02**. Audit (2026-12-19) item **#13**, previously **MISSING** — the IDE had no file index and no `.gitignore` awareness anywhere in `core/src` (the string `gitignore` appeared only in `docs/` and `site/`).

## 1. Overview

The editor's "open file" picker, workspace-wide search scoping and agent context selection all need the list of files a person actually works on — the files they would see in a clean checkout — and **not** the build output, dependency trees and caches that `.gitignore` already excludes. Offering `target/`, `node_modules/` or a developer's local `*.env` in those surfaces is slow, noisy, and a privacy and secret-exposure risk.

`core/src/file_index.rs` walks an open workspace once, honours every `.gitignore` it finds (the root file and nested ones), and returns a bounded, sorted index of the non-ignored files.

## 2. How it works

```mermaid
flowchart TD
    A[Workspace root handle<br/>cap-std] --> B[read root .gitignore]
    B --> C{walk stack<br/>dir + rules in effect}
    C -->|dir| D{.git or ignored?}
    D -->|yes| E[prune subtree]
    D -->|no| F{has own .gitignore?}
    F -->|yes| G[clone rules + add_file]
    F -->|no| H[reuse parent rules]
    G --> C
    H --> C
    C -->|file| I{ignored?}
    I -->|yes| J[skip, count]
    I -->|no| K[push to index, cap check]
    K --> L[sort by path]
```

Two independently testable parts:

- **`Gitignore`** — an ordered set of compiled patterns. `add_file(base_dir_rel, contents)` compiles one `.gitignore`'s lines; `is_ignored(rel_path, is_dir)` answers whether a path matches, applying git's **last-match-wins** rule so a later or deeper pattern overrides an earlier one. It touches no filesystem, so it is unit-tested directly.
- **`build(ws, max_files)`** — the walk. It reuses `Workspace` (`workspace.rs`) for every directory and file read, so it inherits that module's cap-std confinement. It clones the rule set only when a directory brings its own `.gitignore`, so sibling subtrees never see each other's rules. It prunes `.git` and any ignored directory (never descending), so ignored subtrees are never read.

### Supported gitignore syntax

Comments (`#`), blank lines, `!` negation, trailing `/` (directory-only), leading or internal `/` (anchored to the `.gitignore`'s directory), basename patterns (match at any depth), `*` / `?` / `[...]` globs (with `a-z` ranges and `[!..]`/`[^..]` negation), `**` (leading, trailing and middle), and `\` escaping (`\#`, `\!`, `\ `).

## 3. How it is secure

Trust boundary: `.gitignore` contents are untrusted text written by whoever created the repository, and the tree itself may be large or hostile.

| Threat | Control | Standard |
|---|---|---|
| ReDoS / catastrophic backtracking from a crafted pattern | No regular-expression engine. Glob matching is a linear two-pointer scan per component with a single `*` backtrack pointer (classic O(n+m) wildcard match). `**` recursion is bounded by `MAX_DOUBLESTAR` tokens per pattern, enforced at compile time. | CWE-1333 |
| Memory / time exhaustion from a huge or deep tree | Hard caps: `MAX_INDEX_FILES` (50k), `MAX_PATTERNS` (10k), `MAX_GITIGNORE_BYTES` (256 KiB per file), `MAX_PATTERN_BYTES`, `MAX_SEGMENTS`, `MAX_COMPONENT_BYTES`. The walk is iterative (no recursion depth to overflow) and stops at the file cap. | CWE-400, CWE-770 |
| Path traversal / reading outside the opened folder | All reads go through `Workspace` (cap-std root handle, openat2 `RESOLVE_BENEATH`); no path is built or opened here directly. | CWE-22, CWE-59, CWE-367 |
| Index inflated or redirected via a symlink | Symlinked directories are listed but never descended; symlinks are not indexed as files. | CWE-59 |
| An ignored secret resurfacing | An ignored directory's whole subtree is pruned, so a `!` re-include inside it cannot bring a file back — matching git's own "cannot re-include if a parent directory is excluded" rule. `.git` is always pruned regardless of `.gitignore`. | — |

No new third-party dependency is added (the needed gitignore subset is small and owned in-tree rather than pulled from a glob/ignore crate — supply-chain minimisation, CLAUDE.md §2). Pure `std` plus the crate's own `workspace` module.

## 4. How to use it

```rust
use p2p_ide_core::workspace::Workspace;
use p2p_ide_core::file_index;

let ws = Workspace::open(folder_the_person_picked)?;
let index = file_index::build(&ws, 50_000);

for f in &index.files {
    // f.rel is "/"-separated and relative to the workspace root; f.size is in bytes.
    println!("{} ({} bytes)", f.rel, f.size);
}
if index.truncated {
    // more than max_files matched; show a "showing first N" hint.
}
```

To test a single path without walking (e.g. "should this new file be offered?"):

```rust
let mut g = file_index::Gitignore::new();
g.add_file("", &std::fs::read_to_string(".gitignore")?); // or ws.read_text(".gitignore")
let hidden = g.is_ignored("target/debug/app", true);
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `std` | — | walk, strings, path components | n/a |
| `p2p-ide-core::workspace` | in-tree | cap-std-confined directory/file reads | n/a (first-party) |

No crate added to `Cargo.toml` for this feature. `cap-std` (already a dependency of `workspace.rs`) was checked earlier for this repo; re-verify all deps with `cargo audit` (see §7 of CLAUDE.md).

## 6. Limitations & known risks

- **Config-level excludes are out of scope.** This indexes the working tree only; it does not read `.git/info/exclude`, the user's global excludes file, or `core.excludesFile`. Those are git configuration, not part of the tree, and a working-tree picker should not be surprised by invisible rules. Mitigation: if a future need arises, they can be fed through `Gitignore::add_file` with `base_dir_rel = ""`.
- **Not a `git check-ignore` oracle.** The common, documented subset is implemented; the most exotic corners of gitignore(5) (e.g. some interactions of overlapping `**` with negation across files) may differ from git. The index is an editor convenience, not an authority on what git tracks; never use it to decide what to commit.
- **Snapshot, not live.** `build` is a point-in-time walk. Re-run it (or watch the tree) to pick up new files.
- **Rule-set clones per ignore-bearing directory** cost memory proportional to depth × patterns; bounded by `MAX_PATTERNS`.

## 7. Troubleshooting

- *A file I expect is missing from the index.* Check whether a `.gitignore` (root or a parent directory's) matches it, or whether it sits under an ignored or symlinked directory. `Gitignore::is_ignored` can be called directly to confirm.
- *The index is `truncated`.* The tree has more than `max_files` non-ignored files; raise the cap up to `MAX_INDEX_FILES` or scope the walk to a subfolder.
- *A pattern seems not to apply.* Over-long lines (> `MAX_PATTERN_BYTES`), patterns with too many segments (> `MAX_SEGMENTS`) or too many `**` (> `MAX_DOUBLESTAR`) are skipped by design; split or simplify them.

## 8. Test evidence

- `core/src/file_index.rs` unit tests (16): compile rules (comments/blank, basename, anchored, directory-only, negation, leading/trailing/middle `**`, char classes + ranges + negation, escaped `#`, trailing-space trimming), a hostile all-`*` pattern that must not hang (ReDoS guard), the `**` compile cap, and the walk (prunes `.git` + ignored dirs, honours a nested `.gitignore`, respects the file cap, and does not leak a nested rule to a sibling).
- Run: see [HistoryTest](../../HistoryTest/README.md) for the archived run linked from `docs/CHANGELOG.md`.

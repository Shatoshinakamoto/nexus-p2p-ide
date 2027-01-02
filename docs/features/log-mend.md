# Mend log conflicts (LTX-I1)

* **Status:** built 2027-01-02. The Source Control action is built;
  the same action inside agent-worktree merges (SHP-3) is open.
* **Code:** `core/src/log_mend.rs`, `core/src/scm.rs` (`stage_blob`), `app/src-tauri/src/scm.rs` (`scm_mend_logs`),
  `app/src/components/SourceControlView.tsx`.

## 1. Overview

Two branches that each add an entry at the top of a changelog always conflict, although nobody changed anybody's
text. The **Mend log conflicts** button in **Source control** keeps both sides' entries and stages the file.

## 2. How it works

The button appears when git reports a conflict in `CHANGELOG.md`, `docs/CHANGELOG.md` or `docs/SECURITY-LOG.md`.
For each of them the core reads the base, ours and theirs versions from git's index, splits them into entries at
`## ` headings, applies both sides' changes to the base (ours first), writes the file and stages it. It is the Rust
form of the log part of [`scripts/mend_conflicts.py`](../commands/mend-conflicts.md).

## 3. How it is secure

Threat: a hostile repository or branch.

| Control | Reference |
|---|---|
| No script from the opened folder is run; the logic is part of the IDE | CWE-829 |
| Three fixed file names, read and written through the confined workspace | CWE-22, CWE-59 |
| Size and entry caps | CWE-400 |
| Refuses and leaves the file when a version is missing or holds markers, both sides changed one entry, an entry would be lost, or the file was edited after the merge | NIST SP 800-53 SI-10, CM-3 |
| The write refuses when the file changed after it was read | CWE-367 |
| The audit line has fixed words only (`logs_mended`) | NIST AU-3, CWE-532 |

## 4. How to use it

Merge a branch. Open **Source control**. Press **Mend log conflicts**. Read the notice: it names each file, how many
entries were kept, or why it was left as it is. Resolve other conflicts as before.

## 5. Dependencies

None added.

## 6. Limitations

* The generated HistoryTest index is not mended here (that needs the repository's own script, which the IDE does not
  run). Use `python3 -I scripts/mend_conflicts.py` in a repository you trust.
* Only the three names above. Entries must start with `## `.

## 7. Troubleshooting

* "it was edited after the merge": finish the file by hand.
* "git has no complete three versions of it": both sides created or one deleted the file; resolve by hand.

## 8. Test evidence

`HistoryTest/runs/2027-01-02_122457Z_core_638fe00`: unit tests, and a real merge conflict mended and staged in a temporary repository.

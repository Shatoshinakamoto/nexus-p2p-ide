# `scripts/sync_nexus_sheet.py`

Copies the `.nxs` sheet reader from a nexus-engine checkout into `core/nexus-sheet`, or compares the two. The IDE keeps
an unchanged copy, so a sheet means the same in both programs. Needs Python 3 and no special rights.

```
python3 -I scripts/sync_nexus_sheet.py --engine FOLDER [--check]
```

| Option | Value | Default | Meaning |
|---|---|---|---|
| `--engine` | folder | required | a nexus-engine checkout. Only the fixed list of files below `crates/nexus-sheet` is read; links are refused (CWE-59) |
| `--check` | none | off | compare only, write nothing |

Exit codes: 0 done or equal, 1 different (`--check`), 2 wrong options or folder. No environment variables, no network.

```bash
python3 -I scripts/sync_nexus_sheet.py --engine ../nexus-engine --check   # is the copy current?
python3 -I scripts/sync_nexus_sheet.py --engine ../nexus-engine           # take the engine's version
git diff core/nexus-sheet                                                 # review it: it becomes part of the IDE
(cd core && cargo test --test nexus_sheet_copy --test sheet_fixture)
```

`core/nexus-sheet/SOURCE.sha256` lists the SHA-256 of every copied file; only this script writes it. The test
`nexus_sheet_copy` fails when a file differs. **Never edit the copy:** change nexus-engine and copy again. `Cargo.toml` in that
folder belongs to the IDE (pinned versions) and is not copied. Lines end with LF on every system (`.gitattributes`).

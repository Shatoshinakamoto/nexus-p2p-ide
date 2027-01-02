#!/usr/bin/env python3
"""Copy the `.nxs` sheet reader from a nexus-engine checkout into core/nexus-sheet, or compare the two.

Purpose: the IDE keeps an unchanged copy of nexus-engine's crate ``crates/nexus-sheet`` so that a sheet means the same
in both programs (roadmap OMS-I1). This script is the only way the copy changes. It records the SHA-256 of every copied
file in ``core/nexus-sheet/SOURCE.sha256``; the Rust test ``nexus_sheet_copy`` compares the files with that list, so a
local edit is noticed without a checkout of the engine. Manual: docs/commands/sync-nexus-sheet.md.

Usage:
    python3 -I scripts/sync_nexus_sheet.py --engine ../nexus-engine           # copy
    python3 -I scripts/sync_nexus_sheet.py --engine ../nexus-engine --check   # compare only
    python3 -I scripts/sync_nexus_sheet.py --engine ../nexus-engine --remove  # copy, and remove files the engine dropped

Exit codes: 0 done or equal, 1 different (``--check``), 2 wrong options or folder, or files would have to be removed.

Security: reads only regular files of a fixed list below the folder the person names, refuses links (CWE-59), and
writes only inside core/nexus-sheet (CWE-22). It starts no program and uses no network. Review the diff before a commit:
the copied code becomes part of the IDE (NIST SP 800-161, SSDF PW.4).

Dependencies: Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "core" / "nexus-sheet"
LIST = HERE / "SOURCE.sha256"
# Folders whose files are copied. The command line program (src/bin) and tests/reports.rs (needs the engine's docs) stay out.
SOURCES = ("src/*.rs", "examples/*", "tests/sheets.rs")


def files_of(crate: Path) -> dict[str, bytes]:
    """Relative path and content of every file that belongs to the copy. Raises ValueError for a link."""
    out: dict[str, bytes] = {}
    for pattern in SOURCES:
        for p in sorted(crate.glob(pattern)):
            # SECURITY: a link could bring in a file from outside the crate (CWE-59).
            if p.is_symlink() or not p.is_file():
                raise ValueError(f"{p.name} is not a regular file")
            out[p.relative_to(crate).as_posix()] = p.read_bytes()
    return out


def listing(files: dict[str, bytes]) -> str:
    """The text of SOURCE.sha256, in the format of ``sha256sum``."""
    return "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in sorted(files.items()))


def main(argv: list[str] | None = None) -> int:
    """Run the command line; returns the exit code."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--engine", type=Path, required=True, help="folder of a nexus-engine checkout")
    ap.add_argument("--check", action="store_true", help="compare only, change nothing")
    ap.add_argument("--remove", action="store_true", help="also remove files that the engine no longer has")
    a = ap.parse_args(argv)
    crate = a.engine / "crates" / "nexus-sheet"
    try:
        want = files_of(crate)
        have = files_of(HERE)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if "src/lib.rs" not in want:
        print("error: no crates/nexus-sheet in that folder", file=sys.stderr)
        return 2
    changed = sorted(n for n in want.keys() | have.keys() if want.get(n) != have.get(n))
    # An older engine checkout lacks newer files. Copying from it must not quietly take them out of the IDE, so the
    # program stops before the first write unless the person says that they are meant to go.
    gone = sorted(have.keys() - want.keys())
    if gone and not (a.check or a.remove):
        print(f"error: that engine checkout does not have {', '.join(gone)}; nothing was changed. Is it older than the "
              "copy? Use --remove only when the engine dropped these files", file=sys.stderr)
        return 2
    for n in changed:
        print(("differs: " if a.check else "updated: ") + n)
    if a.check:
        return 1 if changed else 0
    for n in changed:
        target = HERE / n
        if n in want:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(want[n])
        else:
            target.unlink()
    LIST.write_text(listing(want), encoding="utf-8")
    print(f"{len(want)} files, {len(changed)} changed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

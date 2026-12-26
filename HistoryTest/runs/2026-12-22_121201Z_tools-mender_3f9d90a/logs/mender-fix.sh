#!/usr/bin/env bash
# Evidence run for the mender fix of 2026-12-22 (an old entry that only gained a blank line is "edited",
# not "removed"): the tool's tests, the marker check, and, where the commits exist, a replay of the real merge.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tests_dir="$(dirname "$(git ls-files | grep 'test_mend_conflicts.py$' | head -1)")"
echo "== 1. the tool's tests (real Git merges in temporary repositories), folder ${tests_dir}"
python3 -I -m unittest discover -s "${tests_dir}" -p test_mend_conflicts.py 2>&1 | tail -4
echo "== 2. marker check over the whole tree"
python3 -I scripts/mend_conflicts.py --check
echo "tracked files: $(git ls-files | wc -l)"
echo "== 3. replay of the real merge that showed the wrong count (only in the repository that has it)"
base=2eace01376462dee5fb9f4abc44dcb5882c366d8; ours=98c2ee4; theirs=d657a0b; pushed=061a43e
if git cat-file -e "${base}^{commit}" 2>/dev/null && git cat-file -e "${pushed}^{commit}" 2>/dev/null; then
  python3 -I - "$base" "$ours" "$theirs" "$pushed" <<'PY'
import importlib.util, subprocess, sys
spec = importlib.util.spec_from_file_location("mend_conflicts", "scripts/mend_conflicts.py")
mend = importlib.util.module_from_spec(spec); sys.modules["mend_conflicts"] = mend; spec.loader.exec_module(mend)
def show(rev):
    return subprocess.run(["git", "show", f"{rev}:docs/CHANGELOG.md"], capture_output=True, text=True, check=True).stdout
base, ours, theirs, pushed = (show(r) for r in sys.argv[1:5])
text, stats = mend.mend_log(base, ours, theirs, mend.ENTRY_H2)
print("counts with the fixed tool:", stats)
print("same file as the merge that was pushed:", text == pushed)
assert text == pushed and stats["removed"] == 0 and stats["edited"] == 1
PY
else
  echo "not this repository: skipped"
fi

#!/usr/bin/env bash
# Evidence run for the conflict mender copy in this repository (LTX-X1): the CI step, as written in ci.yml.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
echo "== 1. the tool's tests (real Git merges in temporary repositories)"
python3 -I -m unittest discover -s scripts -p test_mend_conflicts.py 2>&1 | tail -4
echo "== 2. marker check over the whole tree"
python3 -I scripts/mend_conflicts.py --check
echo "tracked files: $(git ls-files | wc -l)"
echo "== 3. same script as nexus-engine (sha256 of scripts/mend_conflicts.py, first 16 hex digits)"
sha256sum scripts/mend_conflicts.py | cut -c1-16

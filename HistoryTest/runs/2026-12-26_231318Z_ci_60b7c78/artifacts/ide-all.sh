# ide-all.sh -- every job of the IDE's ci.yml that runs here: the five build jobs (ide6.sh) and the supply-chain steps.
# Security: read-only checks on the checkout.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)/app"; bash /tmp/ide6.sh; a=$?
cd ..; b=0
python3 -I -m unittest discover -s scripts -p test_npm_audit_gate.py || b=1
python3 -I scripts/npm_audit_gate.py app || b=1
python3 -I -m unittest discover -s scripts -p test_mend_conflicts.py || b=1
python3 -I scripts/mend_conflicts.py --check || b=1
python3 -I scripts/test_history_test.py || b=1
cargo audit --file core/Cargo.lock || b=1
cargo audit --file app/src-tauri/Cargo.lock || b=1
git checkout -q -- app/ui-smoke*.png 2>/dev/null || true
echo "build jobs $a, supply chain $b"; [ "$a$b" = 00 ]

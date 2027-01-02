# ide-part.sh -- the jobs of the IDE replay that failed or that the repair touches: core, desktop shell lint and extension tests.
# Security: read-only checks on the checkout; logs go to a mktemp folder.
set -uo pipefail; export CARGO_BUILD_JOBS=2; L="$(mktemp -d)"
(set -e; cd ../core; cargo fmt --check; cargo clippy --all-targets --locked -- -D warnings; cargo test --locked) >"$L/core" 2>&1; ra=$?
(set -e; cd ../vscode-extension; npm run check; npm test) >"$L/extension" 2>&1; rd=$?
(set -e; cd src-tauri; cargo fmt --check; cargo clippy --all-targets --locked -- -D warnings) >"$L/shell" 2>&1; rb=$?
for j in core extension shell; do echo "=== job $j"; cat "$L/$j"; done; echo "exit codes: core $ra extension $rd shell $rb"; rm -rf "$L"; [ "$ra$rd$rb" = 000 ]

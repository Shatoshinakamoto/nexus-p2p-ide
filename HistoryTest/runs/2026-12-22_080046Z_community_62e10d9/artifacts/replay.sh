#!/usr/bin/env bash
# Replays every job of .github/workflows/ci.yml, then the real publish check (nexus-share + Go gateway on loopback).
set -euo pipefail
R=/home/user/nexus-p2p-ide
export CARGO_BUILD_JOBS=2 NODE_PATH=/opt/node22/lib/node_modules
echo "== core"; cd "$R/core"
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
echo "== shell"; cd "$R/app/src-tauri"
mkdir -p ../dist; [ -f ../dist/index.html ] || echo '<!doctype html><title>ci</title>' > ../dist/index.html
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
echo "== webview"; cd "$R/app"
npm ci --ignore-scripts
npm test
npm run build
npm run ui-smoke
echo "== supply-chain"; cd "$R"
python3 -I -m unittest discover -s scripts -p test_npm_audit_gate.py
python3 -I scripts/npm_audit_gate.py app
/tmp/csh23bin/audit/bin/cargo-audit audit --file core/Cargo.lock
/tmp/csh23bin/audit/bin/cargo-audit audit --file app/src-tauri/Cargo.lock
echo "== real publish"; bash /tmp/csh23bin/real.sh
echo "ALL JOBS PASSED"

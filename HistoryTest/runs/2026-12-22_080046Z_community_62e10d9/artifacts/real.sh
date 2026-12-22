#!/usr/bin/env bash
# Real end-to-end check: nexus-share binary + Go gateway with the hub on, both on this machine only.
set -euo pipefail
S="$(mktemp -d)"
KEY="$(openssl rand -hex 24)"
env -i PATH="$PATH" HOME="$S" GATEWAY_LISTEN=127.0.0.1:18943 GATEWAY_ADMIN_KEY="$KEY" GATEWAY_HUB=on \
  GATEWAY_STATE_FILE="$S/state.json" GATEWAY_ID=gw-test /tmp/csh23bin/gateway >"$S/log" 2>&1 &
G=$!
trap 'kill "$G" 2>/dev/null; rm -rf "$S"' EXIT
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/18943) 2>/dev/null && break; sleep 0.2; done
kill -0 "$G" || { tail -5 "$S/log"; exit 1; }
cd /home/user/nexus-p2p-ide/core
HUB_PORT=18943 HUB_KEY="$KEY" NEXUS_SHARE_BIN=/tmp/csh23bin/nexus-share \
  cargo test -j 2 --locked --test community_publish -- --include-ignored
grep -c "community hub: list key=" "$S/log" | sed 's/^/gateway log: listings accepted: /'

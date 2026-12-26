#!/usr/bin/env bash
# =============================================================================
# File: scripts/min_score_e2e.sh
# Purpose: real check of the IDE's minimum benchmark scores behind a gateway (NBS-51). Starts two real gateways of
#          nexus-p2p-network on 127.0.0.1 (minimum scores on, and off) and one real node that serves a real model and
#          shows a signed GSM8K result for it, then runs the core's ignored test `a_real_gateway_checks_the_minimum`:
#          a minimum the model meets is answered (chat and agent step), a higher one and the gateway without the feature
#          are refused in the IDE's fixed words. The node's own counters then prove that it got exactly the two jobs.
#          One helper: `nexus-runtime serve` lists models without a digest, and a node can only route a model that has
#          one, so a loopback relay fills in the model file's real SHA-256 and passes everything else through.
# Inputs (environment, all required unless marked):
#          GATEWAY_BIN, P2PNODE_BIN, P2PBENCH_BIN  built programs of nexus-p2p-network
#          NBS_RESULT, NBS_KEY                     a signed GSM8K result record (value between 0.3 and 0.9, at least 20
#                                                  questions) and the PKCS#8 key that signed it
#          NBS_MODEL_FILE, NBS_MODEL               the GGUF file and its tag
#          NBS_ENDPOINT                            http://127.0.0.1:PORT of a server that has the model loaded
#          IDE_TEST_BIN (optional)                 the built `bench_scores` test program; default: cargo test
# Privileges: normal user (p2pbench refuses root). Network: loopback only. No GPU unless the model server uses one.
# Security: throw-away keys from a CSPRNG in an owner-only temporary folder that is removed on exit; the key reaches the
#          test through a file, not an argument or variable (CWE-214, CWE-526); no secret is printed (CWE-532).
# Exit codes: 0 pass; anything else = the check that failed is the last line.
# Dependencies: bash, curl, python3 3.11+, openssl; cargo when IDE_TEST_BIN is not set.
# =============================================================================
set -euo pipefail
: "${GATEWAY_BIN:?}" "${P2PNODE_BIN:?}" "${P2PBENCH_BIN:?}" "${NBS_RESULT:?}" "${NBS_KEY:?}"
: "${NBS_MODEL_FILE:?}" "${NBS_MODEL:?}" "${NBS_ENDPOINT:?}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
umask 077
W="$(mktemp -d)"; PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; for f in "$W"/*.log; do echo "--- $(basename "$f")"; tail -n 15 "$f"; done; exit 1; }
# Six ports in a row for the two gateways, the node's status page and the relay.
BASE=$((20000 + RANDOM % 20000))
ON="http://127.0.0.1:$BASE"; OFF="http://127.0.0.1:$((BASE + 2))"; STATUS="http://127.0.0.1:$((BASE + 4))"; RELAY="http://127.0.0.1:$((BASE + 5))"
openssl rand -hex 24 >"$W/admin"; openssl rand -hex 24 >"$W/enroll"
call() { curl -sS --noproxy '*' -m 20 "$@"; }
up() { for _ in $(seq 100); do call -f "$1" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }

# --- the relay described in the header ---
# SECURITY: loopback only, one fixed upstream, only paths under /api/ (CWE-918).
cat >"$W/relay.py" <<'PY'
import hashlib, http.server, json, sys, urllib.error, urllib.request
port, upstream, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
with open(path, "rb") as f:
    DIGEST = hashlib.file_digest(f, "sha256").hexdigest()
OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback: never through a proxy
class Relay(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def relay(self, body=None):
        if not self.path.startswith("/api/"): return self.send_error(404)
        req = urllib.request.Request(upstream + self.path, data=body, method=self.command, headers={"Content-Type": "application/json"})
        try: r = OPEN.open(req, timeout=120)
        except urllib.error.HTTPError as e: r = e
        self.send_response(r.status); self.send_header("Content-Type", r.headers.get("Content-Type", "application/json"))
        self.send_header("Connection", "close"); self.end_headers()
        if self.path in ("/api/tags", "/api/ps") and r.status == 200:
            d = json.load(r)
            for m in d.get("models", []): m["digest"] = m.get("digest") or DIGEST
            self.wfile.write(json.dumps(d).encode()); return
        while chunk := r.read1(65536): self.wfile.write(chunk); self.wfile.flush()
    def do_GET(self): self.relay()
    def do_POST(self): self.relay(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20)))
http.server.ThreadingHTTPServer(("127.0.0.1", port), Relay).serve_forever()
PY
python3 -I "$W/relay.py" "$((BASE + 5))" "$NBS_ENDPOINT" "$NBS_MODEL_FILE" >"$W/relay.log" 2>&1 & PIDS+=($!)

# --- the two gateways; only the first one has minimum scores switched on ---
gateway() { # gateway NAME PORT on|off
  # SECURITY: an environment built from scratch, so nothing of the caller's reaches the program (CWE-526).
  exec env -i PATH="$PATH" HOME="$W" GATEWAY_ID="$1" GATEWAY_LISTEN="127.0.0.1:$2" GATEWAY_NODE_LISTEN="127.0.0.1:$(($2 + 1))" \
    GATEWAY_NODE_KEY_FILE="$W/$1.key" GATEWAY_NODE_PUBKEY_FILE="$W/$1.pub" GATEWAY_ADMIN_KEY="$(cat "$W/admin")" \
    GATEWAY_ENROLL_TOKEN="$(cat "$W/enroll")" GATEWAY_SIGNING_KEY="$(openssl rand -hex 24)" GATEWAY_STATE_FILE="$W/$1.json" \
    GATEWAY_ATTACHMENT_DIR="$W/$1-files" GATEWAY_WORKSPACE_DIR="$W/$1-work" GATEWAY_BENCH_HOSTS="$3" "$GATEWAY_BIN"
}
# `exec` above makes these the gateways' own process ids, so the clean-up reaches them.
gateway ide-min-on "$BASE" on >"$W/on.log" 2>&1 & PIDS+=($!)
gateway ide-min-off "$((BASE + 2))" off >"$W/off.log" 2>&1 & PIDS+=($!)
up "$ON/health" || fail "the gateway with minimum scores did not start"
up "$OFF/health" || fail "the gateway without minimum scores did not start"
up "$RELAY/api/tags" || fail "no model server at NBS_ENDPOINT"
# A node offers only models that are loaded; say so now instead of waiting a minute for a candidate that cannot come.
LOADED="$(call "$RELAY/api/ps")"
[[ "$LOADED" == *"\"$NBS_MODEL\""* ]] || fail "the server at NBS_ENDPOINT has not loaded $NBS_MODEL; send it one chat request first"

# --- a node that shows the signed result ---
NODE_ID="$("$P2PNODE_BIN" --keygen "$W/node.key" | grep -oE '[0-9a-f]{40}' | head -n 1)"
"$P2PBENCH_BIN" host-card --model "$NBS_MODEL" --node-id "$NODE_ID" --key "$NBS_KEY" --result "$NBS_RESULT" \
  --out "$W/bundle.json" >"$W/card.log" 2>&1 || fail "host card"
python3 -I - "$W" "$BASE" "$RELAY" "$NBS_MODEL" <<'PY'
import json, sys
w, base, relay, model = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
json.dump({"node_name": "scored", "gateway_url": f"http://127.0.0.1:{base + 1}", "gateway_id": "ide-min-on",
           "gateway_public_key_hex": open(f"{w}/ide-min-on.pub").read().strip(), "identity_key_file": f"{w}/node.key",
           "enroll_token_file": f"{w}/enroll", "ollama_url": relay, "allowed_models": [model],
           "status_listen": f"127.0.0.1:{base + 4}", "max_cpu_util_pct": 100, "max_ram_util_pct": 100,
           "workspace_root": f"{w}/node-work", "bench_host_cards": {model: "bundle.json"}}, open(f"{w}/node.json", "w"))
PY
"$P2PNODE_BIN" --config "$W/node.json" >"$W/node.log" 2>&1 & PIDS+=($!)
# Ready when the gateway names the node as a candidate for a minimum its result meets.
printf 'header = "Authorization: Bearer %s"\n' "$(cat "$W/admin")" >"$W/curl.cfg"
ready=""
for _ in $(seq 60); do
  call -K "$W/curl.cfg" -d "{\"model\":\"$NBS_MODEL\",\"min_score\":{\"benchmark\":\"gsm8k\",\"min\":0.3}}" "$ON/v1/admin/scheduler/explain" >"$W/explain" 2>/dev/null || true
  if grep -q '"candidates":\[{' "$W/explain"; then ready=1; break; fi
  sleep 1
done
[[ -n "$ready" ]] || { head -c 1500 "$W/explain"; fail "the node never became a candidate"; }
jobs_done() { call "$STATUS/status" | python3 -I -c 'import json,sys; print(sum(json.load(sys.stdin)["counters"].values()))'; }
BEFORE="$(jobs_done)"

# --- the IDE's own code against them ---
export P2PIDE_REAL_GATEWAY_ON="$ON" P2PIDE_REAL_GATEWAY_OFF="$OFF" P2PIDE_REAL_KEY_FILE="$W/admin" P2PIDE_REAL_MODEL="$NBS_MODEL"
export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
TEST=(a_real_gateway_checks_the_minimum --exact --ignored --nocapture)
if [[ -n "${IDE_TEST_BIN:-}" ]]; then
  "$IDE_TEST_BIN" "${TEST[@]}" 2>&1 | tee "$W/ide.log" || fail "the IDE's test"
else
  (cd "$REPO/core" && cargo test --locked --test bench_scores -- "${TEST[@]}") 2>&1 | tee "$W/ide.log" || fail "the IDE's test"
fi
# The first line of output stands behind the test's name, so a line may begin with that instead.
[[ "$(grep -cE '(^|\.\.\. )PASS ' "$W/ide.log")" == 4 ]] || fail "four checks expected"
DONE="$(($(jobs_done) - BEFORE))"
[[ "$DONE" == 2 ]] || fail "the node got $DONE jobs instead of 2"
echo "PASS the node got the chat and the agent step, and none of the refused requests"
echo "minimum scores behind a real gateway: PASS"

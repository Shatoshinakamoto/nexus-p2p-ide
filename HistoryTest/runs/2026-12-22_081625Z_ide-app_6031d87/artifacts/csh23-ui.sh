#!/usr/bin/env bash
# The webview job of ci.yml without the reinstall.
set -euo pipefail
cd /home/user/nexus-p2p-ide/app
export NODE_PATH=/opt/node22/lib/node_modules
npm test; npm run build; npm run ui-smoke

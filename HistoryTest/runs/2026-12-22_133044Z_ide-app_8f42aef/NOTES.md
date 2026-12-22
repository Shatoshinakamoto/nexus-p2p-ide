# Notes for 2026-12-22_133044Z_ide-app_8f42aef

## 2026-12-22 13:33 UTC

The words 'plus uncommitted changes' in this record mean the two screenshots that ui-smoke rewrites while it runs (app/ui-smoke-node.png and app/ui-smoke-run.png); the recorder looks at the tree after the command. The source tree that was built and tested is commit 8f42aef exactly. Counts read from the log: core 572 passed, 0 failed, 6 ignored (14 test binaries); shell format and lint clean; webview unit tests 23 of 23; ui-smoke 272 passed, 0 failed. Before the fix, the new window check failed for Agent workspace (window scrollable by 1276 px), Extensions (113 px) and, at 520 px high, Routing pages (15 px); with only the fix in ChatView.tsx taken out, the new check 'SHP-9 unsent text is not carried into the fork's chat' fails. Those two runs were made by hand before this one and are not archived.

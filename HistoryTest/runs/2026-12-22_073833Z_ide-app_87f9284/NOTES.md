# Notes for 2026-12-22_073833Z_ide-app_87f9284

## 2026-12-22 07:40 UTC

ui-smoke covers the new commands with fakes; the real lock table, Review and Ledger logic is covered by the core unit tests in the same run

## 2026-12-22 07:41 UTC

Counts from logs/: core cargo test 465 passed, 0 failed, 5 ignored (10 test binaries incl. doc-tests); core and shell fmt + clippy -D warnings clean; webview npm test 19 passed, 0 failed; npm run build ok; ui-smoke 194 passed, 0 failed (16 new SHP-1/6/14 checks). The 'passed 19' in RUN.md Results is the recorder's parse of the node --test summary only.

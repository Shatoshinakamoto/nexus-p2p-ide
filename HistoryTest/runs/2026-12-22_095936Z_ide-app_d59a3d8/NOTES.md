# Notes for 2026-12-22_095936Z_ide-app_d59a3d8

## 2026-12-22 10:02 UTC

Counts read from the log: core 555 passed, 0 failed, 6 ignored (cargo test); webview unit 23 passed; ui-smoke 248 passed, 0 failed (12 of them named SHP-5); shell fmt and clippy clean. The run started from a clean checkout of d59a3d8; the manifest says dirty because the UI smoke test rewrites two tracked screenshots (app/ui-smoke-node.png, app/ui-smoke-run.png), which were restored afterwards. gitleaks is not installed in this container, so the recorder's own redaction was the only secret screen of this folder.

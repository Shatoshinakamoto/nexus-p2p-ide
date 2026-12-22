# Notes for 2026-12-22_040852Z_ide-ci_a18e3f7

## 2026-12-22 04:12 UTC

gitleaks (8.x, --no-git) reports one generic-api-key finding at logs/output.log line 1048. It is a false positive: the 64-hex value is the PUBLIC Ed25519 verification key of the test card signer (seed bytes 1..32, the same fixture key as core/tests/a2a.rs and nexus-engine tests), printed by the UI smoke check. It is not a secret. Verdict unchanged (pass).

# Toolchains Fast-Loop (Phase 1 Blood & FTLC)

Implements Phase 1 of the monorepo Blood + FTLC agent workflow standard inside `p2p-ide-core`:

- **`core/src/toolchains_fastloop.rs`:** 7 curated deny-by-default (`default_enabled: false`, `silent_download_allowed: false`) toolchain descriptors including `blood-check-exp` (MIT, experimental on Windows, `anomalyco/blood#4980` autofix caveat) and `ftlc-dev-check` (MIT + runtime exception, blocked from production release builds).
- **Ignore-aware fast-loop planner (`plan_fast_loop_checks`):** skips `startup_perf::DEFAULT_IGNORED_DIRS` (`node_modules`, `target`, `.git`, `.cache`, etc.) and rejects traversal paths (`CWE-22`) without invoking a shell (`CWE-78`).
- **Offline `llms.txt` sidebar hints (`offline_llms_refs`)** and **Anti-Goodhart shadow-parity guard (`anti_goodhart_approved`)**.
- **Security:** `CCR-1`, `CCR-2`, `CWE-22`, `CWE-78`, `CWE-400`, `CWE-754`; NIST SP 800-53 (CM-7, SA-11, SI-10); OWASP ASVS L2 (V4.1, V5.1, V14.2).

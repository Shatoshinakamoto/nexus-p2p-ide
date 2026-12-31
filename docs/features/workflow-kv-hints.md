# Workflow, Honest KV Readout & OpenLife Pause Badges

Implements `p2p-ide-core` helpers from [AUTONOMOUS-LONG-HORIZON-KV-SWARM-PLAN.md](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/standards/AUTONOMOUS-LONG-HORIZON-KV-SWARM-PLAN.md):

- **`core/src/workflow_kv_hints.rs`:**
  - `default_workflow_steps()` — 7-step streamlined human+AI workflow (*Grill-with-Docs* → *Deep Module Contract* → *Worktree Wave* → *Trust-Ladder Check* → *Hostile Cross-Model Review* → *Review by Merge Danger* → *Durable Retro*).
  - `KvFourBucketReadout` — honest 4-bucket memory accounting (`ashhart/HKV/issues/1`: weights, SSM/linear state, active hot decode KV, cold SSD bytes) refusing misleading partial headlines.
  - `classify_pause_badge()` — fail-closed badges (`PausedNeedsHumanCaptcha`, `QuarantinedUnsolicitedToken`, `PausedOneWayDoor`, `StoppedBudgetExhausted`) with zero background polling (`CCR-5`).
- **Security:** `CCR-1`, `CCR-2`, `CCR-5`, `CWE-20`, `CWE-190`, `CWE-754`; NIST SP 800-53 (SI-10, SC-5); OWASP ASVS L2 (V5.1).

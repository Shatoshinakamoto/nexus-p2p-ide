# NEXUS Shared Workflow Client Integration

**Status:** client integration proposal; no new IDE capability is implied by this document.  
**Shared contract:** [NEXUS workflow architecture](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/cross-project-agent-workflows-and-world-models.md).

## Boundary

The P2P-AI IDE is a user-facing client. NEXUS Engine owns global workflow scheduling and policy; the P2P gateway/node owns authenticated worker execution. The IDE remains responsible for presenting context, user consent, reviewable diffs, and approval interactions. It must not become an alternate authorization authority.

## Integration stages

1. Add read-only capability discovery and workflow status using the versioned NEXUS contract.
2. Display job/task/attempt state, selected model/provider, worker identity, queue delay, resource budget, and verification status.
3. Retrieve artifacts through authenticated, bounded, content-integrity-checked downloads.
4. Convert code outputs into proposed diffs; retain the existing accept/reject flow and run approval.
5. Add cancellation and resumable progress after durable job semantics are available.
6. Add remote execution only after the node enforces the same task-scoped capability, path, egress, and resource limits.

## Security requirements

- Use the user's selected gateway and OS-protected credential storage.
- Send only explicitly selected workspace context.
- Never accept model-provided paths or commands as authorization.
- Preserve path confinement, symlink defenses, output caps, and the existing sandbox selection.
- Bind approvals to exact operation, target, arguments, and diff hash.
- Treat remote artifacts and agent summaries as untrusted.
- Never expose gateway keys to workers or models.
- Show local versus remote execution and data-egress state clearly.

## Performance requirements

Reuse authenticated connections, stream state transitions, debounce telemetry, and keep large outputs in artifact references. Show queue delay separately from model execution and artifact transfer. Bound concurrency by local and gateway resource reports.

## Acceptance

Contract tests cover malformed schemas, cross-tenant access, expired leases, stale attempts, oversized artifacts, path traversal, prompt injection, cancellation, and approval invalidation. Live gateway/node integration is required before claiming remote workflow support.


## Current integration gate — 2026-12-23

NEXUS WFR-3 now exposes an operator-only workflow-v1 submission/status/event API. It requires the cluster-wide `NEXUS_MANAGEMENT_TOKEN`; that credential is not a user or tenant credential.

**The IDE must not send, read, persist, or expose that token**, including through the renderer, environment passthrough, logs, extension hosts or model context. The current API is not an IDE integration target. WFR-4 must first add verified principal-to-tenant binding and scoped credentials. After that, begin with read-only discovery/status and bounded artifact retrieval. Remote execution remains blocked on signed leases, worker-local enforcement and adversarial end-to-end tests.

/**
 * File: site/assets/ide-visuals.js
 * Purpose: Interactive SVG architecture & security-flow visualizers, category filters,
 *          and theme/nav toggles for NEXUS P2P IDE (60 bespoke 4-stage visualizers).
 * Security: Strict CSP compliant (no inline script, no style attr, no innerHTML — uses
 *           createElement / createElementNS / textContent only, CWE-79).
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

const FLOWS = {
  "agent": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview UI (Untrusted)",
      "Rust Tauri Core (Confined)",
      "Approval & Sandbox"
    ],
    "stages": [
      {
        "node": "Native Folder Picker",
        "sub": "core/src/fs.rs",
        "title": "1. Folder Open & Path Confinement",
        "body": "You pick a project folder through the native OS dialog. Rust core/ confines every read, search, and diff strictly inside that root, rejecting symlink escapes and oversized files (CWE-22, CWE-400).",
        "meta": "Boundary: core/src/fs.rs · Read-only until diff acceptance",
        "metric": "0 symlink escapes"
      },
      {
        "node": "OS Keychain Seal",
        "sub": "core/src/gateways.rs",
        "title": "2. Gateway & OS Keychain",
        "body": "Agent chat connects to your chosen NEXUS P2P Network gateway or local NEXUS Engine profile. Gateway API keys live in the OS keychain and are never echoed to the webview (CWE-312).",
        "meta": "Boundary: core/src/gateways.rs · TLS + signed directory",
        "metric": "Keychain sealed"
      },
      {
        "node": "Monaco Diff Queue",
        "sub": "Review.tsx",
        "title": "3. Diff-Before-Write Review",
        "body": "The agent proposes edits as pending buffers and can never silently overwrite files. Every change queues under Changes to review with side-by-side Monaco diff and stale-disk hash check.",
        "meta": "Boundary: app/src/views/Review.tsx · Accept / Reject",
        "metric": "SHA-256 mtime guard"
      },
      {
        "node": "Zero-Egress Sandbox",
        "sub": "core/src/sandbox.rs",
        "title": "4. Per-Run Sandbox & Git Audit",
        "body": "Test commands display exact argv and backend (OS Job/bwrap, Docker --network=none, or Gateway runner) and wait for Allow run, followed by local git hunk audit.",
        "meta": "Boundary: core/src/sandbox.rs · Zero network egress",
        "metric": "Explicit human gate"
      }
    ]
  },
  "ecosystem": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE / VS Code Client",
      "P2P Gateway & Engine",
      "Attribution & Review"
    ],
    "stages": [
      {
        "node": "IDE / VS Code Prompt",
        "sub": "HX-12 / I8a",
        "title": "1. IDE Chat & Engine Routing",
        "body": "You send a prompt from Agent Chat or the VS Code companion extension. The IDE attaches your selected gateway, SPDX licence policy, and target model profile.",
        "meta": "Files: docs/features/engine-routing.md · vscode-extension/",
        "metric": "SPDX policy attached"
      },
      {
        "node": "P2P Gateway Dispatch",
        "sub": "p2pai :8080 -> :11436",
        "title": "2. Gateway & NEXUS Engine Dispatch",
        "body": "The NEXUS P2P Network gateway authenticates your bearer token, enforces trust-tier rules, and routes inference to local NEXUS Engine or a verified peer.",
        "meta": "Runtime: nexus-runtime serve --port 11436",
        "metric": "TLS + Ed25519 peer"
      },
      {
        "node": "MCP-NX Read Gate",
        "sub": "HX-17 per-call card",
        "title": "3. Read-Only MCP-NX Tools & NXDB",
        "body": "When enabled, the agent requests read-only MCP-NX / NXDB lookups through a mandatory per-call approval card before inspecting runtime or knowledge partitions.",
        "meta": "Boundary: docs/features/mcp-nx-tools.md · Read-only",
        "metric": "Per-call approval"
      },
      {
        "node": "Served-Engine Badge",
        "sub": "served_model_engine",
        "title": "4. Attribution Badge & Diff Review",
        "body": "Every streamed reply carries served_model_engine provenance and proposed code edits land in the Monaco diff queue rather than touching disk directly.",
        "meta": "Feature: HX-12 / I8a · Transparent provenance",
        "metric": "100% provenance"
      }
    ]
  },
  "extensions": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Open Registry",
      "Rust Integrity Gate",
      "Isolated Runtime"
    ],
    "stages": [
      {
        "node": "Eclipse Open VSX",
        "sub": "open-vsx.org",
        "title": "1. Open VSX Registry Lookup",
        "body": "NEXUS P2P IDE queries strictly the open-source Eclipse Open VSX registry over HTTPS and never contacts proprietary marketplace telemetry endpoints.",
        "meta": "Registry: open-vsx.org · Zero Microsoft telemetry",
        "metric": "0 telemetry beacons"
      },
      {
        "node": "VSIX Size & Schema",
        "sub": "CWE-400 bounds",
        "title": "2. Archive Size & Manifest Check",
        "body": "Before buffering or extracting, Rust core validates content-length caps, zip-slip path rules, and package.json contribution point schemas.",
        "meta": "Check: Bounded archive stream · CWE-22 / CWE-400",
        "metric": "Zip-slip blocked"
      },
      {
        "node": "SHA-256 & Signature",
        "sub": "CWE-345 verify",
        "title": "3. Cryptographic Digest Verification",
        "body": "Computes the VSIX SHA-256 digest and publisher signature against the signed registry metadata; mismatches abort installation fail-closed.",
        "meta": "Check: SHA-256 + publisher signature · NIST SI-7",
        "metric": "Fail-closed verify"
      },
      {
        "node": "Node Ext Host",
        "sub": "monaco-vscode-api",
        "title": "4. Isolated Node Extension Host",
        "body": "Verified extensions execute inside a separate Node extension host process without direct access to Tauri privileged commands or OS keychain secrets.",
        "meta": "Runtime: I6a-I6d isolated host · Strict webview CSP",
        "metric": "IPC air-gapped"
      }
    ]
  },
  "profiles": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Profile Manifest",
      "Workspace Coordination",
      "Encrypted Share"
    ],
    "stages": [
      {
        "node": "Distro Profile JSON",
        "sub": "I9 / G-12",
        "title": "1. Typed Distribution Profile",
        "body": "Downstream builds load a schema-validated distribution profile setting default gateways, branding, and locked safety policies without forking core/.",
        "meta": "Spec: docs/features/distribution-profile.md",
        "metric": "Zero-fork build"
      },
      {
        "node": "ADE Kanban Board",
        "sub": "G-20 shared record",
        "title": "2. ADE Workspace Task Board",
        "body": "Synchronizes engineering tasks using the shared NEXUS Engine Desktop Develop record format; agents can request review but cannot mark cards done.",
        "meta": "Spec: docs/features/ade-board.md · Evidence-before-done",
        "metric": "Human sign-off"
      },
      {
        "node": "Memory Snapshot",
        "sub": "User-reviewed MD",
        "title": "3. Deterministic Project Memory",
        "body": "Loads user-audited project memory snapshots across sessions while fencing untrusted repo instructions against silent prompt injection.",
        "meta": "Spec: docs/features/project-memory-snapshot.md",
        "metric": "OWASP LLM01 fenced"
      },
      {
        "node": "NXE Share Envelope",
        "sub": "HX-16 HKDF AEAD",
        "title": "4. NXE Non-Secret Share Code",
        "body": "Packages non-secret gateway URLs and preferences into an HKDF-authenticated NXE share code while keeping OS keychain credentials strictly local.",
        "meta": "Spec: docs/features/settings-export.md · Keychain excluded",
        "metric": "AEAD + 0 secrets"
      }
    ]
  },
  "monaco-tabs-dirty-state": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Monaco Multi-Tab &)",
        "body": "Tracks dirty buffers and refuses silent overwrite if disk mtime/hash changed. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/fs.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/fs.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#5/60).",
        "meta": "Evidence: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "workspace-search-confinement": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Path-Confined Workspace Search)",
        "body": "Scans only regular files inside the opened folder, skipping .git and symlink escapes. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/search.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/search.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/search.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/search.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#6/60).",
        "meta": "Evidence: core/src/search.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "diff-before-write-queue": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Diff-Before-Write Review Queue)",
        "body": "Stages agent file edits as pending diffs until explicit Accept or Reject. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: app/src/views/Review.tsx \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "app/src/views/Review.tsx \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside app/src/views/Review.tsx \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: app/src/views/Review.tsx \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#7/60).",
        "meta": "Evidence: app/src/views/Review.tsx \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "per-run-approval-card": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Per-Run Command Approval)",
        "body": "Requires explicit Allow run on exact argv + sandbox backend before any execution. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#8/60).",
        "meta": "Evidence: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "missions-autopilot-dag": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Missions Autopilot &)",
        "body": "Splits multi-step goals into bounded plan, edit, and verify steps with checkpoints. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/missions.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/missions.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/missions.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/missions.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#9/60).",
        "meta": "Evidence: core/src/missions.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "os-keychain-seal": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (OS Keychain Gateway)",
        "body": "Stores gateway tokens in Windows Credential Manager / Keychain, never in webview state. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/gateways.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#10/60).",
        "meta": "Evidence: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "signed-gateway-directory": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Ed25519 Signed Gateway)",
        "body": "Verifies Ed25519 signatures on public gateway lists before showing endpoints. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/directory.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/directory.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/directory.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/directory.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#11/60).",
        "meta": "Evidence: core/src/directory.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "openvsx-zero-telemetry": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (Open VSX Zero-Telemetry)",
        "body": "Fetches extensions strictly from open-vsx.org with zero Microsoft endpoints. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "core/src/extensions.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#12/60).",
        "meta": "Evidence: core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "extension-sha256-verify": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (Extension VSIX SHA-256)",
        "body": "Checks archive digest and manifest bounds before unpacking into Node extension host. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "core/src/extensions.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#13/60).",
        "meta": "Evidence: core/src/extensions.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "node-ext-host-isolation": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (Isolated Node Extension)",
        "body": "Separates @codingame/monaco-vscode-api extensions from Tauri privileged commands. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: app/src/ext-host/ \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "app/src/ext-host/ \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside app/src/ext-host/ \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: app/src/ext-host/ \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#14/60).",
        "meta": "Evidence: app/src/ext-host/ \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "git-local-hunk-stage": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Local Git Hunk)",
        "body": "Runs local git binary with bounded output and zero credential prompting. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/git.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/git.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/git.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/git.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#15/60).",
        "meta": "Evidence: core/src/git.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "docker-zero-egress-runner": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Docker / Podman)",
        "body": "Executes tests with --network=none, read-only rootfs, and memory/PID limits. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#16/60).",
        "meta": "Evidence: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "windows-job-object-runner": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Windows Job Object)",
        "body": "Applies JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and active-process memory caps. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/win_sandbox.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/win_sandbox.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/win_sandbox.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/win_sandbox.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#17/60).",
        "meta": "Evidence: core/src/win_sandbox.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "gateway-remote-runner": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Remote P2P Gateway)",
        "body": "Dispatches test suites to an authenticated P2P gateway worker with signed receipts. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/gateways.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#18/60).",
        "meta": "Evidence: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "hx12-engine-routing": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (HX-12 Ecosystem Engine)",
        "body": "Attaches gateway, licence policy, and model profile to every IDE agent prompt. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: docs/features/engine-routing.md \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "docs/features/engine-routing.md \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside docs/features/engine-routing.md \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: docs/features/engine-routing.md \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#19/60).",
        "meta": "Evidence: docs/features/engine-routing.md \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "hx16-nxe-share-codes": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (HX-16 NXE Non-Secret)",
        "body": "Exports and imports encrypted non-secret IDE settings bundles with tamper checks. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/settings_bundle.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/settings_bundle.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/settings_bundle.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/settings_bundle.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#20/60).",
        "meta": "Evidence: core/src/settings_bundle.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "hx17-mcp-nx-tool-gate": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (HX-17 MCP-NX Tool)",
        "body": "Holds every MCP-NX tool call for user inspection before forwarding to gateway. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/mcp.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/mcp.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/mcp.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/mcp.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#21/60).",
        "meta": "Evidence: core/src/mcp.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "g20-ade-board-sync": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (G-20 ADE Shared)",
        "body": "Synchronizes team mission cards and test receipts over authenticated P2P boards. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/ade.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/ade.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/ade.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/ade.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#22/60).",
        "meta": "Evidence: core/src/ade.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "i8a-vscode-companion": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (I8a VS Code)",
        "body": "Shares the same gateway keychain, parity rules, and attribution headers in VS Code. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: docs/features/vscode-extension.md \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "docs/features/vscode-extension.md \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside docs/features/vscode-extension.md \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: docs/features/vscode-extension.md \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#23/60).",
        "meta": "Evidence: docs/features/vscode-extension.md \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "i9-distro-profile-branding": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (I9 Downstream Distribution)",
        "body": "Customizes default gateway directories, themes, and safety defaults cleanly. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/profiles.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "core/src/profiles.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/profiles.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/profiles.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#24/60).",
        "meta": "Evidence: core/src/profiles.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "strict-webview-csp": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (Strict Tauri Webview)",
        "body": "Enforces script-src self and style-src self with zero inline eval or remote origins. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: src-tauri/tauri.conf.json \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "src-tauri/tauri.conf.json \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside src-tauri/tauri.conf.json \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: src-tauri/tauri.conf.json \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#25/60).",
        "meta": "Evidence: src-tauri/tauri.conf.json \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "symlink-escape-blocker": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (CWE-22 Symlink &)",
        "body": "Canonicalizes every path and rejects .. segments or out-of-root symlinks. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "core/src/fs.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/fs.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#26/60).",
        "meta": "Evidence: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "oversized-file-guard": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (CWE-400 Oversized File)",
        "body": "Caps file reads and search previews before loading into Monaco buffers. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "core/src/fs.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/fs.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#27/60).",
        "meta": "Evidence: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "secret-scrub-transcript": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (Transcript Secret &)",
        "body": "Scrubs bearer tokens, API keys, and private paths before saving agent logs. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/audit.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "core/src/audit.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/audit.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/audit.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#28/60).",
        "meta": "Evidence: core/src/audit.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "audit-hash-chain": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (SHA-256 Activity Audit)",
        "body": "Links every edit acceptance and command approval into a verifiable hash chain. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/audit.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "core/src/audit.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/audit.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/audit.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#29/60).",
        "meta": "Evidence: core/src/audit.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "cargo-test-parser": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Rust Cargo Test)",
        "body": "Parses compiler diagnostics and test failures into structured jump-to-line spans. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#30/60).",
        "meta": "Evidence: core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "pytest-jest-parser": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Pytest & Node)",
        "body": "Extracts failing assertions and file spans without flooding model context. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#31/60).",
        "meta": "Evidence: core/src/test_parse.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "cow-workspace-draft": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Copy-on-Write Multi-File Agent)",
        "body": "Applies multi-file refactors atomically only after diff review passes. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/drafts.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#32/60).",
        "meta": "Evidence: core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "stale-disk-conflict-merge": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Stale-Disk Conflict Detection)",
        "body": "Checks SHA-256 of on-disk file before applying any accepted agent edit. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/fs.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/fs.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#33/60).",
        "meta": "Evidence: core/src/fs.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "multi-cursor-lsp-sync": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Monaco Multi-Cursor &)",
        "body": "Streams Language Server diagnostics into Monaco markers with zero UI lag. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: app/src/editor/ \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "app/src/editor/ \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside app/src/editor/ \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: app/src/editor/ \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#34/60).",
        "meta": "Evidence: app/src/editor/ \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "fit-card-model-picker": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Fit-Card Model &)",
        "body": "Ranks remote and local models by signed tok/s and RAM fit before chat start. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/fit.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/fit.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/fit.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/fit.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#35/60).",
        "meta": "Evidence: core/src/fit.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "licence-policy-badge": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Model Licence Compatibility)",
        "body": "Displays detected SPDX licence and blocks incompatible commercial/research routing. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/licence.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/licence.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/licence.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/licence.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#36/60).",
        "meta": "Evidence: core/src/licence.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "sse-stream-cancel": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (SSE Mid-Stream Cancellation)",
        "body": "Propagates Stop button abort cleanly through Tauri IPC to gateway and runtime. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/chat.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/chat.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/chat.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/chat.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#37/60).",
        "meta": "Evidence: core/src/chat.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "context-token-budget": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Agent Context Window)",
        "body": "Caps attached files and outlines by UTF-8 byte & token budget before dispatch. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/context.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/context.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/context.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/context.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#38/60).",
        "meta": "Evidence: core/src/context.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "symbol-outline-slicer": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (AST / Symbol)",
        "body": "Sends compact symbol outlines instead of whole 100 KB source files. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/outline.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/outline.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/outline.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/outline.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#39/60).",
        "meta": "Evidence: core/src/outline.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "blind-vault-env-inject": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (Blind Credential Env)",
        "body": "Injects keychain secrets only into approved runner env, never into prompt text. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/vault.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "core/src/vault.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/vault.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/vault.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#40/60).",
        "meta": "Evidence: core/src/vault.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "loopback-cors-guard": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Loopback-Only Local Runtime)",
        "body": "Connects to 127.0.0.1 NEXUS Engine ports while refusing non-loopback origins. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/gateways.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#41/60).",
        "meta": "Evidence: core/src/gateways.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "tls-pin-verifier": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Gateway TLS &)",
        "body": "Validates gateway TLS chains and pinned Ed25519 node keys on every session. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/tls.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/tls.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/tls.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/tls.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#42/60).",
        "meta": "Evidence: core/src/tls.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "proxy-ssrf-cidr-block": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Gateway Connector SSRF)",
        "body": "Blocks private/link-local IP ranges on web/doc connector lookups. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/ssrf.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/ssrf.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/ssrf.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/ssrf.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#43/60).",
        "meta": "Evidence: core/src/ssrf.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "prompt-injection-fence": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (OWASP LLM01 Untrusted)",
        "body": "Labels repository/web snippets as untrusted data inside separate system blocks. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/chat.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "core/src/chat.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/chat.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/chat.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#44/60).",
        "meta": "Evidence: core/src/chat.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "terminal-pty-caps": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Bounded Terminal /)",
        "body": "Truncates pathological stdout/stderr floods cleanly with head+tail preservation. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#45/60).",
        "meta": "Evidence: core/src/sandbox.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "tauri-ipc-allowlist": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (Tauri IPC Command)",
        "body": "Exposes only typed, argument-validated Rust commands to the React webview. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#46/60).",
        "meta": "Evidence: src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "installer-sha256-manifest": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (Signed MSI /)",
        "body": "Publishes verifiable SHA256SUMS and Authenticode/developer signatures per release. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: scripts/package.mjs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "scripts/package.mjs \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside scripts/package.mjs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: scripts/package.mjs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#47/60).",
        "meta": "Evidence: scripts/package.mjs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "offline-first-airgap": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Air-Gapped Local Engine)",
        "body": "Operates 100% offline against local NEXUS Engine + NXDB stores with zero egress. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/offline.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/offline.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/offline.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/offline.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#48/60).",
        "meta": "Evidence: core/src/offline.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "nxdb-store-attach": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (NXDB Routed Knowledge)",
        "body": "Queries local SHA-256 verified NXDB partitions from IDE Agent Chat. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/nxdb.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "core/src/nxdb.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/nxdb.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/nxdb.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#49/60).",
        "meta": "Evidence: core/src/nxdb.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "nxdb-guard-status-pill": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (NXDB Child-Safety Guard)",
        "body": "Displays live locked child_safety and switchable guard states from /v1/nexus/nxdb/guards. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: app/src/components/ \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "app/src/components/ \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside app/src/components/ \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: app/src/components/ \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#50/60).",
        "meta": "Evidence: app/src/components/ \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "mission-budget-limiter": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Mission Step &)",
        "body": "Halts autonomous loops cleanly at max steps or zero-progress stagnation. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/missions.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/missions.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/missions.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/missions.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#51/60).",
        "meta": "Evidence: core/src/missions.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "rollback-snapshot-stack": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (One-Click Mission Snapshot)",
        "body": "Restores workspace files to pre-mission hashes if verification fails. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/drafts.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#52/60).",
        "meta": "Evidence: core/src/drafts.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "history-test-archiver": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (IDE HistoryTest Evidence)",
        "body": "Records reproducible command, SHA, and pass/fail logs into HistoryTest/runs/. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: scripts/history_test.py \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside scripts/history_test.py \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: scripts/history_test.py \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "scripts/history_test.py \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#53/60).",
        "meta": "Evidence: scripts/history_test.py \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "theme-dark-light-sync": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Zero-Flash Dark/Light Theme)",
        "body": "Applies saved theme preference before first paint with strict CSP class toggles. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: assets/theme.js \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "assets/theme.js \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside assets/theme.js \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: assets/theme.js \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#54/60).",
        "meta": "Evidence: assets/theme.js \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "keyboard-shortcut-grammar": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Validated Keyboard Shortcut)",
        "body": "Parses and binds custom IDE keybindings through a strict allow-listed grammar. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/shortcuts.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/shortcuts.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/shortcuts.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/shortcuts.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#55/60).",
        "meta": "Evidence: core/src/shortcuts.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "multi-window-workspace-lock": {
    "cat": "editor",
    "catLabel": "Editor & Workspace",
    "zones": [
      "Monaco Workbench",
      "Confined Rust FS / AST",
      "Atomic Workspace State"
    ],
    "stages": [
      {
        "node": "Monaco Buffer / UI",
        "sub": "React + TypeScript",
        "title": "1. Monaco Buffer / UI (Per-Workspace Lock &)",
        "body": "Prevents two IDE windows from racing on the same .nexus draft state. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/lock.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Path & Size Guard",
        "sub": "core/src/lock.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Path & Size Guard Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/lock.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/lock.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "SHA-256 / AST Engine",
        "sub": "Deterministic slice",
        "title": "3. SHA-256 / AST Engine Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Atomic View Commit",
        "sub": "Zero silent write",
        "title": "4. Atomic View Commit & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#56/60).",
        "meta": "Evidence: core/src/lock.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "telemetry-opt-in-switch": {
    "cat": "extensions",
    "catLabel": "Extensions & Profiles",
    "zones": [
      "Package / Profile Input",
      "Digest & Capability Gate",
      "Isolated Host"
    ],
    "stages": [
      {
        "node": "Manifest / Package",
        "sub": "Schema check",
        "title": "1. Manifest / Package (Opt-In Local Diagnostics)",
        "body": "Keeps all diagnostics off by default with one-click local export and delete. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/diagnostics.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "SHA-256 & Sig Gate",
        "sub": "core/src/diagnostics.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. SHA-256 & Sig Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/diagnostics.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/diagnostics.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Capability Sandbox",
        "sub": "Scoped permissions",
        "title": "3. Capability Sandbox Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Isolated Activation",
        "sub": "Zero Tauri privs",
        "title": "4. Isolated Activation & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#57/60).",
        "meta": "Evidence: core/src/diagnostics.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "wasm-plugin-sandbox": {
    "cat": "sandbox",
    "catLabel": "Sandboxes & Runners",
    "zones": [
      "Agent Run Proposal",
      "Human Approval & Airlock",
      "Isolated Execution"
    ],
    "stages": [
      {
        "node": "Proposed Command",
        "sub": "Exact argv + cwd",
        "title": "1. Proposed Command (Capability-Scoped Plugin Sandbox)",
        "body": "Restricts third-party helpers to declared read/write scopes and CPU budgets. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: core/src/plugins.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Human Approval Card",
        "sub": "Allow / Decline",
        "title": "2. Human Approval Card Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside core/src/plugins.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: core/src/plugins.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Zero-Egress Runner",
        "sub": "core/src/plugins.rs \\u00b7 CWE-20 / CWE-22",
        "title": "3. Zero-Egress Runner Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Bounded Diagnostic",
        "sub": "Exit code + spans",
        "title": "4. Bounded Diagnostic & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#58/60).",
        "meta": "Evidence: core/src/plugins.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "served-engine-attribution": {
    "cat": "gateway",
    "catLabel": "Gateways & Ecosystem",
    "zones": [
      "IDE Client Layer",
      "Keychain & Transport Gate",
      "NEXUS Runtime / NXDB"
    ],
    "stages": [
      {
        "node": "IDE Route / Tool Call",
        "sub": "Typed request",
        "title": "1. IDE Route / Tool Call (Served-Engine Attribution Footer)",
        "body": "Displays exact gateway node id, model hash, and quant policy per reply. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: app/src/views/Chat.tsx \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Keychain & TLS Gate",
        "sub": "app/src/views/Chat.tsx \\u00b7 CWE-20 / CWE-22",
        "title": "2. Keychain & TLS Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside app/src/views/Chat.tsx \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: app/src/views/Chat.tsx \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "NEXUS / NXDB Endpoint",
        "sub": "Verified peer/local",
        "title": "3. NEXUS / NXDB Endpoint Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Provenance Receipt",
        "sub": "Attribution + guard",
        "title": "4. Provenance Receipt & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#59/60).",
        "meta": "Evidence: app/src/views/Chat.tsx \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  },
  "zero-trust-startup-check": {
    "cat": "security",
    "catLabel": "Security & Confinement",
    "zones": [
      "Webview Request",
      "Rust Core Policy Gate",
      "Verified Commit"
    ],
    "stages": [
      {
        "node": "UI / Agent Trigger",
        "sub": "Typed Tauri IPC",
        "title": "1. UI / Agent Trigger (Zero-Trust Startup Integrity)",
        "body": "Verifies keychain, profile schema, and CSP invariants before opening workspace. Requests enter over a typed schema-checked boundary rather than raw shell or unconstrained DOM state.",
        "meta": "Entry: src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 · Typed IPC & schema check (CWE-20)",
        "metric": "Stage 1/4 · Typed input"
      },
      {
        "node": "Rust Boundary Gate",
        "sub": "src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22",
        "title": "2. Rust Boundary Gate Confinement",
        "body": "Enforces canonical workspace root confinement, byte/token budgets, and origin checks inside src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 before touching OS resources.",
        "meta": "Boundary: src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 · CWE-22 / CWE-400 confinement",
        "metric": "Stage 2/4 · Confined"
      },
      {
        "node": "Policy & Hash Check",
        "sub": "Fail-closed AC-3",
        "title": "3. Policy & Hash Check Verification",
        "body": "Applies fail-closed cryptographic digest, keychain seal, or explicit user consent rules so unapproved or tampered state is rejected immediately.",
        "meta": "Control: Fail-closed policy gate · NIST AC-3 / SI-7",
        "metric": "Stage 3/4 · Fail-closed"
      },
      {
        "node": "Audited State Update",
        "sub": "HistoryTest receipt",
        "title": "4. Audited State Update & Audit",
        "body": "Returns structured results to the Monaco workbench with deterministic status badges and an auditable trace entry (#60/60).",
        "meta": "Evidence: src-tauri/src/main.rs \\u00b7 CWE-20 / CWE-22 · Verified output & audit trace",
        "metric": "Stage 4/4 · Verified"
      }
    ]
  }
};

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function trunc(s, max) {
  const str = String(s || '');
  return str.length > max ? str.slice(0, max - 1) + '…' : str;
}

function initThemeAndNav() {
  const toggle = document.querySelector('[data-theme-toggle]');
  if (toggle) {
    toggle.addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', cur);
      try { localStorage.setItem('nexus-theme', cur); } catch { /* ignore */ }
    });
  }
  const navBtn = document.querySelector('.nav-toggle');
  const nav = document.getElementById('primary');
  if (navBtn && nav) {
    navBtn.addEventListener('click', () => {
      const open = nav.classList.toggle('open');
      navBtn.setAttribute('aria-expanded', String(open));
    });
  }
}

function buildSvgStage(flow, onSelect) {
  const svg = svgEl('svg', {
    viewBox: '0 0 760 154',
    class: 'viz-svg',
    role: 'img',
    'aria-label': 'Interactive 4-stage architecture pipeline diagram',
  });

  // Trust-boundary zone boxes (3 zones spanning the 4 nodes)
  const zoneSpecs = [
    { x: 10, w: 184, label: flow.zones[0] || 'Client Boundary' },
    { x: 202, w: 360, label: flow.zones[1] || 'Rust Core Gate' },
    { x: 570, w: 180, label: flow.zones[2] || 'Verified Target' },
  ];
  for (const z of zoneSpecs) {
    svg.appendChild(svgEl('rect', { x: z.x, y: 10, width: z.w, height: 134, rx: 10, class: 'viz-zone-rect' }));
    const zt = svgEl('text', { x: z.x + 10, y: 26, class: 'viz-zone-label' });
    zt.textContent = trunc(z.label, 28);
    svg.appendChild(zt);
  }

  const nodeX = [22, 214, 396, 580];
  const nodeW = 158;
  const nodeY = 42;
  const nodeH = 86;

  // Connector edges between the 4 nodes
  const edges = [];
  for (let i = 0; i < 3; i++) {
    const x1 = nodeX[i] + nodeW;
    const x2 = nodeX[i + 1];
    const y = nodeY + nodeH / 2;
    const line = svgEl('line', { x1, y1: y, x2, y2: y, class: 'viz-edge' });
    svg.appendChild(line);
    edges.push({ line, x1, x2, y });
  }

  const packet = svgEl('circle', { cx: nodeX[0] + nodeW / 2, cy: nodeY + nodeH / 2, r: 5, class: 'viz-packet' });

  // 4 clickable architecture nodes
  const nodeGroups = flow.stages.map((st, idx) => {
    const x = nodeX[idx];
    const g = svgEl('g', { class: 'viz-node-group', tabindex: '0', role: 'button', 'aria-label': st.title });
    const rect = svgEl('rect', { x, y: nodeY, width: nodeW, height: nodeH, rx: 9, class: 'viz-node-rect' });
    const stepTxt = svgEl('text', { x: x + 11, y: nodeY + 21, class: 'viz-node-step' });
    stepTxt.textContent = 'STAGE ' + (idx + 1);
    const titleTxt = svgEl('text', { x: x + 11, y: nodeY + 45, class: 'viz-node-title' });
    titleTxt.textContent = trunc(st.node, 20);
    const subTxt = svgEl('text', { x: x + 11, y: nodeY + 66, class: 'viz-node-sub' });
    subTxt.textContent = trunc(st.sub, 23);

    g.append(rect, stepTxt, titleTxt, subTxt);
    g.addEventListener('click', () => onSelect(idx));
    g.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        onSelect(idx);
      }
    });
    svg.appendChild(g);
    return { g, stepTxt, x };
  });

  svg.appendChild(packet);

  function setActive(activeIdx) {
    nodeGroups.forEach((n, i) => {
      n.g.setAttribute('class', i === activeIdx
        ? 'viz-node-group viz-node-active'
        : (i < activeIdx ? 'viz-node-group viz-node-done' : 'viz-node-group'));
      n.stepTxt.textContent = i < activeIdx ? ('STAGE ' + (i + 1) + ' ✓') : ('STAGE ' + (i + 1) + (i === activeIdx ? ' ●' : ''));
    });
    edges.forEach((e, i) => {
      e.line.setAttribute('class', i < activeIdx
        ? 'viz-edge viz-edge-done'
        : (i === activeIdx ? 'viz-edge viz-edge-active' : 'viz-edge'));
    });
    const targetX = activeIdx < 3
      ? Math.round((edges[activeIdx].x1 + edges[activeIdx].x2) / 2)
      : (nodeX[3] + nodeW - 14);
    packet.setAttribute('cx', String(targetX));
    packet.setAttribute('cy', String(activeIdx < 3 ? (nodeY + nodeH / 2) : (nodeY + 18)));
  }

  return { svg, setActive };
}

function initVisualizers() {
  const panels = [...document.querySelectorAll('[data-viz-flow]')];
  if (!panels.length) return;

  panels.forEach((panel) => {
    const key = panel.getAttribute('data-viz-flow');
    const flow = key ? FLOWS[key] : null;
    if (!flow || !flow.stages || !flow.stages.length) return;
    panel.setAttribute('data-viz-cat', flow.cat);

    const h2 = panel.querySelector('h2');
    if (h2 && !panel.querySelector('.viz-head')) {
      const head = document.createElement('div');
      head.className = 'viz-head';
      h2.parentNode.insertBefore(head, h2);
      head.appendChild(h2);
      const pill = document.createElement('span');
      pill.className = 'viz-cat-pill';
      pill.textContent = flow.catLabel;
      head.appendChild(pill);
    }

    const btnWrap = panel.querySelector('[data-viz-buttons]');
    const titleEl = panel.querySelector('[data-viz-title]');
    const bodyEl = panel.querySelector('[data-viz-body]');
    const metaEl = panel.querySelector('[data-viz-meta]');
    if (!btnWrap || !titleEl || !bodyEl || !metaEl) return;

    // Insert SVG diagram stage right above stage buttons
    const svgHost = document.createElement('div');
    svgHost.className = 'viz-svg-host';
    btnWrap.parentNode.insertBefore(svgHost, btnWrap);

    // Add metric badge alongside meta row
    const metaRow = document.createElement('div');
    metaRow.className = 'viz-meta-row';
    metaEl.parentNode.insertBefore(metaRow, metaEl);
    metaRow.appendChild(metaEl);
    const metricEl = document.createElement('span');
    metricEl.className = 'viz-metric';
    metaRow.appendChild(metricEl);

    const buttons = [];
    let currentIdx = 0;
    let timer = 0;

    let stageView = null;
    const select = (idx) => {
      currentIdx = idx;
      const item = flow.stages[idx];
      titleEl.textContent = item.title;
      bodyEl.textContent = item.body;
      metaEl.textContent = item.meta;
      metricEl.textContent = item.metric || ('Stage ' + (idx + 1) + '/' + flow.stages.length);
      buttons.forEach((b, i) => b.setAttribute('aria-pressed', String(i === idx)));
      if (stageView) stageView.setActive(idx);
    };

    stageView = buildSvgStage(flow, select);
    svgHost.appendChild(stageView.svg);

    flow.stages.forEach((s, idx) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'viz-stage-btn';
      b.textContent = s.title;
      b.addEventListener('click', () => select(idx));
      btnWrap.appendChild(b);
      buttons.push(b);
    });

    const autoBtn = document.createElement('button');
    autoBtn.type = 'button';
    autoBtn.className = 'viz-auto-btn';
    autoBtn.setAttribute('aria-pressed', 'false');
    autoBtn.textContent = '▶ Auto-Step';
    autoBtn.addEventListener('click', () => {
      if (timer) {
        clearInterval(timer);
        timer = 0;
        autoBtn.setAttribute('aria-pressed', 'false');
        autoBtn.textContent = '▶ Auto-Step';
      } else {
        autoBtn.setAttribute('aria-pressed', 'true');
        autoBtn.textContent = '⏸ Stepping';
        timer = window.setInterval(() => {
          select((currentIdx + 1) % flow.stages.length);
        }, 1800);
      }
    });
    btnWrap.appendChild(autoBtn);

    select(0);
  });

  // Category & search filter bar if present
  const filterBtns = [...document.querySelectorAll('[data-viz-filter]')];
  const searchInput = document.querySelector('[data-viz-search]');
  const countBadge = document.querySelector('[data-viz-count]');
  let activeCat = 'all';

  function applyFilter() {
    const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
    let shown = 0;
    for (const p of panels) {
      const catMatch = activeCat === 'all' || p.getAttribute('data-viz-cat') === activeCat;
      const textMatch = !q || p.textContent.toLowerCase().includes(q);
      const ok = catMatch && textMatch;
      p.hidden = !ok;
      if (ok) shown += 1;
    }
    if (countBadge) countBadge.textContent = shown + ' / ' + panels.length + ' visualizers';
  }

  for (const btn of filterBtns) {
    btn.addEventListener('click', () => {
      activeCat = btn.getAttribute('data-viz-filter') || 'all';
      for (const b of filterBtns) {
        b.setAttribute('aria-pressed', String(b === btn));
      }
      applyFilter();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', applyFilter);
  }
  applyFilter();
}

initThemeAndNav();
initVisualizers();

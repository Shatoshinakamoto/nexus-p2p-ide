/**
 * waitDagHandoff.ts -- pure UI view-model helpers, input validators, and strict IPC
 * parsers for `verification-handoff.json`, read-only Repo Wizard summaries (CCR-3),
 * `nexus.wait_state.v1` WaitDAG chips, and NTI-69 raw-action-first approval cards.
 *
 * Security: hints/view-model only. `p2p-ide-core` validates every payload and enforces
 * fail-closed promotion/scope rules (CWE-20, CWE-602, CWE-639). Everything returned is
 * plain text for React text nodes (CWE-79). Zero background polling timers (CCR-5).
 */

export type VerificationStatus = "sandbox_verified_only" | "verified_native";

export interface RepoWizardSummaryVm {
  run_id: string;
  repo_name: string;
  verification_badge: VerificationStatus;
  passed_check_count: number;
  native_ready: boolean;
  mutates_workspace: false;
  mutation_count: 0;
  summary_line: string;
  pending_timer_count: number;
}

export interface ApprovalCardVm {
  schema: "nexus.approval_nti69.v1";
  raw_action_first: true;
  primary_display_raw_action: string;
  untrusted_model_summary_label: "untrusted_model_summary";
  untrusted_model_summary: string;
  action_sha256: string;
  nonce: string;
  expires_at_epoch_s: number;
}

export interface DualLedgerBadgeVm {
  mode: "free_local" | "opt_in_paid";
  wallet_count: number;
  total_units_decimal?: string;
}

export interface WaitTimerVm {
  timer_id: string;
  duration_secs: number;
  remaining_secs: number;
  wake_on: string[];
  active: boolean;
}

export interface WaitSubtaskVm {
  subtask_id: string;
  kind: string;
  depends_on: string[];
  blocked_by_timers: string[];
  priority: number;
  interrupts_foreground: boolean;
  completed: boolean;
}

export interface WaitDagSelectionVm {
  selected_subtask_id: string | null;
  skipped_interrupting: number;
}

export interface RepoHealthSummaryVm {
  scanned_entries: number;
  file_count: number;
  dir_count: number;
  symlink_entries_skipped: number;
  large_file_count: number;
  total_bytes: number;
  has_readme: boolean;
  has_license: boolean;
  has_manifest: boolean;
  has_ci_config: boolean;
  truncated: boolean;
  mutates_workspace: false;
  files_written: 0;
  risk_level: "low" | "medium" | "high";
  risk_flags: string[];
  summary_line: string;
}

export interface WaitDagSessionListItemVm {
  session_id: string;
  active_timer_count: number;
  subtask_count: number;
  has_pending_approval: boolean;
  verification_badge: string | null;
  updated_at_epoch_s: number;
}

export interface WaitDagSnapshotVm {
  session_id: string;
  active_timers: number;
  timer_cap: number;
  max_timer_secs: number;
  timers: WaitTimerVm[];
  subtasks: WaitSubtaskVm[];
  selection: WaitDagSelectionVm;
  summaries: RepoWizardSummaryVm[];
  approval_card: ApprovalCardVm | null;
  last_approval_decision: string | null;
  ledger: DualLedgerBadgeVm;
  repo_health: RepoHealthSummaryVm | null;
  wake_event_presets: string[];
  updated_at_epoch_s: number;
}

export interface RepoWizardSnapshotVm {
  health: RepoHealthSummaryVm | null;
  workspace_handoff: RepoWizardSummaryVm | null;
  ledger: DualLedgerBadgeVm;
}

export interface WaitDagRestoreReportVm {
  snapshot: WaitDagSnapshotVm;
  transitions_applied: number;
  idempotent_noop: boolean;
  active_timer_count: number;
  woken_timer_count: number;
}

export const MAX_WAIT_TIMER_SECS = 900;
export const MAX_PARALLEL_WAIT_TIMERS = 32;
export const MAX_WAIT_SUBTASKS = 128;
export const MAX_SESSION_ID_LEN = 96;
export const MAX_WAKE_EVENT_LEN = 64;
export const UNIFORM_NOT_FOUND_TEXT = "Not found";

/** Picker-first preset session IDs (CCR-3: no raw JSON text boxes). */
export const PRESET_WAIT_SESSION_IDS: readonly string[] = [
  "sess-alpha-01",
  "sess-ci-watch",
  "sess-verify-01",
];

/** Picker-first preset wake-event chips mirroring `core/src/wait_dag_live.rs`. */
export const PRESET_WAKE_EVENTS: readonly string[] = [
  "ci_build_done",
  "scrape_ready",
  "user_abort",
];

const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,96}$/;
const WAKE_EVENT_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

/** Returns true only when running inside a Tauri desktop webview shell. */
export function isTauriShell(
  target: unknown = typeof window !== "undefined" ? window : undefined,
): boolean {
  return typeof target === "object" && target !== null && "__TAURI_INTERNALS__" in target;
}

/** Honest fallback message when opened outside the Tauri desktop shell. */
export function fallbackOfflineNote(): string {
  return "Browser preview mode: Tauri desktop shell is unavailable. Live WaitDAG IPC and read-only repo scans require the desktop app (no mock data shown as live).";
}

/** Validates an untrusted session ID using the same allow-list as `p2p-ide-core`. */
export function validateSessionId(raw: string): string | null {
  if (raw.length === 0 || raw.length > MAX_SESSION_ID_LEN || raw.includes("..")) {
    return null;
  }
  return SESSION_ID_RE.test(raw) ? raw : null;
}

/** Validates an untrusted wake-event identifier using the same allow-list as `p2p-ide-core`. */
export function validateWakeEvent(raw: string): string | null {
  if (raw.length === 0 || raw.length > MAX_WAKE_EVENT_LEN) {
    return null;
  }
  return WAKE_EVENT_RE.test(raw) ? raw : null;
}

/** Matches the core's uniform `"Not found"` response for missing or cross-tenant sessions. */
export function isUniformNotFoundError(err: unknown): boolean {
  if (typeof err === "string") return err === UNIFORM_NOT_FOUND_TEXT;
  if (err instanceof Error) return err.message === UNIFORM_NOT_FOUND_TEXT;
  return false;
}

/** Builds and validates a wake-event IPC request payload. */
export function buildWaitDagWakeRequest(
  sessionId: string,
  event: string,
): { sessionId: string; event: string } {
  const sid = validateSessionId(sessionId);
  if (!sid) throw new Error("Invalid session id");
  const ev = validateWakeEvent(event);
  if (!ev) throw new Error("Invalid wake event");
  return { sessionId: sid, event: ev };
}

/** Builds and validates an NTI-69 approval decision IPC request payload. */
export function buildWaitDagApprovalRequest(
  sessionId: string,
  nonce: string,
  actionSha256: string,
  decision: "approve" | "reject",
): { sessionId: string; nonce: string; actionSha256: string; decision: "approve" | "reject" } {
  const sid = validateSessionId(sessionId);
  if (!sid) throw new Error("Invalid session id");
  if (nonce.trim().length === 0 || nonce.length > 128) throw new Error("Invalid approval nonce");
  if (!SHA256_HEX_RE.test(actionSha256)) throw new Error("Invalid action digest");
  if (decision !== "approve" && decision !== "reject") throw new Error("Invalid approval decision");
  return {
    sessionId: sid,
    nonce,
    actionSha256: actionSha256.toLowerCase(),
    decision,
  };
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isFiniteNonNegInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((item) => typeof item === "string");
}

function parseLedger(raw: unknown): DualLedgerBadgeVm | null {
  if (!isRecord(raw)) return null;
  if (raw.mode !== "free_local" && raw.mode !== "opt_in_paid") return null;
  if (!isFiniteNonNegInt(raw.wallet_count)) return null;
  if (raw.total_units_decimal !== undefined && typeof raw.total_units_decimal !== "string") {
    return null;
  }
  return {
    mode: raw.mode,
    wallet_count: raw.wallet_count,
    total_units_decimal: raw.total_units_decimal,
  };
}

function parseRepoWizardSummary(raw: unknown): RepoWizardSummaryVm | null {
  if (!isRecord(raw)) return null;
  if (typeof raw.run_id !== "string" || typeof raw.repo_name !== "string") return null;
  if (raw.verification_badge !== "sandbox_verified_only" && raw.verification_badge !== "verified_native") {
    return null;
  }
  if (!isFiniteNonNegInt(raw.passed_check_count) || !isFiniteNonNegInt(raw.pending_timer_count)) {
    return null;
  }
  if (typeof raw.native_ready !== "boolean" || typeof raw.summary_line !== "string") return null;
  if (raw.mutates_workspace !== false || raw.mutation_count !== 0) return null;
  if (raw.verification_badge === "sandbox_verified_only" && raw.native_ready) return null;
  return {
    run_id: raw.run_id,
    repo_name: raw.repo_name,
    verification_badge: raw.verification_badge,
    passed_check_count: raw.passed_check_count,
    native_ready: raw.native_ready,
    mutates_workspace: false,
    mutation_count: 0,
    summary_line: raw.summary_line,
    pending_timer_count: raw.pending_timer_count,
  };
}

function parseApprovalCard(raw: unknown): ApprovalCardVm | null {
  if (!isRecord(raw)) return null;
  if (raw.schema !== "nexus.approval_nti69.v1") return null;
  if (raw.raw_action_first !== true) return null;
  if (raw.untrusted_model_summary_label !== "untrusted_model_summary") return null;
  if (
    typeof raw.primary_display_raw_action !== "string" ||
    typeof raw.untrusted_model_summary !== "string" ||
    typeof raw.action_sha256 !== "string" ||
    !SHA256_HEX_RE.test(raw.action_sha256) ||
    typeof raw.nonce !== "string" ||
    raw.nonce.trim().length === 0 ||
    typeof raw.expires_at_epoch_s !== "number" ||
    !Number.isFinite(raw.expires_at_epoch_s)
  ) {
    return null;
  }
  return {
    schema: "nexus.approval_nti69.v1",
    raw_action_first: true,
    primary_display_raw_action: raw.primary_display_raw_action,
    untrusted_model_summary_label: "untrusted_model_summary",
    untrusted_model_summary: raw.untrusted_model_summary,
    action_sha256: raw.action_sha256.toLowerCase(),
    nonce: raw.nonce,
    expires_at_epoch_s: raw.expires_at_epoch_s,
  };
}

function parseRepoHealth(raw: unknown): RepoHealthSummaryVm | null {
  if (!isRecord(raw)) return null;
  if (raw.mutates_workspace !== false || raw.files_written !== 0) return null;
  if (raw.risk_level !== "low" && raw.risk_level !== "medium" && raw.risk_level !== "high") {
    return null;
  }
  if (
    !isFiniteNonNegInt(raw.scanned_entries) ||
    !isFiniteNonNegInt(raw.file_count) ||
    !isFiniteNonNegInt(raw.dir_count) ||
    !isFiniteNonNegInt(raw.symlink_entries_skipped) ||
    !isFiniteNonNegInt(raw.large_file_count) ||
    !isFiniteNonNegInt(raw.total_bytes) ||
    typeof raw.has_readme !== "boolean" ||
    typeof raw.has_license !== "boolean" ||
    typeof raw.has_manifest !== "boolean" ||
    typeof raw.has_ci_config !== "boolean" ||
    typeof raw.truncated !== "boolean" ||
    !isStringArray(raw.risk_flags) ||
    typeof raw.summary_line !== "string"
  ) {
    return null;
  }
  return {
    scanned_entries: raw.scanned_entries,
    file_count: raw.file_count,
    dir_count: raw.dir_count,
    symlink_entries_skipped: raw.symlink_entries_skipped,
    large_file_count: raw.large_file_count,
    total_bytes: raw.total_bytes,
    has_readme: raw.has_readme,
    has_license: raw.has_license,
    has_manifest: raw.has_manifest,
    has_ci_config: raw.has_ci_config,
    truncated: raw.truncated,
    mutates_workspace: false,
    files_written: 0,
    risk_level: raw.risk_level,
    risk_flags: raw.risk_flags,
    summary_line: raw.summary_line,
  };
}

/** Parses and validates a `wait_dag_list_sessions` IPC response payload. */
export function parseWaitDagSessionList(raw: unknown): WaitDagSessionListItemVm[] | null {
  if (!Array.isArray(raw)) return null;
  const out: WaitDagSessionListItemVm[] = [];
  for (const item of raw) {
    if (!isRecord(item)) return null;
    if (typeof item.session_id !== "string" || validateSessionId(item.session_id) === null) {
      return null;
    }
    if (!isFiniteNonNegInt(item.active_timer_count) || !isFiniteNonNegInt(item.subtask_count)) {
      return null;
    }
    if (typeof item.has_pending_approval !== "boolean") return null;
    if (item.verification_badge !== null && typeof item.verification_badge !== "string") {
      return null;
    }
    if (typeof item.updated_at_epoch_s !== "number" || !Number.isFinite(item.updated_at_epoch_s)) {
      return null;
    }
    out.push({
      session_id: item.session_id,
      active_timer_count: item.active_timer_count,
      subtask_count: item.subtask_count,
      has_pending_approval: item.has_pending_approval,
      verification_badge: item.verification_badge,
      updated_at_epoch_s: item.updated_at_epoch_s,
    });
  }
  return out;
}

/** Parses and validates a `wait_dag_get_snapshot` / action IPC response payload. */
export function parseWaitDagSnapshot(raw: unknown): WaitDagSnapshotVm | null {
  if (!isRecord(raw)) return null;
  if (typeof raw.session_id !== "string" || validateSessionId(raw.session_id) === null) {
    return null;
  }
  if (
    !isFiniteNonNegInt(raw.active_timers) ||
    !isFiniteNonNegInt(raw.timer_cap) ||
    !isFiniteNonNegInt(raw.max_timer_secs) ||
    typeof raw.updated_at_epoch_s !== "number" ||
    !Number.isFinite(raw.updated_at_epoch_s)
  ) {
    return null;
  }
  if (!Array.isArray(raw.timers) || !Array.isArray(raw.subtasks) || !Array.isArray(raw.summaries)) {
    return null;
  }
  if (!isRecord(raw.selection)) return null;
  if (
    (raw.selection.selected_subtask_id !== null &&
      typeof raw.selection.selected_subtask_id !== "string") ||
    !isFiniteNonNegInt(raw.selection.skipped_interrupting)
  ) {
    return null;
  }
  if (raw.last_approval_decision !== null && typeof raw.last_approval_decision !== "string") {
    return null;
  }
  if (!isStringArray(raw.wake_event_presets)) return null;

  const ledger = parseLedger(raw.ledger);
  if (!ledger) return null;

  const summaries: RepoWizardSummaryVm[] = [];
  for (const s of raw.summaries) {
    const parsed = parseRepoWizardSummary(s);
    if (!parsed) return null;
    summaries.push(parsed);
  }

  let approvalCard: ApprovalCardVm | null = null;
  if (raw.approval_card !== null) {
    approvalCard = parseApprovalCard(raw.approval_card);
    if (!approvalCard) return null;
  }

  let repoHealth: RepoHealthSummaryVm | null = null;
  if (raw.repo_health !== null) {
    repoHealth = parseRepoHealth(raw.repo_health);
    if (!repoHealth) return null;
  }

  const timers: WaitTimerVm[] = [];
  for (const t of raw.timers) {
    if (
      !isRecord(t) ||
      typeof t.timer_id !== "string" ||
      !isFiniteNonNegInt(t.duration_secs) ||
      !isFiniteNonNegInt(t.remaining_secs) ||
      !isStringArray(t.wake_on) ||
      typeof t.active !== "boolean"
    ) {
      return null;
    }
    timers.push({
      timer_id: t.timer_id,
      duration_secs: t.duration_secs,
      remaining_secs: t.remaining_secs,
      wake_on: t.wake_on,
      active: t.active,
    });
  }

  const subtasks: WaitSubtaskVm[] = [];
  for (const st of raw.subtasks) {
    if (
      !isRecord(st) ||
      typeof st.subtask_id !== "string" ||
      typeof st.kind !== "string" ||
      !isStringArray(st.depends_on) ||
      !isStringArray(st.blocked_by_timers) ||
      typeof st.priority !== "number" ||
      !Number.isInteger(st.priority) ||
      typeof st.interrupts_foreground !== "boolean" ||
      typeof st.completed !== "boolean"
    ) {
      return null;
    }
    subtasks.push({
      subtask_id: st.subtask_id,
      kind: st.kind,
      depends_on: st.depends_on,
      blocked_by_timers: st.blocked_by_timers,
      priority: st.priority,
      interrupts_foreground: st.interrupts_foreground,
      completed: st.completed,
    });
  }

  return {
    session_id: raw.session_id,
    active_timers: raw.active_timers,
    timer_cap: raw.timer_cap,
    max_timer_secs: raw.max_timer_secs,
    timers,
    subtasks,
    selection: {
      selected_subtask_id: raw.selection.selected_subtask_id,
      skipped_interrupting: raw.selection.skipped_interrupting,
    },
    summaries,
    approval_card: approvalCard,
    last_approval_decision: raw.last_approval_decision,
    ledger,
    repo_health: repoHealth,
    wake_event_presets: raw.wake_event_presets.filter((ev) => validateWakeEvent(ev) !== null),
    updated_at_epoch_s: raw.updated_at_epoch_s,
  };
}

/** Parses and validates a `wait_dag_repo_wizard` read-only IPC response payload. */
export function parseRepoWizardSnapshot(raw: unknown): RepoWizardSnapshotVm | null {
  if (!isRecord(raw)) return null;
  const ledger = parseLedger(raw.ledger);
  if (!ledger) return null;
  let health: RepoHealthSummaryVm | null = null;
  if (raw.health !== null) {
    health = parseRepoHealth(raw.health);
    if (!health) return null;
  }
  let workspaceHandoff: RepoWizardSummaryVm | null = null;
  if (raw.workspace_handoff !== null) {
    workspaceHandoff = parseRepoWizardSummary(raw.workspace_handoff);
    if (!workspaceHandoff) return null;
  }
  return { health, workspace_handoff: workspaceHandoff, ledger };
}

/** Parses and validates a `wait_dag_restore_checkpoint_file` IPC response payload. */
export function parseWaitDagRestoreReport(raw: unknown): WaitDagRestoreReportVm | null {
  if (!isRecord(raw)) return null;
  const snapshot = parseWaitDagSnapshot(raw.snapshot);
  if (!snapshot) return null;
  if (
    !isFiniteNonNegInt(raw.transitions_applied) ||
    typeof raw.idempotent_noop !== "boolean" ||
    !isFiniteNonNegInt(raw.active_timer_count) ||
    !isFiniteNonNegInt(raw.woken_timer_count)
  ) {
    return null;
  }
  if (raw.idempotent_noop !== (raw.transitions_applied === 0)) return null;
  if (raw.active_timer_count > MAX_PARALLEL_WAIT_TIMERS) return null;
  if (snapshot.active_timers > MAX_PARALLEL_WAIT_TIMERS) return null;
  if (snapshot.subtasks.length > MAX_WAIT_SUBTASKS) return null;
  return {
    snapshot,
    transitions_applied: raw.transitions_applied,
    idempotent_noop: raw.idempotent_noop,
    active_timer_count: raw.active_timer_count,
    woken_timer_count: raw.woken_timer_count,
  };
}

/** Plain-text status summary for a restored checkpoint (safe for React text nodes, CWE-79). */
export function formatRestoreSummary(report: WaitDagRestoreReportVm): string {
  if (report.idempotent_noop) {
    return "Checkpoint already current (0 duplicate transitions)";
  }
  return `Restored ${report.snapshot.session_id}: ${report.active_timer_count} active timer(s), ${report.woken_timer_count} woken, ${report.transitions_applied} transition(s)`;
}

/** Human-readable badge text; never disguises sandbox-only runs as native. */
export function verificationBadgeLabel(status: VerificationStatus): string {
  return status === "verified_native" ? "Verified Native" : "Sandbox Verified Only (not native)";
}

/** Formats active parallel timer count within the 32-timer cap. */
export function formatTimerBudget(activeTimers: number): string {
  const clamped = Math.max(0, Math.floor(Number.isFinite(activeTimers) ? activeTimers : 0));
  return `${clamped} / ${MAX_PARALLEL_WAIT_TIMERS} wait timers (max ${MAX_WAIT_TIMER_SECS}s each)`;
}

/** Formats an NTI-69 card as plain-text ordered sections (raw command strictly first). */
export function orderedApprovalLines(card: ApprovalCardVm): { heading: string; text: string }[] {
  return [
    { heading: "Raw Command (Authoritative)", text: card.primary_display_raw_action },
    { heading: "Untrusted Model Summary", text: card.untrusted_model_summary },
    { heading: "SHA-256 Digest", text: card.action_sha256 },
  ];
}

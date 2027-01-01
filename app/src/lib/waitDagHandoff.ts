/**
 * waitDagHandoff.ts -- pure UI view-model helpers for `verification-handoff.json`,
 * read-only Repo Wizard summaries (CCR-3), `nexus.wait_state.v1` WaitDAG chips,
 * and NTI-69 raw-action-first approval cards.
 *
 * Security: hints/view-model only. `p2p-ide-core` validates every payload and enforces
 * fail-closed promotion rules (CWE-20, CWE-602). Everything returned is plain text for
 * React text nodes (CWE-79).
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

export const MAX_WAIT_TIMER_SECS = 900;
export const MAX_PARALLEL_WAIT_TIMERS = 32;

/** Human-readable badge text; never disguises sandbox-only runs as native. */
export function verificationBadgeLabel(status: VerificationStatus): string {
  return status === "verified_native" ? "Verified Native" : "Sandbox Verified Only (not native)";
}

/** Formats active parallel timer count within the 32-timer cap. */
export function formatTimerBudget(activeTimers: number): string {
  const clamped = Math.max(0, Math.floor(activeTimers));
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

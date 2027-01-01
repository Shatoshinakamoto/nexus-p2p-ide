/**
 * WaitDagWizardLedgerPanel.tsx -- picker-first (CCR-3) view panel rendering
 * `../lib/waitDagHandoff.ts` contracts:
 *   - WaitDAG 32-timer parallel budget (max 900s per timer),
 *   - `sandbox_verified_only` vs `verified_native` verification pill,
 *   - 1-click read-only Repo Wizard summary (0 mutations),
 *   - NTI-69 raw-action-first approval card (untrusted summary clearly labeled),
 *   - FreeLocal 0-wallet DualLedger badge (zero wallet required by default).
 *
 * Security: presentation-only view. `p2p-ide-core` validates every payload and
 * enforces fail-closed promotion/approval invariants (CWE-20, CWE-602). All
 * strings render strictly as React text nodes (CWE-79).
 */
import { useState } from "react";
import {
  formatTimerBudget,
  MAX_PARALLEL_WAIT_TIMERS,
  orderedApprovalLines,
  verificationBadgeLabel,
  type ApprovalCardVm,
  type RepoWizardSummaryVm,
} from "../lib/waitDagHandoff.ts";

export interface DualLedgerBadgeVm {
  mode: "free_local" | "opt_in_paid";
  wallet_count: number;
  /** Exact decimal integer total in atomic units (string avoids IEEE-754 drift). */
  total_units_decimal?: string;
}

export interface WaitDagWizardLedgerPanelProps {
  /** Read-only Repo Wizard handoff summaries surfaced as picker chips (CCR-3). */
  summaries: readonly RepoWizardSummaryVm[];
  /** Currently active parallel WaitDAG timer count (cap: 32). */
  activeTimers: number;
  /** Optional NTI-69 raw-action-first approval card waiting for review. */
  approvalCard?: ApprovalCardVm | null;
  /** Optional current epoch seconds for expired-card display guard. */
  nowEpochS?: number;
  /** DualLedger badge state; defaults to FreeLocal with 0 wallets. */
  ledger?: DualLedgerBadgeVm;
  onSelectRun?: (runId: string) => void;
  onApproveAction?: (nonce: string, actionSha256: string) => void;
  onRejectAction?: (nonce: string, actionSha256: string) => void;
}

const DEFAULT_LEDGER: DualLedgerBadgeVm = {
  mode: "free_local",
  wallet_count: 0,
  total_units_decimal: "0",
};

const cardClass = "rounded border border-ide-line bg-ide-bg p-2 text-xs";
const pillBase = "inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium";
const btnBase = "rounded border border-ide-line px-2 py-1 text-xs hover:bg-ide-hover disabled:opacity-50";

export function WaitDagWizardLedgerPanel({
  summaries,
  activeTimers,
  approvalCard = null,
  nowEpochS,
  ledger = DEFAULT_LEDGER,
  onSelectRun,
  onApproveAction,
  onRejectAction,
}: WaitDagWizardLedgerPanelProps) {
  const [selectedRunId, setSelectedRunId] = useState<string | null>(
    summaries.length > 0 ? summaries[0].run_id : null,
  );
  const [viewSection, setViewSection] = useState<"all" | "wizard" | "approval" | "ledger">("all");

  const activeSummary =
    summaries.find((item) => item.run_id === selectedRunId) ?? summaries[0] ?? null;

  const clampedTimerCount = Math.max(0, Math.floor(Number.isFinite(activeTimers) ? activeTimers : 0));
  const timerOverBudget = clampedTimerCount > MAX_PARALLEL_WAIT_TIMERS;
  const effectiveNow = nowEpochS ?? Math.floor(Date.now() / 1000);
  const approvalExpired = approvalCard !== null && approvalCard.expires_at_epoch_s <= effectiveNow;

  const isFreeLocal = ledger.mode === "free_local" && ledger.wallet_count === 0;
  const ledgerBadgeText = isFreeLocal
    ? "FreeLocal · 0 wallets · 0 fees"
    : `OptInPaid · ${Math.max(0, Math.floor(ledger.wallet_count))} wallet(s) · ${ledger.total_units_decimal ?? "0"} units`;

  const handlePickRun = (runId: string) => {
    setSelectedRunId(runId);
    onSelectRun?.(runId);
  };

  return (
    <section aria-label="WaitDAG, Repo Wizard, and DualLedger" className="flex flex-col gap-2">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs uppercase tracking-wide text-ide-dim">
          WaitDAG &amp; Repo Wizard
        </h2>
        <div className="flex flex-wrap items-center gap-1.5">
          <span
            role="status"
            aria-label="WaitDAG parallel timer budget"
            className={
              timerOverBudget
                ? `${pillBase} border-red-500/60 text-red-300`
                : `${pillBase} border-ide-line text-ide-bright`
            }
          >
            {formatTimerBudget(clampedTimerCount)}
            {timerOverBudget ? " · OVER CAP" : ""}
          </span>
          <span
            role="status"
            aria-label="DualLedger wallet mode"
            className={
              isFreeLocal
                ? `${pillBase} border-emerald-500/60 text-emerald-300`
                : `${pillBase} border-amber-500/60 text-amber-300`
            }
          >
            {ledgerBadgeText}
          </span>
        </div>
      </header>

      {/* CCR-3 picker-first section filter chips (no free-text boxes). */}
      <nav aria-label="Panel section picker" className="flex flex-wrap gap-1">
        {(
          [
            ["all", "All"],
            ["wizard", "Repo Wizard"],
            ["approval", "NTI-69 Approval"],
            ["ledger", "DualLedger"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            aria-pressed={viewSection === id}
            onClick={() => setViewSection(id)}
            className={
              viewSection === id
                ? `${btnBase} border-ide-accent bg-ide-hover text-ide-bright`
                : `${btnBase} text-ide-dim`
            }
          >
            {label}
          </button>
        ))}
      </nav>

      {(viewSection === "all" || viewSection === "wizard") && (
        <div role="region" aria-label="Read-only Repo Wizard summary" className={cardClass}>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-ide-bright">Repo Wizard (read-only · 0 mutations)</span>
            {activeSummary !== null && (
              <span
                role="status"
                aria-label="Verification status badge"
                className={
                  activeSummary.verification_badge === "verified_native"
                    ? `${pillBase} border-emerald-500/60 text-emerald-300`
                    : `${pillBase} border-amber-500/60 text-amber-300`
                }
              >
                {verificationBadgeLabel(activeSummary.verification_badge)}
              </span>
            )}
          </div>

          {summaries.length === 0 ? (
            <p className="text-ide-dim">No verification handoff selected.</p>
          ) : (
            <div className="flex flex-col gap-2">
              <div role="group" aria-label="Choose verification run" className="flex flex-wrap gap-1">
                {summaries.map((item) => {
                  const selected = activeSummary?.run_id === item.run_id;
                  return (
                    <button
                      key={item.run_id}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => handlePickRun(item.run_id)}
                      className={
                        selected
                          ? `${btnBase} border-ide-accent bg-ide-hover text-ide-bright`
                          : `${btnBase} text-ide-dim`
                      }
                    >
                      {item.repo_name} ({item.run_id})
                    </button>
                  );
                })}
              </div>

              {activeSummary !== null && (
                <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
                  <dt className="text-ide-dim">Repository</dt>
                  <dd className="break-words text-ide-bright">{activeSummary.repo_name}</dd>
                  <dt className="text-ide-dim">Run ID</dt>
                  <dd className="break-all font-mono text-ide-bright">{activeSummary.run_id}</dd>
                  <dt className="text-ide-dim">Checks Passed</dt>
                  <dd className="text-ide-bright">{activeSummary.passed_check_count}</dd>
                  <dt className="text-ide-dim">Pending Timers</dt>
                  <dd className="text-ide-bright">
                    {activeSummary.pending_timer_count} / {MAX_PARALLEL_WAIT_TIMERS}
                  </dd>
                  <dt className="text-ide-dim">Workspace Writes</dt>
                  <dd className="text-ide-bright">
                    {activeSummary.mutation_count} (mutates_workspace: false)
                  </dd>
                  <dt className="text-ide-dim">Summary</dt>
                  <dd className="break-words text-ide-bright">{activeSummary.summary_line}</dd>
                </dl>
              )}
            </div>
          )}
        </div>
      )}

      {(viewSection === "all" || viewSection === "approval") && (
        <div role="region" aria-label="NTI-69 approval preview" className={cardClass}>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-ide-bright">NTI-69 Approval Card</span>
            <span className={`${pillBase} border-ide-line text-ide-dim`}>
              Raw action strictly first
            </span>
          </div>

          {approvalCard === null ? (
            <p className="text-ide-dim">No pending approval cards.</p>
          ) : (
            <div className="flex flex-col gap-2">
              {orderedApprovalLines(approvalCard).map((section, idx) => (
                <div
                  key={section.heading}
                  data-section-order={idx}
                  className="flex flex-col gap-0.5"
                >
                  <div className="text-[11px] uppercase tracking-wide text-ide-dim">
                    {section.heading}
                    {idx === 1 ? ` (${approvalCard.untrusted_model_summary_label})` : ""}
                  </div>
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-ide-line bg-black/20 p-1.5 font-mono text-xs text-ide-bright">
                    {section.text}
                  </pre>
                </div>
              ))}

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-ide-dim">
                <span className="font-mono break-all">Nonce: {approvalCard.nonce}</span>
                <span>
                  {approvalExpired
                    ? `Expired (epoch ${approvalCard.expires_at_epoch_s})`
                    : `Expires at epoch ${approvalCard.expires_at_epoch_s}`}
                </span>
              </div>

              {(onApproveAction || onRejectAction) && (
                <div className="flex flex-wrap gap-1.5">
                  {onApproveAction && (
                    <button
                      type="button"
                      disabled={approvalExpired}
                      onClick={() => onApproveAction(approvalCard.nonce, approvalCard.action_sha256)}
                      className="rounded bg-ide-accent px-2.5 py-1 text-xs font-medium text-white disabled:opacity-50"
                    >
                      Approve Exact Raw Command
                    </button>
                  )}
                  {onRejectAction && (
                    <button
                      type="button"
                      onClick={() => onRejectAction(approvalCard.nonce, approvalCard.action_sha256)}
                      className={btnBase}
                    >
                      Reject
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {(viewSection === "all" || viewSection === "ledger") && (
        <div role="region" aria-label="DualLedger summary" className={cardClass}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-ide-bright">DualLedger Default</span>
            <span
              className={
                isFreeLocal
                  ? `${pillBase} border-emerald-500/60 text-emerald-300`
                  : `${pillBase} border-amber-500/60 text-amber-300`
              }
            >
              {ledgerBadgeText}
            </span>
          </div>
          <p className="mt-1 text-ide-dim">
            {isFreeLocal
              ? "Free local execution stays active by default with 0 wallets connected and 0 fees."
              : "Explicit opt-in paid mode active. Splits use exact integer atomic units."}
          </p>
        </div>
      )}
    </section>
  );
}

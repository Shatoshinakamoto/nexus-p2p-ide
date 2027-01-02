/**
 * WaitDagWizardLedgerPanel.tsx -- picker-first (CCR-3), manual-only (CCR-5) view panel
 * wired to `p2p-ide-core` through Tauri IPC (`src-tauri/src/wait_dag.rs`):
 *   - WaitDAG 32-timer parallel budget (max 900s per timer) and wake-event picker chips,
 *   - Non-interrupting CCR-1 subtask selection display,
 *   - `sandbox_verified_only` vs `verified_native` verification pill,
 *   - 1-click read-only Repo Wizard health scan & handoff summary (0 mutations),
 *   - NTI-69 raw-action-first approval card (untrusted summary clearly labeled),
 *   - FreeLocal 0-wallet DualLedger badge (zero wallet required by default).
 *
 * Security:
 *   - Zero polling timers or background intervals (CCR-5).
 *   - Zero raw JSON textareas (CCR-3 picker-first only).
 *   - Owner scope is enforced in Rust; missing or cross-tenant sessions show uniform "Not found".
 *   - Honest fallback when rendered outside the Tauri desktop shell (no fake live data).
 *   - All strings render strictly as React text nodes (CWE-79).
 */
import { useState } from "react";
import {
  waitDagDecideApproval,
  waitDagExportCheckpointFile,
  waitDagGetSnapshot,
  waitDagImportFromRuntime,
  waitDagListSessions,
  waitDagRepoWizard,
  waitDagRestoreCheckpointFile,
  waitDagSelectNext,
  waitDagWakeEvent,
} from "../ipc.ts";
import {
  buildWaitDagApprovalRequest,
  buildWaitDagWakeRequest,
  fallbackOfflineNote,
  formatRestoreSummary,
  formatTimerBudget,
  isTauriShell,
  isUniformNotFoundError,
  MAX_PARALLEL_WAIT_TIMERS,
  orderedApprovalLines,
  parseRepoWizardSnapshot,
  parseWaitDagRestoreReport,
  parseWaitDagSessionList,
  parseWaitDagSnapshot,
  PRESET_WAIT_SESSION_IDS,
  PRESET_WAKE_EVENTS,
  UNIFORM_NOT_FOUND_TEXT,
  validateSessionId,
  type ApprovalCardVm,
  type DualLedgerBadgeVm,
  type RepoHealthSummaryVm,
  type RepoWizardSummaryVm,
  type WaitDagSessionListItemVm,
  type WaitDagSnapshotVm,
} from "../lib/waitDagHandoff.ts";
import {
  BLOOD_VERSION_PICKER_OPTIONS,
  buildDualLaneAdvisorView,
  evaluatePreDownloadFromPresets,
  formatDurationCompact,
  formatSiBytes,
  KV_QUANT_PICKER_OPTIONS,
  LANE_PICKER_OPTIONS,
  MODEL_HINT_OPTIONS,
  PRE_DOWNLOAD_BATCH_SIZE_OPTIONS,
  PRE_DOWNLOAD_DEFAULT_TARGET_TOKENS,
  PRE_DOWNLOAD_HW_PRESETS,
  PRE_DOWNLOAD_MODE_OPTIONS,
  PRE_DOWNLOAD_MODEL_PRESETS,
  RAM_TIER_PICKER_OPTIONS,
  resolveRouteCHonestyBadge,
  SWARM_AGENT_COUNT_OPTIONS,
  SWARM_WORKLOAD_PICKER_OPTIONS,
  verifiedStarterPackCatalog,
  WORKLOAD_PICKER_OPTIONS,
  type DownloadRunMode,
  type InferenceLane,
  type PreDownloadHwPresetId,
  type PreDownloadModelPresetId,
  type RamTierPresetId,
  type SwarmWorkload,
} from "../waveN10DualLaneEval.ts";
import type { IdeWorkload, KvQuantChoice } from "../waveN9AdvisorTemplates.ts";

export type { DualLedgerBadgeVm };

export interface WaitDagWizardLedgerPanelProps {
  /** Optional static summaries override (when omitted, panel runs in live Tauri IPC mode). */
  summaries?: readonly RepoWizardSummaryVm[];
  /** Optional static active timer count override. */
  activeTimers?: number;
  /** Optional NTI-69 raw-action-first approval card override. */
  approvalCard?: ApprovalCardVm | null;
  /** Optional current epoch seconds for expired-card display guard. */
  nowEpochS?: number;
  /** Optional DualLedger badge state; defaults to FreeLocal with 0 wallets. */
  ledger?: DualLedgerBadgeVm;
  /** Optional raw Route C `verification-handoff.json` text for strict anti-spoof badge check. */
  routeCHandoffJson?: string;
  onNotice?: (message: string) => void;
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
  summaries: staticSummaries,
  activeTimers: staticActiveTimers,
  approvalCard: staticApprovalCard = null,
  nowEpochS,
  ledger: staticLedger,
  routeCHandoffJson,
  onNotice,
  onSelectRun,
  onApproveAction,
  onRejectAction,
}: WaitDagWizardLedgerPanelProps) {
  const staticMode = staticSummaries !== undefined;
  const inTauri = isTauriShell();

  const [viewSection, setViewSection] = useState<
    "all" | "wizard" | "advisor" | "templates" | "approval" | "ledger"
  >("all");
  const [selectedRunId, setSelectedRunId] = useState<string | null>(
    staticSummaries && staticSummaries.length > 0 ? staticSummaries[0].run_id : null,
  );
  const [pickedSessionId, setPickedSessionId] = useState<string>(PRESET_WAIT_SESSION_IDS[0]);
  const [sessions, setSessions] = useState<WaitDagSessionListItemVm[]>([]);
  const [snapshot, setSnapshot] = useState<WaitDagSnapshotVm | null>(null);
  const [repoHealth, setRepoHealth] = useState<RepoHealthSummaryVm | null>(null);
  const [workspaceHandoff, setWorkspaceHandoff] = useState<RepoWizardSummaryVm | null>(null);
  const [wizardLedger, setWizardLedger] = useState<DualLedgerBadgeVm | null>(null);
  const [statusError, setStatusError] = useState<string>("");
  const [restoreStatus, setRestoreStatus] = useState<string>("");
  const [busy, setBusy] = useState(false);

  // Wave N10 CCR-3 picker-first Dual-Lane & Hardware/KV Advisor state (all opt-ins default OFF).
  const [selectedLane, setSelectedLane] = useState<InferenceLane>("fast_single_chat");
  const [selectedTierId, setSelectedTierId] = useState<RamTierPresetId>("tier_16_gb");
  const [selectedWorkload, setSelectedWorkload] = useState<IdeWorkload>("coding");
  const [selectedSwarmWorkload, setSelectedSwarmWorkload] = useState<SwarmWorkload>("web_crawl");
  const [selectedSwarmAgents, setSelectedSwarmAgents] = useState<number>(8);
  const [selectedModelHint, setSelectedModelHint] = useState<string>("");
  const [selectedKvQuant, setSelectedKvQuant] = useState<"auto" | KvQuantChoice>("auto");
  const [enableLastKvOptIn, setEnableLastKvOptIn] = useState(false);
  const [enableLossyKvHelper, setEnableLossyKvHelper] = useState(false);
  const [enableBloodCompanion, setEnableBloodCompanion] = useState(false);
  const [selectedBloodVersion, setSelectedBloodVersion] = useState<string>("0.0.28");
  const [netSealEnabled, setNetSealEnabled] = useState(false);
  const [loopbackAuthEnabled, setLoopbackAuthEnabled] = useState(true);

  // Wave N10 opt-in MIT/Apache starter-pack template selector state (zero silent downloads).
  const starterTemplates = verifiedStarterPackCatalog();
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>("");
  const [pendingNti69Templates, setPendingNti69Templates] = useState<Record<string, true>>({});

  // Wave N11 NXH-W12-03 picker-first Pre-Download Physics & AirLLM-Trap Check (CCR-3, zero free-text).
  const [physicsModelPresetId, setPhysicsModelPresetId] =
    useState<PreDownloadModelPresetId>("llama_3_1_405b_bf16");
  const [physicsHwPresetId, setPhysicsHwPresetId] =
    useState<PreDownloadHwPresetId>("laptop_32gb_pcie4");
  const [physicsMode, setPhysicsMode] = useState<DownloadRunMode>("interactive_chat");
  const [physicsBatchSize, setPhysicsBatchSize] = useState<number>(50);
  const [physicsSparseEngine, setPhysicsSparseEngine] = useState(false);

  const liveCanRun = !staticMode && inTauri;

  const sessionOptions = Array.from(
    new Set([...sessions.map((s) => s.session_id), ...PRESET_WAIT_SESSION_IDS]),
  );

  const summaries: readonly RepoWizardSummaryVm[] = staticMode
    ? staticSummaries
    : [
        ...(snapshot ? snapshot.summaries : []),
        ...(workspaceHandoff &&
        (!snapshot || !snapshot.summaries.some((s) => s.run_id === workspaceHandoff.run_id))
          ? [workspaceHandoff]
          : []),
      ];

  const activeTimers = staticMode ? (staticActiveTimers ?? 0) : (snapshot?.active_timers ?? 0);
  const approvalCard = staticMode ? staticApprovalCard : (snapshot?.approval_card ?? null);
  const ledger = staticMode
    ? (staticLedger ?? DEFAULT_LEDGER)
    : (snapshot?.ledger ?? wizardLedger ?? DEFAULT_LEDGER);
  const effectiveHealth = staticMode ? null : (repoHealth ?? snapshot?.repo_health ?? null);
  const wakeEvents =
    snapshot && snapshot.wake_event_presets.length > 0
      ? snapshot.wake_event_presets
      : PRESET_WAKE_EVENTS;

  const activeSummary =
    summaries.find((item) => item.run_id === selectedRunId) ?? summaries[0] ?? null;
  const routeCBadge = resolveRouteCHonestyBadge(activeSummary, routeCHandoffJson);
  const advisorView = buildDualLaneAdvisorView({
    lane: selectedLane,
    tierId: selectedTierId,
    workload: selectedWorkload,
    swarmWorkload: selectedSwarmWorkload,
    swarmAgentCount: selectedSwarmAgents,
    modelHint: selectedModelHint,
    kvQuant: selectedKvQuant,
    enableLastKvOptIn,
    enableLossyKvHelper,
    enableLlamaBloodCompanion: enableBloodCompanion,
    bloodVersion: selectedBloodVersion,
    netSealEnabled,
    loopbackAuthEnabled,
  });
  const selectedTemplate =
    starterTemplates.find((tmpl) => tmpl.id === selectedTemplateId) ?? null;
  const templatePendingApproval =
    selectedTemplate !== null && pendingNti69Templates[selectedTemplate.id] === true;
  const physicsResult = evaluatePreDownloadFromPresets({
    modelPresetId: physicsModelPresetId,
    hwPresetId: physicsHwPresetId,
    mode: physicsMode,
    batchSize: physicsBatchSize,
    engineSupportsSparseExperts: physicsSparseEngine,
    targetTokens: PRE_DOWNLOAD_DEFAULT_TARGET_TOKENS,
  });
  const physicsReport = physicsResult.ok ? physicsResult.value : null;

  const clampedTimerCount = Math.max(
    0,
    Math.floor(Number.isFinite(activeTimers) ? activeTimers : 0),
  );
  const timerOverBudget = clampedTimerCount > MAX_PARALLEL_WAIT_TIMERS;
  const effectiveNow = nowEpochS ?? Math.floor(Date.now() / 1000);
  const approvalExpired =
    approvalCard !== null && approvalCard.expires_at_epoch_s <= effectiveNow;

  const isFreeLocal = ledger.mode === "free_local" && ledger.wallet_count === 0;
  const ledgerBadgeText = isFreeLocal
    ? "FreeLocal · 0 wallets · 0 fees"
    : `OptInPaid · ${Math.max(0, Math.floor(ledger.wallet_count))} wallet(s) · ${ledger.total_units_decimal ?? "0"} units`;

  const reportError = (err: unknown, clearSnapshotOnNotFound = false) => {
    if (isUniformNotFoundError(err)) {
      if (clearSnapshotOnNotFound) setSnapshot(null);
      setStatusError(UNIFORM_NOT_FOUND_TEXT);
      onNotice?.(UNIFORM_NOT_FOUND_TEXT);
      return;
    }
    const msg = err instanceof Error ? err.message : "Could not complete WaitDAG action";
    setStatusError(msg);
    onNotice?.(msg);
  };

  const runManual = async (fn: () => Promise<void>, clearSnapshotOnNotFound = false) => {
    if (!liveCanRun) return;
    setBusy(true);
    setStatusError("");
    setRestoreStatus("");
    try {
      await fn();
    } catch (err) {
      reportError(err, clearSnapshotOnNotFound);
    } finally {
      setBusy(false);
    }
  };

  const handleLoadSessions = () =>
    runManual(async () => {
      const parsed = parseWaitDagSessionList(await waitDagListSessions());
      if (!parsed) throw new Error("WaitDAG session list failed validation");
      setSessions(parsed);
      onNotice?.(`Loaded ${parsed.length} WaitDAG session(s)`);
    });

  const handleLoadSnapshot = (sessionId: string) =>
    runManual(async () => {
      const validSid = validateSessionId(sessionId);
      if (!validSid) throw new Error("Invalid session id");
      const parsed = parseWaitDagSnapshot(await waitDagGetSnapshot(validSid));
      if (!parsed) throw new Error("WaitDAG snapshot failed validation");
      setSnapshot(parsed);
      if (parsed.repo_health) setRepoHealth(parsed.repo_health);
      onNotice?.(`Loaded session ${parsed.session_id}`);
    }, true);

  const handleImportRuntime = () =>
    runManual(async () => {
      const validSid = validateSessionId(pickedSessionId);
      if (!validSid) throw new Error("Invalid session id");
      const parsed = parseWaitDagSnapshot(await waitDagImportFromRuntime(validSid));
      if (!parsed) throw new Error("Runtime WaitDAG export failed validation");
      setSnapshot(parsed);
      if (parsed.repo_health) setRepoHealth(parsed.repo_health);
      const list = parseWaitDagSessionList(await waitDagListSessions());
      if (list) setSessions(list);
      onNotice?.(`Imported ${parsed.session_id} from NEXUS Runtime`);
    }, true);

  const handleRestoreCheckpoint = () =>
    runManual(async () => {
      const raw = await waitDagRestoreCheckpointFile();
      if (raw === null) return;
      const report = parseWaitDagRestoreReport(raw);
      if (!report) throw new Error("Checkpoint restore response failed validation");
      setSnapshot(report.snapshot);
      setPickedSessionId(report.snapshot.session_id);
      if (report.snapshot.repo_health) setRepoHealth(report.snapshot.repo_health);
      const list = parseWaitDagSessionList(await waitDagListSessions());
      if (list) setSessions(list);
      const summary = formatRestoreSummary(report);
      setRestoreStatus(summary);
      onNotice?.(summary);
    }, true);

  const handleExportCheckpoint = () => {
    if (!snapshot) return;
    const validSid = validateSessionId(snapshot.session_id);
    if (!validSid) return;
    void runManual(async () => {
      const saved = await waitDagExportCheckpointFile(validSid);
      if (!saved) return;
      const msg = `Exported checkpoint for ${validSid}`;
      setRestoreStatus(msg);
      onNotice?.(msg);
    });
  };

  const handleSelectNext = () =>
    runManual(async () => {
      const validSid = validateSessionId(pickedSessionId);
      if (!validSid) throw new Error("Invalid session id");
      const parsed = parseWaitDagSnapshot(await waitDagSelectNext(validSid));
      if (!parsed) throw new Error("WaitDAG selection response failed validation");
      setSnapshot(parsed);
      onNotice?.(
        parsed.selection.selected_subtask_id
          ? `Selected ${parsed.selection.selected_subtask_id}`
          : "No non-interrupting subtask ready",
      );
    }, true);

  const handleWakeEvent = (eventName: string) =>
    runManual(async () => {
      const req = buildWaitDagWakeRequest(pickedSessionId, eventName);
      const parsed = parseWaitDagSnapshot(await waitDagWakeEvent(req.sessionId, req.event));
      if (!parsed) throw new Error("WaitDAG wake response failed validation");
      setSnapshot(parsed);
      onNotice?.(`Applied wake event ${req.event}`);
    }, true);

  const handleRepoWizard = () =>
    runManual(async () => {
      const parsed = parseRepoWizardSnapshot(await waitDagRepoWizard());
      if (!parsed) throw new Error("Repo Wizard snapshot failed validation");
      setRepoHealth(parsed.health);
      setWorkspaceHandoff(parsed.workspace_handoff);
      setWizardLedger(parsed.ledger);
      onNotice?.(
        parsed.health
          ? "Read-only repo scan complete (0 writes)"
          : "Open a folder to run the read-only repo scan",
      );
    });

  const handleDecideApproval = (
    nonce: string,
    actionSha256: string,
    decision: "approve" | "reject",
  ) => {
    if (decision === "approve" && onApproveAction) {
      onApproveAction(nonce, actionSha256);
      return;
    }
    if (decision === "reject" && onRejectAction) {
      onRejectAction(nonce, actionSha256);
      return;
    }
    if (!snapshot) return;
    void runManual(async () => {
      const req = buildWaitDagApprovalRequest(snapshot.session_id, nonce, actionSha256, decision);
      const parsed = parseWaitDagSnapshot(
        await waitDagDecideApproval(req.sessionId, req.nonce, req.actionSha256, req.decision),
      );
      if (!parsed) throw new Error("Approval decision response failed validation");
      setSnapshot(parsed);
      onNotice?.(decision === "approve" ? "Approval recorded" : "Action rejected");
    }, true);
  };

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
            aria-label="Route C honesty badge"
            className={
              routeCBadge.nativeVerified
                ? `${pillBase} border-emerald-500/60 text-emerald-300`
                : routeCBadge.badge === "sandbox_verified_only"
                  ? `${pillBase} border-amber-500/60 text-amber-300`
                  : `${pillBase} border-ide-line text-ide-dim`
            }
          >
            {routeCBadge.label}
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

      {!staticMode && !inTauri && (
        <p
          role="status"
          aria-label="Shell runtime notice"
          className="rounded border border-amber-500/60 bg-ide-bg p-2 text-xs text-amber-300"
        >
          {fallbackOfflineNote()}
        </p>
      )}

      {!staticMode && (
        <div role="region" aria-label="Manual WaitDAG controls" className={cardClass}>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-ide-bright">Session &amp; Action Picker (manual only)</span>
            <span className={`${pillBase} border-ide-line text-ide-dim`}>No polling (CCR-5)</span>
          </div>

          <div className="flex flex-col gap-2">
            <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
              Session ID preset
              <select
                aria-label="Select WaitDAG session"
                value={pickedSessionId}
                disabled={busy}
                onChange={(e) => setPickedSessionId(e.target.value)}
                className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
              >
                {sessionOptions.map((sid) => (
                  <option key={sid} value={sid}>
                    {sid}
                  </option>
                ))}
              </select>
            </label>

            <div className="flex flex-wrap gap-1">
              <button
                type="button"
                disabled={!liveCanRun || busy}
                onClick={() => void handleLoadSessions()}
                className={btnBase}
              >
                Refresh sessions
              </button>
              <button
                type="button"
                disabled={!liveCanRun || busy}
                onClick={() => void handleLoadSnapshot(pickedSessionId)}
                className={btnBase}
              >
                Load session
              </button>
              <button
                type="button"
                disabled={!liveCanRun || busy}
                onClick={() => void handleImportRuntime()}
                className={btnBase}
              >
                Import from Runtime
              </button>
              <button
                type="button"
                disabled={!liveCanRun || busy}
                onClick={() => void handleRestoreCheckpoint()}
                className={btnBase}
              >
                Restore checkpoint
              </button>
              <button
                type="button"
                disabled={!liveCanRun || busy || snapshot === null}
                onClick={() => handleExportCheckpoint()}
                className={btnBase}
              >
                Export checkpoint
              </button>
              <button
                type="button"
                disabled={!liveCanRun || busy}
                onClick={() => void handleSelectNext()}
                className={btnBase}
              >
                Select next (CCR-1)
              </button>
              <button
                type="button"
                disabled={!liveCanRun || busy}
                onClick={() => void handleRepoWizard()}
                className={btnBase}
              >
                Scan repo (read-only)
              </button>
            </div>

            <div role="group" aria-label="Preset wake events" className="flex flex-wrap items-center gap-1">
              <span className="text-[11px] text-ide-dim">Wake event:</span>
              {wakeEvents.map((ev) => (
                <button
                  key={ev}
                  type="button"
                  disabled={!liveCanRun || busy}
                  onClick={() => void handleWakeEvent(ev)}
                  className={btnBase}
                >
                  {ev}
                </button>
              ))}
            </div>

            {restoreStatus && (
              <p
                role="status"
                aria-label="WaitDAG checkpoint status"
                className="rounded border border-emerald-500/60 bg-ide-bg px-2 py-1 text-xs text-emerald-300"
              >
                {restoreStatus}
              </p>
            )}

            {statusError && (
              <p
                role="alert"
                aria-label="WaitDAG status error"
                className={
                  statusError === UNIFORM_NOT_FOUND_TEXT
                    ? "rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-dim"
                    : "rounded border border-red-500/60 bg-ide-bg px-2 py-1 text-xs text-red-300"
                }
              >
                {statusError}
              </p>
            )}

            {snapshot && (
              <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-ide-dim">Active Session</dt>
                <dd className="break-all font-mono text-ide-bright">{snapshot.session_id}</dd>
                <dt className="text-ide-dim">Next Non-Interrupting</dt>
                <dd className="break-all font-mono text-ide-bright">
                  {snapshot.selection.selected_subtask_id ?? "None ready"}
                </dd>
                <dt className="text-ide-dim">Skipped Interrupting</dt>
                <dd className="text-ide-bright">{snapshot.selection.skipped_interrupting}</dd>
                <dt className="text-ide-dim">Timers</dt>
                <dd className="text-ide-bright">
                  {snapshot.active_timers} active / {snapshot.timers.length} total (cap {snapshot.timer_cap})
                </dd>
              </dl>
            )}
          </div>
        </div>
      )}

      {/* CCR-3 picker-first section filter chips (no free-text boxes). */}
      <nav aria-label="Panel section picker" className="flex flex-wrap gap-1">
        {(
          [
            ["all", "All"],
            ["wizard", "Repo Wizard"],
            ["advisor", "Dual-Lane / KV"],
            ["templates", "Templates"],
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
            {routeCBadge.badge !== null && (
              <span
                role="status"
                aria-label="Verification status badge"
                className={
                  routeCBadge.nativeVerified
                    ? `${pillBase} border-emerald-500/60 text-emerald-300`
                    : `${pillBase} border-amber-500/60 text-amber-300`
                }
              >
                {routeCBadge.label}
              </span>
            )}
          </div>

          {routeCBadge.downgradedWarning && (
            <p
              role="alert"
              aria-label="Route C honesty downgrade warning"
              className="mb-2 rounded border border-amber-500/60 bg-ide-bg px-2 py-1 text-xs text-amber-300"
            >
              {routeCBadge.downgradedWarning}
            </p>
          )}

          {effectiveHealth !== null && (
            <dl className="mb-2 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
              <dt className="text-ide-dim">Health Risk</dt>
              <dd className="text-ide-bright">{effectiveHealth.risk_level}</dd>
              <dt className="text-ide-dim">Files / Dirs</dt>
              <dd className="text-ide-bright">
                {effectiveHealth.file_count} files, {effectiveHealth.dir_count} dirs
              </dd>
              <dt className="text-ide-dim">Writes</dt>
              <dd className="text-ide-bright">
                {effectiveHealth.files_written} (mutates_workspace: false)
              </dd>
              <dt className="text-ide-dim">Scan Note</dt>
              <dd className="break-words text-ide-bright">{effectiveHealth.summary_line}</dd>
            </dl>
          )}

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

      {(viewSection === "all" || viewSection === "advisor") && (
        <div role="region" aria-label="Dual-Lane and Hardware/KV Advisor" className={cardClass}>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-ide-bright">Dual-Lane &amp; Hardware/KV Advisor</span>
            <span
              role="status"
              aria-label="Dual-Lane gate status"
              className={
                advisorView.laneError === null && advisorView.kvError === null
                  ? `${pillBase} border-emerald-500/60 text-emerald-300`
                  : `${pillBase} border-amber-500/60 text-amber-300`
              }
            >
              {advisorView.laneError === null && advisorView.kvError === null
                ? "Advisor Ready (default_enabled: false)"
                : "Action Blocked / Warning"}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
              Inference Lane
              <select
                aria-label="Select inference lane"
                value={selectedLane}
                onChange={(e) => setSelectedLane(e.target.value as InferenceLane)}
                className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
              >
                {LANE_PICKER_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
              RAM / VRAM Tier
              <select
                aria-label="Select RAM tier"
                value={selectedTierId}
                onChange={(e) => setSelectedTierId(e.target.value as RamTierPresetId)}
                className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
              >
                {RAM_TIER_PICKER_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
              Workload
              <select
                aria-label="Select workload"
                value={selectedWorkload}
                onChange={(e) => setSelectedWorkload(e.target.value as IdeWorkload)}
                className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
              >
                {WORKLOAD_PICKER_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
              Model Hint
              <select
                aria-label="Select model hint"
                value={selectedModelHint}
                onChange={(e) => setSelectedModelHint(e.target.value)}
                className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
              >
                {MODEL_HINT_OPTIONS.map((opt) => (
                  <option key={opt.id || "default"} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
              KV Quantization
              <select
                aria-label="Select KV quantization"
                value={selectedKvQuant}
                onChange={(e) => setSelectedKvQuant(e.target.value as "auto" | KvQuantChoice)}
                className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
              >
                {KV_QUANT_PICKER_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            {selectedLane === "shared_prefix_multi_agent_swarm" && (
              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                Swarm Agents (4-64)
                <select
                  aria-label="Select swarm agent count"
                  value={selectedSwarmAgents}
                  onChange={(e) => setSelectedSwarmAgents(Number(e.target.value))}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
                >
                  {SWARM_AGENT_COUNT_OPTIONS.map((count) => (
                    <option key={count} value={count}>
                      {count} agents
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>

          {selectedLane === "shared_prefix_multi_agent_swarm" && (
            <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                Swarm Workload
                <select
                  aria-label="Select swarm workload"
                  value={selectedSwarmWorkload}
                  onChange={(e) => setSelectedSwarmWorkload(e.target.value as SwarmWorkload)}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
                >
                  {SWARM_WORKLOAD_PICKER_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                Blood Companion Version (requires &gt;= 0.0.30)
                <select
                  aria-label="Select Blood compiler version"
                  value={selectedBloodVersion}
                  disabled={!enableBloodCompanion}
                  onChange={(e) => setSelectedBloodVersion(e.target.value)}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright disabled:opacity-50"
                >
                  {BLOOD_VERSION_PICKER_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          )}

          <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-ide-dim">
            <label className="inline-flex items-center gap-1">
              <input
                type="checkbox"
                checked={enableLastKvOptIn}
                onChange={(e) => setEnableLastKvOptIn(e.target.checked)}
              />
              LastKV opt-in (1.81, 2.50 penalty)
            </label>
            <label className="inline-flex items-center gap-1">
              <input
                type="checkbox"
                checked={enableLossyKvHelper}
                onChange={(e) => setEnableLossyKvHelper(e.target.checked)}
              />
              Preview KVBits helper (quarantined)
            </label>
            {selectedLane === "shared_prefix_multi_agent_swarm" && (
              <>
                <label className="inline-flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={enableBloodCompanion}
                    onChange={(e) => setEnableBloodCompanion(e.target.checked)}
                  />
                  llama.blood companion (opt-in)
                </label>
                <label className="inline-flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={netSealEnabled}
                    onChange={(e) => setNetSealEnabled(e.target.checked)}
                  />
                  .Net seal enabled
                </label>
                <label className="inline-flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={loopbackAuthEnabled}
                    onChange={(e) => setLoopbackAuthEnabled(e.target.checked)}
                  />
                  Loopback auth enabled
                </label>
              </>
            )}
          </div>

          {advisorView.kvAdvice !== null && advisorView.fourBucketSummary !== null && (
            <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
              <dt className="text-ide-dim">Recommended Model</dt>
              <dd className="break-words text-ide-bright">{advisorView.kvAdvice.recommended_model}</dd>
              <dt className="text-ide-dim">KV / Max Context</dt>
              <dd className="text-ide-bright">
                {advisorView.kvAdvice.recommended_kv_quant} ·{" "}
                {advisorView.kvAdvice.recommended_max_context_tokens.toLocaleString()} tokens
              </dd>
              <dt className="text-ide-dim">4-Bucket KV</dt>
              <dd className="font-mono text-ide-bright">
                weights {advisorView.fourBucketSummary.weights} · ssm{" "}
                {advisorView.fourBucketSummary.ssm} · hot_kv{" "}
                {advisorView.fourBucketSummary.hotKv} · cold_ssd{" "}
                {advisorView.fourBucketSummary.coldSsd}
              </dd>
              <dt className="text-ide-dim">FLM-05 Floor</dt>
              <dd className="text-ide-bright">1 GiB free OS RAM required (ok)</dd>
              {advisorView.kvAdvice.recommended_offload_flags.length > 0 && (
                <>
                  <dt className="text-ide-dim">Offload Flags</dt>
                  <dd className="break-all font-mono text-ide-bright">
                    {advisorView.kvAdvice.recommended_offload_flags.join(" ")}
                  </dd>
                </>
              )}
            </dl>
          )}

          {advisorView.warnings.length > 0 && (
            <ul
              aria-label="Advisor warnings"
              className="mt-2 list-disc space-y-1 rounded border border-amber-500/60 bg-ide-bg py-1.5 pl-5 pr-2 text-xs text-amber-300"
            >
              {advisorView.warnings.map((warning) => (
                <li key={warning} className="break-words">
                  {warning}
                </li>
              ))}
            </ul>
          )}

          <div
            role="region"
            aria-label="Pre-Download Physics and AirLLM-Trap Check"
            className="mt-3 border-t border-ide-line pt-2"
          >
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-ide-bright">
                Pre-Download Physics &amp; AirLLM-Trap Check (NXH-W12-03)
              </span>
              {physicsReport !== null ? (
                <span
                  role="status"
                  aria-label="Pre-Download physics verdict"
                  className={
                    physicsReport.recommended_runner === "blocked_insufficient_disk"
                      ? `${pillBase} border-red-500/60 text-red-300`
                      : physicsReport.airllm_trap_flagged
                        ? `${pillBase} border-amber-500/60 text-amber-300`
                        : `${pillBase} border-emerald-500/60 text-emerald-300`
                  }
                >
                  {physicsReport.recommended_runner === "blocked_insufficient_disk"
                    ? "Blocked: Disk Split < 2x"
                    : physicsReport.fits_in_free_ram
                      ? "RAM-Fit Bypass (No GPU Stream)"
                      : physicsReport.offline_batch_only
                        ? "Offline FlexGen Batch (CCR-1)"
                        : physicsReport.airllm_trap_flagged
                          ? "AirLLM Trap Flagged"
                          : "Sparse-MoE Streaming"}
                </span>
              ) : (
                <span role="alert" className={`${pillBase} border-red-500/60 text-red-300`}>
                  Invalid physics preset
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                Model Preset (CCR-3)
                <select
                  aria-label="Select pre-download model preset"
                  value={physicsModelPresetId}
                  onChange={(e) => setPhysicsModelPresetId(e.target.value as PreDownloadModelPresetId)}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
                >
                  {PRE_DOWNLOAD_MODEL_PRESETS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                Hardware Preset (CCR-3)
                <select
                  aria-label="Select pre-download hardware preset"
                  value={physicsHwPresetId}
                  onChange={(e) => setPhysicsHwPresetId(e.target.value as PreDownloadHwPresetId)}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
                >
                  {PRE_DOWNLOAD_HW_PRESETS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                Execution Mode
                <select
                  aria-label="Select pre-download execution mode"
                  value={physicsMode}
                  onChange={(e) => setPhysicsMode(e.target.value as DownloadRunMode)}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
                >
                  {PRE_DOWNLOAD_MODE_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
                FlexGen Batch Size
                <select
                  aria-label="Select FlexGen batch size"
                  value={physicsBatchSize}
                  disabled={physicsMode !== "offline_flexgen_batch"}
                  onChange={(e) => setPhysicsBatchSize(Number(e.target.value))}
                  className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright disabled:opacity-50"
                >
                  {PRE_DOWNLOAD_BATCH_SIZE_OPTIONS.map((b) => (
                    <option key={b} value={b}>
                      B={b}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <label className="mt-2 inline-flex items-center gap-1 text-[11px] text-ide-dim">
              <input
                type="checkbox"
                checked={physicsSparseEngine}
                onChange={(e) => setPhysicsSparseEngine(e.target.checked)}
              />
              Engine supports sparse per-expert loading (Deltafin / Colibri style)
            </label>

            {physicsReport !== null && (
              <>
                <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
                  <dt className="text-ide-dim">Q1 RAM Fit</dt>
                  <dd className="text-ide-bright">
                    {physicsReport.fits_in_free_ram
                      ? "Yes — bypass GPU streaming (PR #324)"
                      : "No — diskbound streaming required"}
                  </dd>
                  <dt className="text-ide-dim">Q2 T_tok Floor</dt>
                  <dd className="font-mono text-ide-bright">
                    {physicsReport.t_tok_floor_secs.toFixed(1)} s/tok ·{" "}
                    {formatDurationCompact(physicsReport.total_time_secs)} for{" "}
                    {PRE_DOWNLOAD_DEFAULT_TARGET_TOKENS} tok (bus: {physicsReport.bottleneck_bus.toUpperCase()}{" "}
                    {(physicsReport.bottleneck_bandwidth_bps / 1_000_000_000).toFixed(2)} GB/s)
                  </dd>
                  <dt className="text-ide-dim">Q2 2x Split Disk</dt>
                  <dd className="font-mono text-ide-bright">
                    {formatSiBytes(physicsReport.required_split_disk_bytes)} required{" "}
                    {physicsReport.disk_split_sufficient ? "(fits)" : "(insufficient)"}
                  </dd>
                  <dt className="text-ide-dim">Q3 Stream Bytes</dt>
                  <dd className="font-mono text-ide-bright">
                    {formatSiBytes(physicsReport.effective_stream_bytes)} / tok
                    {physicsReport.sparse_expert_warning ? " (full MoE penalty)" : ""}
                  </dd>
                  <dt className="text-ide-dim">Q4 Mode</dt>
                  <dd className="text-ide-bright">
                    {physicsReport.offline_batch_only
                      ? `Offline FlexGen batch (~${physicsReport.amortized_t_tok_secs.toFixed(2)} s/tok amortized at B=${physicsBatchSize})`
                      : "Interactive chat (foreground)"}
                  </dd>
                </dl>

                {physicsReport.warnings.length > 0 && (
                  <ul
                    aria-label="Pre-Download physics warnings"
                    className="mt-2 list-disc space-y-1 rounded border border-amber-500/60 bg-ide-bg py-1.5 pl-5 pr-2 text-xs text-amber-300"
                  >
                    {physicsReport.warnings.map((warning) => (
                      <li key={warning} className="break-words">
                        {warning}
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {(viewSection === "all" || viewSection === "templates") && (
        <div role="region" aria-label="Opt-in starter-pack prompt templates" className={cardClass}>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-ide-bright">
              Starter-Pack Prompt Templates (MIT / Apache opt-in)
            </span>
            <span className={`${pillBase} border-ide-line text-ide-dim`}>
              default_enabled: false · NTI-69 required
            </span>
          </div>

          <label className="flex flex-col gap-1 text-[11px] text-ide-dim">
            Choose template to inspect (no download or exec)
            <select
              aria-label="Select starter-pack prompt template"
              value={selectedTemplateId}
              onChange={(e) => setSelectedTemplateId(e.target.value)}
              className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-xs text-ide-bright"
            >
              <option value="">None selected (all disabled by default)</option>
              {starterTemplates.map((tmpl) => (
                <option key={tmpl.id} value={tmpl.id}>
                  {tmpl.title} ({tmpl.spdx_license})
                </option>
              ))}
            </select>
          </label>

          {selectedTemplate !== null && (
            <div className="mt-2 flex flex-col gap-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`${pillBase} border-emerald-500/60 text-emerald-300`}>
                  SPDX: {selectedTemplate.spdx_license}
                </span>
                <span className={`${pillBase} border-ide-line text-ide-dim`}>
                  auto_download: false
                </span>
                <span className={`${pillBase} border-amber-500/60 text-amber-300`}>
                  {templatePendingApproval
                    ? "Pending NTI-69 approval"
                    : "Disabled (opt-in only)"}
                </span>
              </div>

              <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-ide-dim">Repository</dt>
                <dd className="break-all font-mono text-ide-bright">
                  {selectedTemplate.repo_slug}
                </dd>
                <dt className="text-ide-dim">Source URL</dt>
                <dd className="break-all font-mono text-ide-bright">
                  {selectedTemplate.upstream_url}
                </dd>
                <dt className="text-ide-dim">Category</dt>
                <dd className="text-ide-bright">{selectedTemplate.category}</dd>
                <dt className="text-ide-dim">Summary</dt>
                <dd className="break-words text-ide-bright">
                  {selectedTemplate.prompt_summary}
                </dd>
              </dl>

              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  disabled={templatePendingApproval}
                  onClick={() => {
                    setPendingNti69Templates((prev) => ({
                      ...prev,
                      [selectedTemplate.id]: true,
                    }));
                    onNotice?.(
                      `Queued ${selectedTemplate.id} for NTI-69 approval (0 downloads, 0 shell execs).`,
                    );
                  }}
                  className={btnBase}
                >
                  Request Opt-In (NTI-69 approval)
                </button>
                {templatePendingApproval && (
                  <button
                    type="button"
                    onClick={() => {
                      setPendingNti69Templates((prev) => {
                        const next = { ...prev };
                        delete next[selectedTemplate.id];
                        return next;
                      });
                      onNotice?.(`Cancelled opt-in request for ${selectedTemplate.id}.`);
                    }}
                    className={btnBase}
                  >
                    Keep Disabled
                  </button>
                )}
              </div>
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
            <p className="text-ide-dim">
              {snapshot?.last_approval_decision
                ? `No pending approval cards (last decision: ${snapshot.last_approval_decision}).`
                : "No pending approval cards."}
            </p>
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
                <span className="break-all font-mono">Nonce: {approvalCard.nonce}</span>
                <span>
                  {approvalExpired
                    ? `Expired (epoch ${approvalCard.expires_at_epoch_s})`
                    : `Expires at epoch ${approvalCard.expires_at_epoch_s}`}
                </span>
              </div>

              {(onApproveAction || onRejectAction || liveCanRun) && (
                <div className="flex flex-wrap gap-1.5">
                  {(onApproveAction || liveCanRun) && (
                    <button
                      type="button"
                      disabled={busy || approvalExpired}
                      onClick={() =>
                        handleDecideApproval(
                          approvalCard.nonce,
                          approvalCard.action_sha256,
                          "approve",
                        )
                      }
                      className="rounded bg-ide-accent px-2.5 py-1 text-xs font-medium text-white disabled:opacity-50"
                    >
                      Approve Exact Raw Command
                    </button>
                  )}
                  {(onRejectAction || liveCanRun) && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        handleDecideApproval(
                          approvalCard.nonce,
                          approvalCard.action_sha256,
                          "reject",
                        )
                      }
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

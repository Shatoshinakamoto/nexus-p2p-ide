/**
 * tests/waitDagHandoff.test.ts -- unit tests for src/lib/waitDagHandoff.ts (run with `npm test`).
 * Covers shell detection, input validation, uniform "Not found" handling, request builders,
 * and strict IPC response parsing including fail-closed NTI-69 and read-only Repo Wizard invariants.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildWaitDagApprovalRequest,
  buildWaitDagWakeRequest,
  fallbackOfflineNote,
  formatRestoreSummary,
  formatTimerBudget,
  isTauriShell,
  isUniformNotFoundError,
  MAX_WAIT_SUBTASKS,
  orderedApprovalLines,
  parseRepoWizardSnapshot,
  parseWaitDagRestoreReport,
  parseWaitDagSessionList,
  parseWaitDagSnapshot,
  UNIFORM_NOT_FOUND_TEXT,
  validateSessionId,
  validateWakeEvent,
  verificationBadgeLabel,
} from "../src/lib/waitDagHandoff.ts";

const SHA = "a".repeat(64);

function validSnapshot() {
  return {
    session_id: "sess-alpha-01",
    active_timers: 1,
    timer_cap: 32,
    max_timer_secs: 900,
    timers: [
      {
        timer_id: "t-ci-build",
        duration_secs: 300,
        remaining_secs: 180,
        wake_on: ["ci_build_done"],
        active: true,
      },
    ],
    subtasks: [
      {
        subtask_id: "sub-ready-docs",
        kind: "dag_route",
        depends_on: [],
        blocked_by_timers: [],
        priority: 50,
        interrupts_foreground: false,
        completed: false,
      },
    ],
    selection: {
      selected_subtask_id: "sub-ready-docs",
      skipped_interrupting: 1,
    },
    summaries: [
      {
        run_id: "blood-run-01",
        repo_name: "nexus-blood",
        verification_badge: "sandbox_verified_only",
        passed_check_count: 2,
        native_ready: false,
        mutates_workspace: false,
        mutation_count: 0,
        summary_line: "nexus-blood [sandbox_verified_only] -- 2 checks passed",
        pending_timer_count: 1,
      },
    ],
    approval_card: {
      schema: "nexus.approval_nti69.v1",
      raw_action_first: true,
      primary_display_raw_action: "rm -rf ./tmp-build",
      untrusted_model_summary_label: "untrusted_model_summary",
      untrusted_model_summary: "Removes temporary build output.",
      action_sha256: SHA,
      nonce: "n-001",
      expires_at_epoch_s: 1_893_456_000,
    },
    last_approval_decision: null,
    ledger: {
      mode: "free_local",
      wallet_count: 0,
      total_units_decimal: "0",
    },
    repo_health: {
      scanned_entries: 12,
      file_count: 10,
      dir_count: 2,
      symlink_entries_skipped: 0,
      large_file_count: 0,
      total_bytes: 2048,
      has_readme: true,
      has_license: true,
      has_manifest: true,
      has_ci_config: true,
      truncated: false,
      mutates_workspace: false,
      files_written: 0,
      risk_level: "low",
      risk_flags: [],
      summary_line: "Read-only scan: 10 files, 2 dirs, 0 symlinks skipped, 0 writes",
    },
    wake_event_presets: ["ci_build_done", "scrape_ready", "bad event!"],
    updated_at_epoch_s: 1_800_000_000,
  };
}

test("isTauriShell and honest fallback note", () => {
  assert.equal(isTauriShell(undefined), false);
  assert.equal(isTauriShell({}), false);
  assert.equal(isTauriShell({ __TAURI_INTERNALS__: {} }), true);
  assert.match(fallbackOfflineNote(), /Tauri desktop shell/i);
  assert.match(fallbackOfflineNote(), /no mock data/i);
});

test("validates session ids, wake events, and uniform Not found errors", () => {
  assert.equal(validateSessionId("sess-alpha_01.v2"), "sess-alpha_01.v2");
  for (const bad of ["", "../etc", "a/b", "a\\b", "a b", "a;b", "x".repeat(97)]) {
    assert.equal(validateSessionId(bad), null, bad);
  }
  assert.equal(validateWakeEvent("ci_build_done"), "ci_build_done");
  for (const bad of ["", "a/b", "a b", "ev;rm", "x".repeat(65)]) {
    assert.equal(validateWakeEvent(bad), null, bad);
  }
  assert.equal(isUniformNotFoundError(UNIFORM_NOT_FOUND_TEXT), true);
  assert.equal(isUniformNotFoundError(new Error("Not found")), true);
  assert.equal(isUniformNotFoundError(new Error("Other tenant")), false);
  assert.equal(isUniformNotFoundError("not found"), false);
});

test("request builders validate wake and NTI-69 approval inputs", () => {
  assert.deepEqual(buildWaitDagWakeRequest("sess-1", "ci_build_done"), {
    sessionId: "sess-1",
    event: "ci_build_done",
  });
  assert.throws(() => buildWaitDagWakeRequest("../x", "ci_build_done"), /Invalid session id/);
  assert.throws(() => buildWaitDagWakeRequest("sess-1", "bad event"), /Invalid wake event/);

  assert.deepEqual(buildWaitDagApprovalRequest("sess-1", "n-1", SHA.toUpperCase(), "approve"), {
    sessionId: "sess-1",
    nonce: "n-1",
    actionSha256: SHA,
    decision: "approve",
  });
  assert.throws(() => buildWaitDagApprovalRequest("sess-1", "", SHA, "approve"), /nonce/);
  assert.throws(() => buildWaitDagApprovalRequest("sess-1", "n-1", "xyz", "reject"), /digest/);
  assert.throws(
    () => buildWaitDagApprovalRequest("sess-1", "n-1", SHA, "maybe" as never),
    /decision/,
  );
});

test("parseWaitDagSnapshot enforces schema, NTI-69, sandbox badge, and read-only invariants", () => {
  const parsed = parseWaitDagSnapshot(validSnapshot());
  assert.ok(parsed);
  assert.equal(parsed.session_id, "sess-alpha-01");
  assert.deepEqual(parsed.wake_event_presets, ["ci_build_done", "scrape_ready"]);

  // Reject spoofed sandbox-to-native promotion.
  const spoofedBadge = validSnapshot();
  spoofedBadge.summaries[0].native_ready = true;
  assert.equal(parseWaitDagSnapshot(spoofedBadge), null);

  // Reject NTI-69 cards without raw_action_first or untrusted label.
  const badCard = validSnapshot();
  (badCard.approval_card as Record<string, unknown>).raw_action_first = false;
  assert.equal(parseWaitDagSnapshot(badCard), null);

  const badLabel = validSnapshot();
  (badLabel.approval_card as Record<string, unknown>).untrusted_model_summary_label = "trusted";
  assert.equal(parseWaitDagSnapshot(badLabel), null);

  // Reject mutating Repo Wizard summary or health payload.
  const mutating = validSnapshot();
  (mutating.summaries[0] as Record<string, unknown>).mutation_count = 1;
  assert.equal(parseWaitDagSnapshot(mutating), null);

  const mutatingHealth = validSnapshot();
  (mutatingHealth.repo_health as Record<string, unknown>).mutates_workspace = true;
  assert.equal(parseWaitDagSnapshot(mutatingHealth), null);

  // Reject non-finite numbers and bad session id.
  const badNum = validSnapshot();
  badNum.updated_at_epoch_s = Number.NaN;
  assert.equal(parseWaitDagSnapshot(badNum), null);
});

test("parseWaitDagSessionList and parseRepoWizardSnapshot reject malformed shapes", () => {
  const list = parseWaitDagSessionList([
    {
      session_id: "sess-alpha-01",
      active_timer_count: 1,
      subtask_count: 3,
      has_pending_approval: false,
      verification_badge: "sandbox_verified_only",
      updated_at_epoch_s: 1_800_000_000,
    },
  ]);
  assert.ok(list);
  assert.equal(list.length, 1);
  assert.equal(parseWaitDagSessionList([{ session_id: "../escape" }]), null);

  const snap = validSnapshot();
  const wizard = parseRepoWizardSnapshot({
    health: snap.repo_health,
    workspace_handoff: snap.summaries[0],
    ledger: snap.ledger,
  });
  assert.ok(wizard);
  assert.equal(wizard.health?.files_written, 0);
  assert.equal(
    parseRepoWizardSnapshot({
      health: { ...snap.repo_health, files_written: 1 },
      workspace_handoff: null,
      ledger: snap.ledger,
    }),
    null,
  );
});

test("view helpers keep raw command first and label sandbox-only honestly", () => {
  assert.equal(
    verificationBadgeLabel("sandbox_verified_only"),
    "Sandbox Verified Only (not native)",
  );
  assert.equal(verificationBadgeLabel("verified_native"), "Verified Native");
  assert.equal(formatTimerBudget(3), "3 / 32 wait timers (max 900s each)");
  assert.equal(formatTimerBudget(-5), "0 / 32 wait timers (max 900s each)");

  const card = validSnapshot().approval_card;
  const lines = orderedApprovalLines(card as Parameters<typeof orderedApprovalLines>[0]);
  assert.equal(lines[0].heading, "Raw Command (Authoritative)");
  assert.equal(lines[0].text, "rm -rf ./tmp-build");
  assert.equal(lines[1].heading, "Untrusted Model Summary");
  assert.equal(lines[2].heading, "SHA-256 Digest");
});

test("parseWaitDagRestoreReport enforces idempotency, timer cap, and subtask cap", () => {
  const snap = validSnapshot();
  const restored = parseWaitDagRestoreReport({
    snapshot: snap,
    transitions_applied: 2,
    idempotent_noop: false,
    active_timer_count: 1,
    woken_timer_count: 0,
  });
  assert.ok(restored);
  assert.equal(restored.idempotent_noop, false);
  assert.match(formatRestoreSummary(restored), /Restored sess-alpha-01/);
  assert.match(formatRestoreSummary(restored), /1 active timer/);

  const noop = parseWaitDagRestoreReport({
    snapshot: snap,
    transitions_applied: 0,
    idempotent_noop: true,
    active_timer_count: 1,
    woken_timer_count: 0,
  });
  assert.ok(noop);
  assert.equal(formatRestoreSummary(noop), "Checkpoint already current (0 duplicate transitions)");

  // Inconsistent idempotent_noop vs transitions_applied rejected.
  assert.equal(
    parseWaitDagRestoreReport({
      snapshot: snap,
      transitions_applied: 1,
      idempotent_noop: true,
      active_timer_count: 1,
      woken_timer_count: 0,
    }),
    null,
  );
  // Active timer cap (> 32) rejected.
  assert.equal(
    parseWaitDagRestoreReport({
      snapshot: { ...snap, active_timers: 33 },
      transitions_applied: 1,
      idempotent_noop: false,
      active_timer_count: 33,
      woken_timer_count: 0,
    }),
    null,
  );
  // Subtask cap (> 128) rejected.
  const tooManySubtasks = Array.from({ length: MAX_WAIT_SUBTASKS + 1 }, (_, i) => ({
    subtask_id: `sub-${i}`,
    kind: "dag_route",
    depends_on: [],
    blocked_by_timers: [],
    priority: 1,
    interrupts_foreground: false,
    completed: false,
  }));
  assert.equal(
    parseWaitDagRestoreReport({
      snapshot: { ...snap, subtasks: tooManySubtasks },
      transitions_applied: 1,
      idempotent_noop: false,
      active_timer_count: 1,
      woken_timer_count: 0,
    }),
    null,
  );
});

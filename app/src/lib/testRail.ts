/**
 * testRail.ts -- the state behind the test rail (plan SHP-8, docs/features/test-rail.md).
 *
 * Purpose: collects the updates of one run (tests that ended) and its end. No React, so it is unit-tested.
 * Trust boundary: names and counts come from the output of the program under test (untrusted, self-reported). They never
 * change the verdict, which is made from the command's result alone.
 * Security: the shell caps the tests of a run (5000); the view shows at most FAILED_SHOWN + OTHERS_SHOWN rows (CWE-400).
 */
import type { RailTest, RailUpdate, RunResult } from "../ipc.ts";

/** One run in the rail. */
export interface RailRun {
  /** Tells runs apart, so a late update of an older run is not mixed in. */
  key: number;
  /** What runs ("pytest tests" or the command). */
  title: string;
  /** Tests were asked for (the rail shows even while it is empty), not just a command. */
  tests: boolean;
  /** The runner sends output while the program runs; false for the gateway, which sends it at the end. */
  live: boolean;
  list: RailTest[];
  passed: number;
  failed: number;
  skipped: number;
  more: boolean;
  /** Null while the run goes on. */
  verdict: { ok: boolean; text: string } | null;
}

export const FAILED_SHOWN = 200;
export const OTHERS_SHOWN = 200;

export const railStart = (key: number, title: string, tests: boolean, live: boolean): RailRun =>
  ({ key, title, tests, live, list: [], passed: 0, failed: 0, skipped: 0, more: false, verdict: null });

/** The rail with one update added. Ids count up from 0, so the list is indexed by them. */
export function railAdd(r: RailRun, u: RailUpdate): RailRun {
  const list = r.list.slice();
  for (const t of u.tests) if (t.id <= list.length) list[t.id] = t;
  return { ...r, list, passed: u.passed, failed: u.failed, skipped: u.skipped, more: u.more };
}

/** The result in words, from how the command ended. SECURITY: never from the test lines, which a program can print. */
export function verdictOf(r: RunResult): { ok: boolean; text: string } {
  if (r.error) return { ok: false, text: `Could not run: ${r.error}` };
  if (r.timed_out) return { ok: false, text: "Stopped: the time limit was reached" };
  return r.exit_code === 0 ? { ok: true, text: "Passed (exit code 0)" } : { ok: false, text: `Failed (exit code ${r.exit_code ?? "none"})` };
}

/** One line when the list and the exit status do not say the same, else "". */
export function railNote(r: RailRun): string {
  if (!r.verdict) return "";
  if (r.list.length === 0) return "No test results were recognised in the output. The exit code decides.";
  if (r.verdict.ok && r.failed > 0) return "The output names failed tests, but the command ended with exit code 0. The exit code decides.";
  if (!r.verdict.ok && r.failed === 0) return "No failed test was recognised, but the command did not pass. The exit code decides; see the output.";
  return "";
}

/** The rows to show: failed tests first, then the newest others. `hidden` counts what is left out. */
export function railRows(r: RailRun): { failed: RailTest[]; others: RailTest[]; hidden: number } {
  const failed = r.list.filter((t) => t.state === "failed").slice(0, FAILED_SHOWN);
  const others = r.list.filter((t) => t.state !== "failed").slice(-OTHERS_SHOWN).reverse();
  return { failed, others, hidden: r.list.length - failed.length - others.length };
}

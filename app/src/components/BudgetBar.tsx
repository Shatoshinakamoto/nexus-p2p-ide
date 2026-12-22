/**
 * BudgetBar.tsx -- the Agent chat task's budget (plan SHP-14, docs/features/task-budgets.md), above the message box.
 *
 * Purpose: the person sets optional limits on turns, tokens and seconds for Agent turns (Tools on). The shell reserves
 * one turn before each turn is dispatched, gives it back when the gateway refuses the turn, and counts the turn's
 * estimated tokens and its seconds afterwards. At a limit the budget pauses and the next turn is refused; only the
 * person extends the limits and resumes here.
 *
 * Trust boundary: the limits are typed by the person and range-checked again in the shell (CWE-20). Counts come from
 * the shell; everything is rendered as React text (CWE-79).
 * Security: extend and resume exist only in this person's UI; agents have no tool for them (NIST AC-6).
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { Gauge } from "lucide-react";
import { budgetExtend, budgetGet, budgetPause, budgetResume, budgetSet, type BudgetLimits, type BudgetView } from "../ipc.ts";

interface Props {
  /** Changes after every agent turn, so the counts reload. */
  refreshTick: number;
  /** An answer is coming in (the budget cannot be replaced meanwhile). */
  busy: boolean;
  onNotice: (m: string) => void;
}

/** "" -> null; otherwise the whole number typed (the shell checks the range). */
const num = (s: string): number | null => (s.trim() === "" ? null : Number(s));
const digits = (s: string) => s.replace(/[^0-9]/g, "").slice(0, 10);

/** "2 of 5 turns" or "2 turns" when that axis has no limit. */
const axis = (spent: number, limit: number | null, unit: string, about = false) =>
  `${about ? "about " : ""}${spent}${limit !== null ? ` of ${limit}` : ""} ${unit}`;

export function BudgetBar({ refreshTick, busy, onNotice }: Props) {
  const [b, setB] = useState<BudgetView | null>(null);
  const [open, setOpen] = useState(false);
  const [lim, setLim] = useState({ turns: "", tokens: "", seconds: "" });
  const [more, setMore] = useState({ turns: "", tokens: "", seconds: "" });

  const load = useCallback(async () => {
    try { setB(await budgetGet()); } catch { setB(null); }
  }, []);
  useEffect(() => { void load(); }, [load, refreshTick]);

  const run = async (f: () => Promise<BudgetView>, done?: string) => {
    try { setB(await f()); if (done) onNotice(done); } catch (e) { onNotice((e as Error).message); }
  };
  const limits = (v: typeof lim): BudgetLimits => ({ turns: num(v.turns), tokens: num(v.tokens), seconds: num(v.seconds) });

  const status = !b || !b.set
    ? "No budget"
    : [axis(b.spent.turns, b.limits.turns, "turns"), axis(b.spent.tokens, b.limits.tokens, "tokens", true), axis(b.spent.seconds, b.limits.seconds, "s")].join(" · ");

  return (
    <section aria-label="Task budget" className="flex shrink-0 flex-col gap-1 border-t border-ide-line px-3 py-1 text-xs">
      <div className="flex items-center gap-1">
        <Gauge size={12} aria-hidden className="text-ide-dim" />
        <span className="min-w-0 flex-1 truncate text-ide-dim" data-testid="budget-status">{status}</span>
        {b?.set && !b.paused ? <button type="button" onClick={() => void run(budgetPause, "Budget paused")} className="rounded px-1 hover:bg-ide-hover">Pause</button> : null}
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="rounded px-1 hover:bg-ide-hover">{open ? "Hide budget" : "Budget"}</button>
      </div>
      {b?.set && b.paused ? (
        <div role="alert" aria-label="Budget paused" className="flex flex-col gap-1 rounded border border-[#cca700] bg-[#3a3000] p-1">
          <span className="text-ide-bright">
            {b.paused_by ? `Paused: the task used all its ${b.paused_by === "seconds" ? "time" : b.paused_by}. Extend the budget, then resume.` : "Paused by you. Resume to continue."}
          </span>
          <form className="flex flex-wrap items-center gap-1" onSubmit={(e) => { e.preventDefault(); void run(() => budgetExtend(limits(more)), "Budget extended").then(() => setMore({ turns: "", tokens: "", seconds: "" })); }}>
            <input aria-label="Extend turns" value={more.turns} inputMode="numeric" onChange={(e) => setMore({ ...more, turns: digits(e.target.value) })} placeholder="+ turns" className="w-16 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright" />
            <input aria-label="Extend tokens" value={more.tokens} inputMode="numeric" onChange={(e) => setMore({ ...more, tokens: digits(e.target.value) })} placeholder="+ tokens" className="w-20 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright" />
            <input aria-label="Extend seconds" value={more.seconds} inputMode="numeric" onChange={(e) => setMore({ ...more, seconds: digits(e.target.value) })} placeholder="+ seconds" className="w-20 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright" />
            <button type="submit" disabled={!more.turns && !more.tokens && !more.seconds} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover disabled:opacity-50">Extend</button>
            <button type="button" onClick={() => void run(budgetResume, "Budget resumed")} className="rounded bg-ide-accent px-1.5 text-white">Resume</button>
          </form>
        </div>
      ) : null}
      {open ? (
        <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void run(() => budgetSet(limits(lim)), limits(lim).turns === null && limits(lim).tokens === null && limits(lim).seconds === null ? "Budget cleared" : "Budget set"); }}>
          <div className="flex flex-wrap items-center gap-1">
            <input aria-label="Budget turns" value={lim.turns} inputMode="numeric" onChange={(e) => setLim({ ...lim, turns: digits(e.target.value) })} placeholder="turns" className="w-16 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright" />
            <input aria-label="Budget tokens" value={lim.tokens} inputMode="numeric" onChange={(e) => setLim({ ...lim, tokens: digits(e.target.value) })} placeholder="tokens" className="w-20 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright" />
            <input aria-label="Budget seconds" value={lim.seconds} inputMode="numeric" onChange={(e) => setLim({ ...lim, seconds: digits(e.target.value) })} placeholder="seconds" className="w-20 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright" />
            <button type="submit" disabled={busy} className="rounded bg-ide-accent px-1.5 text-white disabled:opacity-50">Set budget</button>
            {b?.set ? <button type="button" disabled={busy} onClick={() => void run(() => budgetSet({ turns: null, tokens: null, seconds: null }), "Budget cleared")} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover disabled:opacity-50">Clear budget</button> : null}
          </div>
          <p className="text-ide-dim">Limits for Agent turns (Tools on). Empty means no limit. Setting a budget starts counting from zero. Tokens are an estimate (about 4 characters each).</p>
        </form>
      ) : null}
    </section>
  );
}

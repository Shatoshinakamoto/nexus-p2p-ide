/**
 * OverlapSection.tsx -- overlap reports in the Source Control view (plan SHP-4, docs/features/overlap-reports.md): before
 * a commit, who else plans to touch the staged files; and the announced plans of every agent and window working in this
 * repository, across its worktrees. The person can announce a path (with an optional symbol), withdraw it, and drop the
 * plans of a window that is gone after a second click.
 *
 * A hint only: nothing here disables Commit.
 * Trust boundary: holder ids, folder names, paths and symbols were written by other agents and processes (untrusted);
 * React renders them as text, never HTML (CWE-79). What the person types is checked in the Rust core.
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { Users } from "lucide-react";
import { overlapAnnounce, overlapClear, overlapList, overlapStaged, overlapWithdraw, type OverlapHit, type PlanView } from "../ipc.ts";

interface Props {
  refreshTick: number;
  /** Changes whenever the staged files change, so the check runs again. */
  stagedKey: string;
  onNotice: (m: string) => void;
}

/** The path as shown: "" is the whole folder. */
const shown = (path: string, symbol: string | null) => (path === "" ? "(whole folder)" : path) + (symbol ? ` · ${symbol}` : "");
const who = (p: PlanView) => (p.person ? "you" : p.mine ? "this window's chat agent" : p.holder);
/** Most overlaps shown before "and N more". */
const SHOWN = 20;

export function OverlapSection({ refreshTick, stagedKey, onNotice }: Props) {
  const [plans, setPlans] = useState<PlanView[]>([]);
  const [hits, setHits] = useState<OverlapHit[]>([]);
  const [path, setPath] = useState("");
  const [symbol, setSymbol] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      const [p, h] = await Promise.all([overlapList(), stagedKey === "" ? [] : overlapStaged()]);
      setPlans(p);
      setHits(h);
    } catch (e) { onNotice((e as Error).message); }
  }, [onNotice, stagedKey]);
  useEffect(() => { void reload(); }, [reload, refreshTick]);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    try { await f(); } catch (e) { onNotice((e as Error).message); } finally { setBusy(false); void reload(); }
  };
  const announce = () => run(async () => {
    await overlapAnnounce(path.trim(), symbol.trim() || null);
    setPath("");
    setSymbol("");
  });
  const key = (p: PlanView) => `${p.holder}\u0000${p.tree}`;

  return (
    <section aria-label="Overlaps">
      {hits.length > 0 ? (
        <div role="status" className="mb-1 rounded border border-[#cca700] p-1 text-xs">
          <p className="text-ide-bright">Others plan to touch what you staged. You can still commit.</p>
          <ul aria-label="Staged overlaps">
            {hits.slice(0, SHOWN).map((h, i) => (
              <li key={i} className="break-words text-ide-dim">
                <span className="font-mono text-ide-bright">{h.path}</span>: {h.other.holder} in {h.other.tree_name} plans {shown(h.other.path, h.other.symbol)}
              </li>
            ))}
            {hits.length > SHOWN ? <li className="text-ide-dim">and {hits.length - SHOWN} more</li> : null}
          </ul>
        </div>
      ) : null}
      {/* Folded, so the list never pushes the staged files away from the Commit button. */}
      <details>
        <summary className="cursor-pointer text-[11px] uppercase tracking-wide text-ide-dim">
          <Users size={12} aria-hidden className="mr-1 inline" />Plans in this repository ({plans.length})
          {plans.some((p) => p.clash) ? <strong className="text-[#cca700]"> · overlap</strong> : null}
        </summary>
        <p className="text-xs text-ide-dim">Say what you will work on, so agents in other worktrees see it. A hint only; a plan ends after 4 hours.</p>
        <div className="mt-1 flex flex-wrap gap-1">
          <input aria-label="Planned path" value={path} maxLength={1024} onChange={(e) => setPath(e.target.value)} placeholder="File or folder"
            className="min-w-0 basis-full rounded border border-[#3c3c3c] bg-[#313131] px-2 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
          <input aria-label="Planned symbol (optional)" value={symbol} maxLength={128} onChange={(e) => setSymbol(e.target.value)} placeholder="Symbol (optional)"
            className="min-w-0 basis-full rounded border border-[#3c3c3c] bg-[#313131] px-2 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
          <button type="button" disabled={busy || path.trim() === ""} onClick={() => void announce()} className="rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">Announce</button>
        </div>
        <ul aria-label="Announced plans" className="max-h-60 overflow-auto">
          {plans.map((p) => (
            <li key={`${key(p)}\u0000${p.path}\u0000${p.symbol ?? ""}`} className="flex flex-wrap items-center gap-x-2 py-0.5 text-xs">
              <span className="basis-full truncate font-mono text-ide-bright" title={shown(p.path, p.symbol)}>{shown(p.path, p.symbol)}</span>
              <span className="mr-auto min-w-0 break-words text-ide-dim">
                {who(p)}{p.here ? "" : ` in ${p.tree_name}`}
                {p.clash ? <strong className="text-[#cca700]"> · same {p.clash} as yours</strong> : null}
              </span>
              {p.person ? (
                <button type="button" disabled={busy} onClick={() => void run(() => overlapWithdraw(p.path, p.symbol))} aria-label={`Withdraw ${shown(p.path, p.symbol)}`} className="rounded px-1 hover:bg-ide-hover">Withdraw</button>
              ) : confirm === key(p) ? (
                <button type="button" disabled={busy} onClick={() => { setConfirm(null); void run(() => overlapClear(p.holder, p.tree)); }} className="rounded bg-[#a1260d] px-1 text-white">Yes, drop all its plans</button>
              ) : (
                <button type="button" disabled={busy} onClick={() => setConfirm(key(p))} aria-label={`Drop plans of ${who(p)}`} className="rounded px-1 hover:bg-ide-hover">Drop</button>
              )}
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}

/**
 * WorktreesSection.tsx -- agent worktrees in the Source Control view (plan SHP-3, docs/features/agent-worktrees.md): make
 * a separate checkout and branch for an agent, open it as the current folder, go back to the main folder, and finish one.
 * "Finish" first shows what would be lost; only a second click removes the folder, and the branch stays unless the box
 * is ticked.
 *
 * Trust boundary: file names and commit texts in the report come from git and from files an agent wrote (untrusted);
 * React renders them as text, never HTML (CWE-79). Only ids go to the Rust core, which works out the folder itself.
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { FolderGit2 } from "lucide-react";
import { agentWorktreeCreate, agentWorktreeRemove, agentWorktreeReport, agentWorktreesList, type AgentWorktree, type WorktreeReport } from "../ipc.ts";

interface Props {
  refreshTick: number;
  onNotice: (m: string) => void;
  /** Opens a worktree as the current folder (null: the repository's main folder). */
  onOpen: (id: string | null) => Promise<void>;
}

/** A titled list of names with "and N more". */
function Names({ title, items, total }: { title: string; items: string[]; total: number }) {
  if (total === 0) return null;
  return (
    <div>
      <p className="text-ide-bright">{title} ({total})</p>
      <ul className="max-h-32 overflow-auto font-mono">
        {items.map((x, i) => <li key={i} className="truncate" title={x}>{x}</li>)}
        {total > items.length ? <li>and {total - items.length} more</li> : null}
      </ul>
    </div>
  );
}

export function WorktreesSection({ refreshTick, onNotice, onOpen }: Props) {
  const [items, setItems] = useState<AgentWorktree[]>([]);
  const [agent, setAgent] = useState("");
  const [branch, setBranch] = useState("");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<WorktreeReport | null>(null);
  const [dropBranch, setDropBranch] = useState(false);

  const reload = useCallback(async () => {
    try { setItems(await agentWorktreesList()); } catch (e) { onNotice((e as Error).message); }
  }, [onNotice]);
  useEffect(() => { void reload(); }, [reload, refreshTick]);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    try { await f(); } catch (e) { onNotice((e as Error).message); } finally { setBusy(false); void reload(); }
  };
  const create = () => run(async () => {
    const w = await agentWorktreeCreate(agent.trim(), branch.trim() || null);
    setAgent("");
    setBranch("");
    onNotice(`Worktree made on branch ${w.branch}`);
  });
  const look = (id: string) => run(async () => {
    setReport(null);
    setDropBranch(false);
    setReport(await agentWorktreeReport(id));
  });
  const remove = (r: WorktreeReport) => run(async () => {
    setReport(null);
    // SECURITY: the token stands for exactly the report on screen; the core refuses if anything changed since.
    const gone = await agentWorktreeRemove(r.id, r.token, dropBranch);
    onNotice(gone ? `Worktree and branch ${r.branch} removed` : `Worktree removed; branch ${r.branch} is kept`);
  });

  return (
    <section aria-label="Agent worktrees">
      <div className="flex items-center gap-1 text-[11px] uppercase tracking-wide text-ide-dim"><FolderGit2 size={12} aria-hidden />Agent worktrees ({items.length})</div>
      <p className="text-xs text-ide-dim">A separate copy of this repository for one agent, on its own branch, in the app's data folder. It starts at the last commit; changes you have not committed stay here.</p>
      <div className="mt-1 flex flex-wrap gap-1">
        <input aria-label="Agent name" value={agent} maxLength={40} onChange={(e) => setAgent(e.target.value)} placeholder="Agent name"
          className="min-w-0 basis-full rounded border border-[#3c3c3c] bg-[#313131] px-2 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
        <input aria-label="Worktree branch (optional)" value={branch} maxLength={100} onChange={(e) => setBranch(e.target.value)} placeholder={agent.trim() ? `agent/${agent.trim()}` : "Branch (optional)"}
          className="min-w-0 basis-full rounded border border-[#3c3c3c] bg-[#313131] px-2 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
        <button type="button" disabled={busy || agent.trim() === ""} onClick={() => void create()} className="rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">New worktree</button>
      </div>
      <ul aria-label="Worktrees">
        {items.map((w) => (
          <li key={w.id} className="py-0.5 text-xs">
            <div className="flex flex-wrap items-center gap-x-2">
              <span className="basis-full truncate text-ide-bright" title={w.branch}>{w.agent} · {w.branch}</span>
              <span className="mr-auto text-ide-dim">
                {w.current ? "open now" : w.state === "missing" ? "folder is gone" : w.state === "damaged" ? "changed outside the app; check it by hand" : w.state === "leftover" ? "partly removed; Finish removes the rest" : new Date(w.created_ms).toLocaleString()}
              </span>
              {w.current ? (
                <button type="button" disabled={busy} onClick={() => void run(() => onOpen(null))} className="rounded border border-ide-line px-1 hover:bg-ide-hover">Back to main folder</button>
              ) : null}
              {!w.current && w.state === "ready" ? (
                <button type="button" disabled={busy} onClick={() => void run(() => onOpen(w.id))} aria-label={`Open worktree of ${w.agent}`} className="rounded px-1 hover:bg-ide-hover">Open</button>
              ) : null}
              {!w.current && w.state !== "damaged" ? (
                <button type="button" disabled={busy} onClick={() => void look(w.id)} aria-label={`Finish worktree of ${w.agent}`} className="rounded px-1 hover:bg-ide-hover">Finish</button>
              ) : null}
            </div>
            {report?.id === w.id ? (
              <div role="group" aria-label="Before removing" className="mt-1 flex flex-col gap-1 rounded border border-ide-line p-1 text-ide-dim">
                {report.changed_total + report.ignored_total + report.commits_total + report.loose_total === 0 ? <p>Nothing is lost: every change is committed and on another branch.</p> : null}
                <Names title="Lost: files not committed" items={report.changed} total={report.changed_total} />
                <Names title="Lost: files Git ignores" items={report.ignored} total={report.ignored_total} />
                {report.loose_total > 0 ? <p className="text-ide-bright">Lost: {report.loose_total} commit(s) on no branch at all</p> : null}
                <Names title={dropBranch ? "Lost with the branch: commits on no other branch" : `Commits on no other branch than ${report.branch}`} items={report.commits.map((c) => `${c.id} ${c.subject}`)} total={report.commits_total} />
                <label className="flex items-center gap-1 text-ide-bright">
                  <input type="checkbox" checked={dropBranch} disabled={busy} onChange={(e) => setDropBranch(e.target.checked)} />
                  Also delete branch {report.branch}
                </label>
                <p role="status">{dropBranch ? "The folder and the branch are deleted. This cannot be undone." : "The folder is deleted; the branch is kept."}</p>
                <div className="flex gap-1">
                  <button type="button" disabled={busy} onClick={() => void remove(report)} className="rounded bg-[#a1260d] px-1 text-white">Yes, remove</button>
                  <button type="button" disabled={busy} onClick={() => setReport(null)} className="rounded px-1 hover:bg-ide-hover">Keep it</button>
                </div>
              </div>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}

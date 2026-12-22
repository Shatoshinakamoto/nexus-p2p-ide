/**
 * CheckpointsSection.tsx -- turn checkpoints in the Source Control view (plan SHP-2, docs/features/turn-checkpoints.md):
 * take a checkpoint of the whole working tree with an optional label, list this branch's checkpoints, show what
 * changed since one, and restore one after a second click. The current state is saved as a checkpoint before any
 * restore, so a restore can itself be undone. A switch (off by default, per folder) lets the IDE take checkpoints by
 * itself around agent turns; the text beside it says that untracked files such as an unignored .env are copied too.
 *
 * Trust boundary: labels and diff text come from git and from files an agent may have written (untrusted); React
 * renders them as text, never HTML (CWE-79). Ids and labels are checked again in the Rust core.
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { History, RotateCcw } from "lucide-react";
import { checkpointAutoGet, checkpointAutoSet, checkpointCreate, checkpointDiff, checkpointList, checkpointRestore, type Checkpoint } from "../ipc.ts";

interface Props {
  refreshTick: number;
  onNotice: (m: string) => void;
  /** Called after a restore so the file lists reload. */
  onRestored: () => void;
}

const when = (ms: number) => new Date(ms).toLocaleString();

export function CheckpointsSection({ refreshTick, onNotice, onRestored }: Props) {
  const [items, setItems] = useState<Checkpoint[]>([]);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [diff, setDiff] = useState<{ id: string; text: string } | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  // null: not known yet, so the switch is not usable (it never shows a guess).
  const [auto, setAuto] = useState<boolean | null>(null);

  const reload = useCallback(async () => {
    try { setItems(await checkpointList()); } catch (e) { onNotice((e as Error).message); }
  }, [onNotice]);
  useEffect(() => { void reload(); }, [reload, refreshTick]);
  useEffect(() => { checkpointAutoGet().then(setAuto, () => setAuto(null)); }, [refreshTick]);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    try { await f(); } catch (e) { onNotice((e as Error).message); } finally { setBusy(false); void reload(); }
  };

  const take = () => run(async () => {
    const c = await checkpointCreate(label.trim() || "checkpoint");
    setLabel("");
    onNotice(`Checkpoint taken: ${c.label}`);
  });
  const show = (id: string) => run(async () => {
    if (diff?.id === id) { setDiff(null); return; }
    setDiff({ id, text: await checkpointDiff(id, null) });
  });
  const restore = (id: string) => run(async () => {
    setConfirm(null);
    const saved = await checkpointRestore(id);
    setDiff(null);
    onNotice(`Restored. The state before it is saved as "${saved.label}".`);
    onRestored();
  });

  return (
    <section aria-label="Checkpoints">
      <div className="flex items-center gap-1 text-[11px] uppercase tracking-wide text-ide-dim"><History size={12} aria-hidden />Checkpoints ({items.length})</div>
      <div className="mt-1 flex gap-1">
        <input aria-label="Checkpoint label" value={label} maxLength={120} onChange={(e) => setLabel(e.target.value)} placeholder="Label (optional)"
          className="min-w-0 flex-1 rounded border border-[#3c3c3c] bg-[#313131] px-2 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
        <button type="button" disabled={busy} onClick={() => void take()} className="rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">Take checkpoint</button>
      </div>
      <p className="text-xs text-ide-dim">Saves every file, new ones too (not ignored ones), without touching what is staged. The newest 50 are kept.</p>
      <label className="flex items-center gap-1 text-xs text-ide-bright">
        <input type="checkbox" checked={auto === true} disabled={busy || auto === null} aria-describedby="cp-auto-note"
          onChange={(e) => { const on = e.target.checked; void run(async () => { setAuto(await checkpointAutoSet(on)); }); }} />
        Take checkpoints automatically around agent turns
      </label>
      <p id="cp-auto-note" className="text-xs text-ide-dim">Off by default, for this folder only. New files that Git does not ignore, such as an unignored .env with passwords, are copied into this folder's local Git storage. Add them to .gitignore first.</p>
      <ul>
        {items.map((c) => (
          <li key={c.id} className="py-0.5 text-xs">
            {/* The label has its own line: beside the date and buttons it shrank to nothing in a narrow side bar. */}
            <div className="flex flex-wrap items-center gap-x-2">
              <span className="basis-full truncate text-ide-bright" title={c.label}>{c.label}</span>
              <span className="mr-auto shrink-0 text-ide-dim">{when(c.created_ms)}</span>
              <button type="button" disabled={busy} onClick={() => void show(c.id)} aria-label={`Changes since ${c.label}`} className="rounded px-1 hover:bg-ide-hover">Changes</button>
              {confirm === c.id ? (
                <button type="button" disabled={busy} onClick={() => void restore(c.id)} className="rounded bg-ide-accent px-1 text-white">Yes, restore</button>
              ) : (
                <button type="button" disabled={busy} onClick={() => setConfirm(c.id)} aria-label={`Restore ${c.label}`} title="Restore" className="rounded p-0.5 hover:bg-ide-hover"><RotateCcw size={12} aria-hidden /></button>
              )}
            </div>
            {confirm === c.id ? <p role="status" className="text-ide-dim">Files go back to this checkpoint. The current state is saved first.</p> : null}
            {diff?.id === c.id ? (
              <pre aria-label="Checkpoint changes" className="mt-1 max-h-60 overflow-auto whitespace-pre rounded bg-[#1e1e1e] p-1 text-[11px] text-ide-bright">{diff.text || "No changes since this checkpoint."}</pre>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}

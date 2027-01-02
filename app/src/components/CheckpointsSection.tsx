/**
 * CheckpointsSection.tsx -- turn checkpoints in the Source Control view (plan SHP-2, docs/features/turn-checkpoints.md):
 * take a checkpoint of the whole working tree with an optional label, list this branch's checkpoints, show what
 * changed since one, and restore one after a second click. The current state is saved as a checkpoint before any
 * restore, so a restore can itself be undone. A switch (off by default, per folder) lets the IDE take checkpoints by
 * itself around agent turns.
 *
 * New files that look like secrets (.env, private keys ...) are left out. Before a checkpoint by hand the view names them
 * and the person may include them; leaving them out is the first choice. Each checkpoint shows what it left out, and
 * after a restore the notice names the files that were left as they are.
 *
 * Trust boundary: labels, file names and diff text come from git and from files an agent may have written (untrusted); React
 * renders them as text, never HTML (CWE-79). Ids and labels are checked again in the Rust core.
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { History, RotateCcw } from "lucide-react";
import { checkpointAutoGet, checkpointAutoSet, checkpointCreate, checkpointDiff, checkpointList, checkpointRestore, checkpointSecrets, type Checkpoint, type Names } from "../ipc.ts";

interface Props {
  refreshTick: number;
  onNotice: (m: string) => void;
  /** Called after a restore so the file lists reload. */
  onRestored: () => void;
}

/** "a, b and 3 more": file names as text, at most `max` of them. */
const list = (n: Names, max = 5) => {
  const shown = n.names.slice(0, max);
  return shown.join(", ") + (n.total > shown.length ? ` and ${n.total - shown.length} more` : "");
};

const when = (ms: number) => new Date(ms).toLocaleString();

export function CheckpointsSection({ refreshTick, onNotice, onRestored }: Props) {
  const [items, setItems] = useState<Checkpoint[]>([]);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [diff, setDiff] = useState<{ id: string; text: string } | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  // Likely secrets found when the person pressed Take checkpoint; set while the person is asked about them.
  const [ask, setAsk] = useState<Names | null>(null);
  const leaveOut = useRef<HTMLButtonElement>(null);
  // The safe answer gets the keyboard, once the buttons work.
  useEffect(() => { if (ask && !busy) leaveOut.current?.focus(); }, [ask, busy]);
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

  const create = async (include: string[]) => {
    const c = await checkpointCreate(label.trim() || "checkpoint", include);
    setAsk(null);
    setLabel("");
    onNotice(`Checkpoint taken: ${c.label}${c.skipped.total ? `. Left out as likely secrets: ${list(c.skipped)}` : ""}`);
  };
  const take = () => run(async () => {
    const found = await checkpointSecrets();
    if (found.total > 0) setAsk(found);
    else await create([]);
  });
  const show = (id: string) => run(async () => {
    if (diff?.id === id) { setDiff(null); return; }
    setDiff({ id, text: await checkpointDiff(id, null) });
  });
  const restore = (id: string) => run(async () => {
    setConfirm(null);
    const { saved, kept } = await checkpointRestore(id);
    setDiff(null);
    onNotice(`Restored. The state before it is saved as "${saved.label}".${kept.total ? ` Left as they are now: ${list(kept)}` : ""}`);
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
      {ask ? (
        <div role="group" aria-label="Likely secret files" className="mt-1 rounded border border-ide-line p-2 text-xs">
          <p className="text-ide-bright">{ask.total === 1 ? "This new file looks" : `These ${ask.total} new files look`} like a secret. A checkpoint copies files into this folder's local Git storage, where they stay for a while even after the checkpoint is gone.</p>
          <ul aria-label="Files that look like secrets" className="my-1 max-h-32 overflow-auto font-mono">
            {ask.names.map((n) => <li key={n} className="truncate" title={n}>{n}</li>)}
          </ul>
          {ask.total > ask.names.length ? <p className="text-ide-dim">and {ask.total - ask.names.length} more, which are always left out</p> : null}
          <div className="flex flex-wrap gap-1">
            <button type="button" ref={leaveOut} disabled={busy} onClick={() => void run(() => create([]))} className="rounded bg-ide-accent px-2 py-0.5 text-white disabled:opacity-50">Leave them out</button>
            <button type="button" disabled={busy} onClick={() => void run(() => create(ask.names))} className="rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">Include them</button>
            <button type="button" disabled={busy} onClick={() => setAsk(null)} className="rounded px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">Cancel</button>
          </div>
        </div>
      ) : null}
      <p className="text-xs text-ide-dim">Saves every file, new ones too (not ignored ones), without touching what is staged. New files that look like secrets are left out unless you include them. The newest 50 are kept.</p>
      <label className="flex items-center gap-1 text-xs text-ide-bright">
        <input type="checkbox" checked={auto === true} disabled={busy || auto === null} aria-describedby="cp-auto-note"
          onChange={(e) => { const on = e.target.checked; void run(async () => { setAuto(await checkpointAutoSet(on)); }); }} />
        Take checkpoints automatically around agent turns
      </label>
      <p id="cp-auto-note" className="text-xs text-ide-dim">Off by default, for this folder only. New files that Git does not ignore are copied into this folder's local Git storage. Files whose names look like secrets, such as an unignored .env or a private key, are left out. A password in any other new file is not noticed: add such files to .gitignore.</p>
      <ul>
        {items.map((c) => (
          <li key={c.id} className="py-0.5 text-xs">
            {/* The label has its own line: beside the date and buttons it shrank to nothing in a narrow side bar. */}
            <div className="flex flex-wrap items-center gap-x-2">
              <span className="basis-full truncate text-ide-bright" title={c.label}>{c.label}{c.by === "nexus" ? " · from NEXUS" : ""}</span>
              <span className="mr-auto shrink-0 text-ide-dim">{when(c.created_ms)}</span>
              <button type="button" disabled={busy} onClick={() => void show(c.id)} aria-label={`Changes since ${c.label}`} className="rounded px-1 hover:bg-ide-hover">Changes</button>
              {confirm === c.id ? (
                <button type="button" disabled={busy} onClick={() => void restore(c.id)} className="rounded bg-ide-accent px-1 text-white">Yes, restore</button>
              ) : (
                <button type="button" disabled={busy} onClick={() => setConfirm(c.id)} aria-label={`Restore ${c.label}`} title="Restore" className="rounded p-0.5 hover:bg-ide-hover"><RotateCcw size={12} aria-hidden /></button>
              )}
            </div>
            {c.skipped.total > 0 ? <p className="break-words text-ide-dim">Left out as likely secrets: {list(c.skipped, 50)}. A restore does not touch them.</p> : null}
            {c.included.total > 0 ? <p className="break-words text-[#cca700]">Includes likely secrets: {list(c.included, 50)}</p> : null}
            {!c.skip_recorded ? <p className="text-ide-dim">From an older version: it may hold files that look like secrets.</p> : null}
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

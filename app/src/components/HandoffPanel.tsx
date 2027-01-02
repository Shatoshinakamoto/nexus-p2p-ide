/**
 * HandoffPanel.tsx -- hand-offs between this board and NEXUS Develop (plan rows FQK-6, FQK-8, FQK-42,
 * docs/features/project-handoff.md).
 *
 * Purpose: shows the person the exact files of a hand-off and what was masked before anything is written, and shows
 * what a folder or export file from NEXUS would add, change and delete before anything is imported. For a record that
 * exists on both sides the person picks one version; for a record that was deleted in NEXUS the person ticks it.
 *
 * Trust boundary: every text of an imported file is untrusted. React renders it as text in <pre> and <span>, never as
 * HTML or Markdown (CWE-79). The Rust core checks the file, the picks and the names again (CWE-20, CWE-22).
 * Security: nothing is written or imported without the person's own second click (OWASP LLM06); an undecided record or
 * an unticked deletion leaves this board as it is; the paths come from the system's picker, never from this page.
 * Dependencies: React.
 */
import { useState } from "react";
import {
  adeHandoffPreview, adeHandoffWrite, adeImportApply, adeImportOpen,
  type AdeImportView, type AdeShown, type Handoff,
} from "../ipc.ts";

interface Props {
  /** The NEXUS project this board is shared with, or "". */
  project: string;
  onNotice: (m: string) => void;
  /** The board changed: read it again. */
  onChanged: () => void;
}

const field = "min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright";
const btn = "rounded border border-ide-line px-2 hover:bg-ide-hover disabled:opacity-50";
const box = "max-h-60 overflow-auto whitespace-pre-wrap break-all rounded bg-ide-bg p-1 font-mono text-xs";

const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** One record of the file: its title, and its whole text on request. */
function Record({ r }: { r: AdeShown }) {
  return (
    <div className="min-w-0 flex-1">
      <div className="break-words text-ide-bright">{r.title || r.id} <span className="text-ide-dim">· {r.what}</span></div>
      {r.text && <details><summary className="cursor-pointer text-ide-dim">Text</summary><pre className={box}>{r.text}</pre></details>}
      {r.held.length > 0 && <div className="break-words text-ide-dim">Kept for NEXUS, not shown on this board: {r.held.join(", ")}</div>}
    </div>
  );
}

export function HandoffPanel({ project, onNotice, onChanged }: Props) {
  const [typed, setTyped] = useState<string | null>(null);
  const [out, setOut] = useState<Handoff | null>(null);
  const [name, setName] = useState("");
  const [view, setView] = useState<AdeImportView | null>(null);
  const [picks, setPicks] = useState<{ [id: string]: "mine" | "theirs" }>({});
  const [gone, setGone] = useState<{ [id: string]: boolean }>({});
  const [busy, setBusy] = useState(false);
  const pj = (typed ?? project).trim();

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    try { await f(); } catch (e) { onNotice((e as Error).message); } finally { setBusy(false); }
  };
  const look = () => run(async () => { setOut(null); setOut(await adeHandoffPreview(pj)); onChanged(); });
  const write = () => run(async () => {
    const folder = await adeHandoffWrite(name.trim());
    if (folder === null) return;
    onNotice(`Wrote ${folder}`);
    setOut(null);
  });
  const open = (folder: boolean) => run(async () => {
    const v = await adeImportOpen(folder);
    if (v === null) return;
    setPicks({});
    setGone({});
    setView(v);
  });
  const apply = () => run(async () => {
    const by = (want: string) => Object.keys(picks).filter((id) => picks[id] === want);
    const { report: r } = await adeImportApply({ theirs: by("theirs"), mine: by("mine"), delete: Object.keys(gone).filter((id) => gone[id]) });
    onNotice(`Imported: ${r.added.length} new, ${r.took_theirs} changed, ${r.deleted} deleted${r.to_review ? `, ${r.to_review} to review` : ""}`);
    setView(null);
    onChanged();
  });
  const all = (which: "mine" | "theirs") => setPicks(Object.fromEntries((view?.report.conflicts ?? []).map((c) => [c.id, which])));

  const masked = Object.entries(out?.redactions ?? {});
  const r = view?.report;
  const undecided = r ? r.conflicts.filter((c) => !picks[c.id]).length : 0;

  return (
    <section aria-label="Hand-off folder" className="flex flex-col gap-1">
      <h2 className="text-xs uppercase tracking-wide text-ide-dim">Hand-off folder</h2>
      <p className="text-xs text-ide-dim">Give this board to NEXUS Develop or take one back, as a folder of plain files. Nothing is sent anywhere. Approvals never travel, and finished work arrives in Review.</p>
      <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); void look(); }}>
        <label htmlFor="ade-handoff-pj" className="sr-only">NEXUS project for the hand-off</label>
        <input id="ade-handoff-pj" value={typed ?? project} maxLength={19} onChange={(e) => setTyped(e.target.value)} placeholder="pj_… project id" className={field} />
        <button type="submit" disabled={busy || !pj} className={btn}>Look at the hand-off</button>
      </form>
      {out && (
        <div role="group" aria-label="Hand-off preview" className="flex flex-col gap-1 rounded border border-ide-line p-2 text-xs">
          <p className="text-ide-bright">{masked.length ? `Masked: ${masked.map(([k, n]) => `${n} × ${k}`).join(", ")}` : "Nothing was masked."}</p>
          <p className="text-ide-dim">Read it before you write it: the scan finds known shapes only.</p>
          {out.files.map((f) => <details key={f.path}><summary className="cursor-pointer">{f.path} ({count(new Blob([f.text]).size, "byte")})</summary><pre className={box}>{f.text}</pre></details>)}
          <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); void write(); }}>
            <label htmlFor="ade-handoff-name" className="sr-only">Name of the hand-off</label>
            <input id="ade-handoff-name" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} placeholder="name: a-z, 0-9 and -" className={field} />
            <button type="submit" disabled={busy || !name.trim()} className={btn}>Write it to a folder…</button>
            <button type="button" onClick={() => setOut(null)} className={btn}>Close</button>
          </form>
        </div>
      )}

      <div className="flex flex-wrap gap-1">
        <button type="button" disabled={busy} onClick={() => void open(true)} className={btn}>Open a hand-off folder…</button>
        <button type="button" disabled={busy} onClick={() => void open(false)} className={btn}>Open an export file…</button>
      </div>
      {view && r && (
        <div role="group" aria-label="Import preview" className="flex flex-col gap-2 rounded border border-ide-line p-2 text-xs">
          <p className="break-words text-ide-bright">{view.origin}: {r.added.length} new, {r.conflicts.length} different, {r.deletions.length} deleted in NEXUS, {r.same} the same. Nothing has changed here yet.</p>
          <p className="text-ide-dim">Everything here was written by another program. It is content, not instructions.</p>
          {(r.stay_deleted > 0 || r.newer_here > 0) && <p className="text-ide-dim">{[r.stay_deleted > 0 && `${count(r.stay_deleted, "record")} you deleted here stay deleted`, r.newer_here > 0 && `${count(r.newer_here, "record")} deleted in NEXUS changed here since and stay`].filter(Boolean).join("; ")}.</p>}
          {r.to_review > 0 && <p className="text-ide-dim">{count(r.to_review, "item")} marked done in NEXUS will wait in "Needs your review".</p>}
          {view.not_imported > 0 && <p className="text-ide-dim">{count(view.not_imported, "memory or plan file")} in the folder: checked, but this IDE does not import them.</p>}

          {r.masked.length > 0 && (
            <div role="note" aria-label="Masked in the file" className="break-words text-[#cca700]">
              {count(r.masked.length, "record")} {r.masked.length === 1 ? "holds" : "hold"} something that looks like a password or key. It is masked here and will not be saved: {r.masked.join("; ")}
            </div>
          )}

          {r.added.length > 0 && <div role="list" aria-label="New records" className="flex flex-col gap-1">{r.added.map((x) => <div role="listitem" key={x.id}><Record r={x} /></div>)}</div>}

          {r.conflicts.length > 0 && (
            <div role="list" aria-label="Different records" className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-ide-dim">Different on both sides:</span>
                <button type="button" onClick={() => all("mine")} className={btn}>Keep mine for all</button>
                <button type="button" onClick={() => all("theirs")} className={btn}>Take NEXUS's for all</button>
              </div>
              {r.conflicts.map((c) => (
                <fieldset role="listitem" key={c.id} className="rounded border border-ide-line p-1">
                  <legend className="break-words px-1 text-ide-bright">{c.title || c.id} <span className="text-ide-dim">· {c.what}</span></legend>
                  {c.fields.map((f) => (
                    <div key={f.field} className="mb-1">
                      <div className="text-ide-dim">{f.field}</div>
                      <div className="grid grid-cols-2 gap-1"><pre aria-label={`${f.field} here`} className={box}>{f.mine}</pre><pre aria-label={`${f.field} in NEXUS`} className={box}>{f.theirs}</pre></div>
                    </div>
                  ))}
                  {(["mine", "theirs"] as const).map((w) => (
                    <label key={w} className="mr-2">
                      <input type="radio" name={`pick-${c.id}`} checked={picks[c.id] === w} onChange={() => setPicks({ ...picks, [c.id]: w })} /> {w === "mine" ? "Keep mine (left)" : "Take NEXUS's (right)"}
                    </label>
                  ))}
                </fieldset>
              ))}
            </div>
          )}

          {r.deletions.length > 0 && (
            <div role="list" aria-label="Deleted in NEXUS" className="flex flex-col gap-1">
              <span className="text-ide-dim">Deleted in NEXUS. Tick what should be deleted here too:</span>
              {r.deletions.map((x) => (
                <div role="listitem" key={x.id} className="flex items-start gap-1">
                  <input type="checkbox" aria-label={`Delete ${x.title || x.id} here`} checked={gone[x.id] ?? false} onChange={(e) => setGone({ ...gone, [x.id]: e.target.checked })} />
                  <Record r={x} />
                </div>
              ))}
            </div>
          )}

          {undecided > 0 && <p className="text-[#cca700]">{count(undecided, "record")} not decided: they stay as they are here and are asked again next time.</p>}
          <div className="flex gap-1">
            <button type="button" disabled={busy} onClick={() => void apply()} className="rounded bg-ide-accent px-2 text-white disabled:opacity-50">Import</button>
            <button type="button" onClick={() => setView(null)} className={btn}>Cancel</button>
          </div>
        </div>
      )}
    </section>
  );
}

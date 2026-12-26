/**
 * RepoMemoryPanel.tsx -- repository memory (notes) in the Agent workspace (plan SHP-5, docs/features/repository-memory.md):
 * plain Markdown notes about the open folder's repository, shared by all its worktrees. The person reads, adds, edits,
 * searches and deletes them here, decides whether the chat assistant gets them and with which two budgets (the index
 * note MEMORY.md, and the notes recalled for a message), can look at exactly what a turn would send, and accepts or
 * rejects the notes the assistant proposed.
 *
 * Trust boundary: note names and text were typed by the person, proposed by a model, or changed on disk by another
 * program (untrusted). React renders them as text in <pre> and <span>, never as HTML or Markdown (CWE-79). Names,
 * text, sizes and versions are checked again in the Rust core (CWE-20, CWE-22).
 * Security: an assistant's note is saved only by the Accept button here (OWASP LLM06, NIST AC-3); Delete needs a
 * second click; giving notes to the assistant is off until the person ticks the box, because the notes then go to
 * the gateway with every Agent chat turn.
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { NotebookPen, RefreshCw } from "lucide-react";
import {
  memoryAccept, memoryDelete, memoryList, memoryPreview, memoryRead, memoryReject, memorySave, memorySearch, memorySettingsSet,
  type MemoryHit, type MemoryTurnNotes, type MemoryView,
} from "../ipc.ts";
import { ComboInput, NumberInput } from "./pickers.tsx";
import { NOTE_CHARS, NOTE_NAMES } from "../lib/easy.ts";

interface Props {
  hasFolder: boolean;
  onNotice: (m: string) => void;
}

/** The note being written: `version` null is a new note. */
interface Draft { name: string; text: string; version: string | null }

const INDEX = "MEMORY.md";
const field = "min-w-0 rounded border border-[#3c3c3c] bg-[#313131] px-2 py-0.5 text-ide-bright outline-none focus:border-ide-focus";
const btn = "rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50";

export function RepoMemoryPanel({ hasFolder, onNotice }: Props) {
  const [view, setView] = useState<MemoryView | null>(null);
  /** Why there are no notes here (for example: the folder is not a git repository). */
  const [off, setOff] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<MemoryHit[] | null>(null);
  const [budgets, setBudgets] = useState({ index: "", recall: "" });
  const [tryText, setTryText] = useState("");
  const [preview, setPreview] = useState<MemoryTurnNotes | "none" | null>(null);

  const load = useCallback(async () => {
    if (!hasFolder) return;
    try {
      const v = await memoryList();
      setView(v);
      setOff(null);
      setBudgets({ index: String(v.settings.index_chars), recall: String(v.settings.recall_chars) });
    } catch (e) {
      // Not an error to shout about: a folder that is no repository simply has no repository notes.
      setView(null);
      setOff((e as Error).message);
    }
  }, [hasFolder]);
  useEffect(() => { void load(); }, [load]);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    try { await f(); } catch (e) { onNotice((e as Error).message); } finally { setBusy(false); void load(); }
  };
  const open = (name: string) => run(async () => {
    const n = await memoryRead(name);
    setDraft({ name: n.name, text: n.text, version: n.version });
  });
  const save = () => run(async () => {
    if (!draft) return;
    await memorySave(draft.name.trim(), draft.text, draft.version);
    onNotice(`Saved ${draft.name.trim()}`);
    setDraft(null);
  });
  const remove = (name: string, version: string) => {
    // SECURITY: the first click only arms the button; the second one deletes.
    if (confirm !== name) { setConfirm(name); return; }
    setConfirm(null);
    void run(async () => { await memoryDelete(name, version); if (draft?.name === name) setDraft(null); });
  };
  const search = () => run(async () => { setHits(query.trim() === "" ? null : await memorySearch(query)); });
  const settings = (assistant: boolean) => run(async () => {
    const n = (s: string, d: number) => (/^\d{1,6}$/.test(s.trim()) ? Number(s.trim()) : d);
    if (!view) return;
    await memorySettingsSet({ assistant, index_chars: n(budgets.index, view.settings.index_chars), recall_chars: n(budgets.recall, view.settings.recall_chars) });
  });
  const show = () => run(async () => { setPreview((await memoryPreview(tryText)) ?? "none"); });

  if (!hasFolder) return null;
  const notes = view?.notes ?? [];
  const s = view?.settings;

  return (
    <section aria-label="Repository memory" className="flex flex-col gap-1">
      <h2 className="flex items-center gap-1 text-xs uppercase tracking-wide text-ide-dim">
        <NotebookPen size={12} aria-hidden />Repository memory ({notes.length} notes)
        <button type="button" aria-label="Refresh repository memory" onClick={() => void load()} className="ml-auto rounded p-0.5 hover:bg-ide-hover"><RefreshCw size={11} aria-hidden /></button>
      </h2>
      <p className="text-xs text-ide-dim">Markdown notes about this repository. Every worktree of it shares them. They are kept in the app's data folder, not in the project, so they are never committed. Do not put secrets in a note.</p>
      {off ? <p role="status" className="text-xs text-ide-dim">{off}</p> : null}
      {view ? (
        <>
          {view.proposals.length > 0 ? (
            <div className="rounded border border-[#cca700] p-1 text-xs">
              <p className="text-ide-bright">The assistant proposes {view.proposals.length === 1 ? "a note" : `${view.proposals.length} notes`}. Nothing is saved until you accept.</p>
              <ul aria-label="Proposed notes" className="flex flex-col gap-1">
                {view.proposals.map((p) => (
                  <li key={p.id}>
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="mr-auto break-all font-mono text-ide-bright">{p.name}</span>
                      {p.replaces ? <strong className="text-[#cca700]">replaces your note</strong> : null}
                      <button type="button" disabled={busy} onClick={() => void run(async () => { await memoryAccept(p.id); onNotice(`Saved ${p.name}`); })} aria-label={`Accept note ${p.name}`} className={btn}>Accept</button>
                      <button type="button" disabled={busy} onClick={() => void run(() => memoryReject(p.id))} aria-label={`Reject note ${p.name}`} className={btn}>Reject</button>
                    </div>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words text-ide-dim">{p.text}</pre>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <ul aria-label="Notes" className="flex max-h-60 flex-col overflow-auto">
            {notes.map((n) => (
              <li key={n.name} className="flex flex-wrap items-center gap-x-2 py-0.5 text-xs">
                <button type="button" disabled={busy} onClick={() => void open(n.name)} aria-label={`Open note ${n.name}`} className="min-w-0 truncate text-left font-mono text-ide-bright hover:underline">{n.name}</button>
                <span className="mr-auto min-w-0 truncate text-ide-dim" title={n.title}>{n.index ? "index note · " : ""}{n.title}</span>
                {confirm === n.name ? (
                  <button type="button" disabled={busy} onClick={() => remove(n.name, n.version)} className="rounded bg-[#a1260d] px-1 text-white">Yes, delete</button>
                ) : (
                  <button type="button" disabled={busy} onClick={() => remove(n.name, n.version)} aria-label={`Delete note ${n.name}`} className="rounded px-1 hover:bg-ide-hover">Delete</button>
                )}
              </li>
            ))}
          </ul>
          {notes.length === 0 ? <p className="text-xs text-ide-dim">No notes yet. Start with {INDEX}: a short index of what is worth knowing.</p> : null}
          <div className="flex flex-wrap gap-1 text-xs">
            <button type="button" disabled={busy} onClick={() => setDraft({ name: "", text: "", version: null })} className={btn}>New note</button>
            {notes.some((n) => n.index) ? null : <button type="button" disabled={busy} onClick={() => setDraft({ name: INDEX, text: "", version: null })} className={btn}>New {INDEX}</button>}
          </div>

          {draft ? (
            <form aria-label="Note editor" className="flex flex-col gap-1 text-xs" onSubmit={(e) => { e.preventDefault(); void save(); }}>
              <ComboInput choices={draft.version === null ? NOTE_NAMES : []} aria-label="Note name" value={draft.name} maxLength={67} readOnly={draft.version !== null} placeholder="build-steps.md"
                onChange={(t) => setDraft({ ...draft, name: t })} />
              <textarea aria-label="Note text" value={draft.text} rows={8} maxLength={view.max_note_bytes} onChange={(e) => setDraft({ ...draft, text: e.target.value })} className={`${field} font-mono`} />
              <div className="flex gap-1">
                <button type="submit" disabled={busy || draft.name.trim() === "" || draft.text.trim() === ""} className="rounded bg-ide-accent px-2 py-0.5 text-white disabled:opacity-50">Save note</button>
                <button type="button" onClick={() => setDraft(null)} className={btn}>Cancel</button>
              </div>
            </form>
          ) : null}

          <form className="flex gap-1 text-xs" onSubmit={(e) => { e.preventDefault(); void search(); }}>
            <input aria-label="Search notes" value={query} maxLength={256} onChange={(e) => setQuery(e.target.value)} placeholder="Search these notes" className={`${field} flex-1`} />
            <button type="submit" disabled={busy} className={btn}>Search</button>
          </form>
          {hits ? (
            <ul aria-label="Note search results" className="text-xs">
              {hits.length === 0 ? <li className="text-ide-dim">No note holds these words.</li> : null}
              {hits.map((h) => (
                <li key={h.name} className="py-0.5">
                  <button type="button" onClick={() => void open(h.name)} className="font-mono text-ide-bright hover:underline">{h.name}</button>
                  <span className="break-words text-ide-dim"> {h.snippet}</span>
                </li>
              ))}
            </ul>
          ) : null}

          <details>
            <summary className="cursor-pointer text-[11px] uppercase tracking-wide text-ide-dim">Chat assistant{s?.assistant ? " · gets these notes" : " · does not get these notes"}</summary>
            <label className="flex items-start gap-1 text-xs text-ide-bright">
              <input type="checkbox" checked={s?.assistant ?? false} disabled={busy} onChange={(e) => void settings(e.target.checked)} />
              <span>Give these notes to the Agent chat assistant, and let it propose notes</span>
            </label>
            <p className="text-xs text-ide-dim">When on, each Agent chat turn sends {INDEX} and the notes that match your message to the gateway you chat with, marked as notes, not instructions. Each part has its own limit, so a long {INDEX} never crowds out the matching notes. The assistant can only propose a note; you accept or reject it here.</p>
            <div className="mt-1 flex flex-wrap items-center gap-1 text-xs">
              <label className="flex items-center gap-1 text-ide-dim">{INDEX} limit
                <NumberInput min={0} step={500} choices={NOTE_CHARS} aria-label="Index note limit in characters" inputMode="numeric" value={budgets.index} maxLength={6} onChange={(t) => setBudgets({ ...budgets, index: t })} className="max-w-32" />
              </label>
              <label className="flex items-center gap-1 text-ide-dim">Matching notes limit
                <NumberInput min={0} step={500} choices={NOTE_CHARS} aria-label="Matching notes limit in characters" inputMode="numeric" value={budgets.recall} maxLength={6} onChange={(t) => setBudgets({ ...budgets, recall: t })} className="max-w-32" />
              </label>
              <button type="button" disabled={busy} onClick={() => void settings(s?.assistant ?? false)} className={btn}>Save limits</button>
              <span className="text-ide-dim">characters, at most {view.max_budget} each</span>
            </div>
            <form className="mt-1 flex gap-1 text-xs" onSubmit={(e) => { e.preventDefault(); void show(); }}>
              <input aria-label="A message to try" value={tryText} maxLength={2000} onChange={(e) => setTryText(e.target.value)} placeholder="A message to try" className={`${field} flex-1`} />
              <button type="submit" disabled={busy} className={btn}>Show what is sent</button>
            </form>
            {preview === "none" ? <p role="status" className="text-xs text-ide-dim">Nothing would be sent: there is no {INDEX} and no note matches.</p> : null}
            {preview && preview !== "none" ? (
              <div aria-label="What is sent" role="group" className="text-xs">
                <p className="text-ide-dim">
                  {INDEX}: {preview.index_chars} characters{preview.index_cut ? " (cut to its limit)" : ""} · matching notes: {preview.recall_chars} characters in {preview.recalled.length}{preview.recalled.some((r) => r.cut) ? " (cut to the limit)" : ""}
                  {preview.masked > 0 ? ` · ${preview.masked} secret-like piece${preview.masked === 1 ? "" : "s"} masked` : ""}
                </p>
                <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-words text-ide-dim">{preview.text}</pre>
              </div>
            ) : null}
          </details>
        </>
      ) : null}
    </section>
  );
}

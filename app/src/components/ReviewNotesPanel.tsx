/**
 * ReviewNotesPanel.tsx -- numbered review notes on diff lines or whole files, sent to the Agent chat as one prompt
 * (plan SHP-6, docs/features/review-notes.md). Shown beside the diff in DiffReview.
 *
 * Purpose: the person clicks a line in the diff (or types a line number), writes what should change and keeps going.
 * The send button (its label comes from the core: "Send to agent", "Send 2 new", "Resend all") builds ONE prompt from
 * the new or edited notes. The shell decides delivery: when the agent is idle the prompt goes into the chat's message
 * box (the person still presses Send); while an answer is coming in the batch is held (withdraw it, or put it in the
 * chat once the answer has finished); while the agent waits on an approval card it is only offered for Copy.
 *
 * Trust boundary: paths, quoted lines (from files an agent may have written) and note text are rendered as React text,
 * never HTML (CWE-79). The core allow-lists the path, cleans and caps the text and fences the quote in the prompt
 * (CWE-22, CWE-20, OWASP LLM01).
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { Copy, MessageSquarePlus, Trash2 } from "lucide-react";
import {
  putChatDraft, reviewNoteAdd, reviewNoteEdit, reviewNoteRemove, reviewNotesClearSent, reviewNotesDelivered, reviewNotesList,
  reviewNotesSend, reviewNotesWithdraw, type NoteSide, type ReviewView,
} from "../ipc.ts";

/** A line the person clicked in the diff. */
export interface PickedLine { line: number; side: NoteSide }

interface Props {
  /** The file under review (relative to the open folder). */
  path: string;
  /** The line the person last clicked in the diff, if any. */
  picked: PickedLine | null;
  /** The text of `line` on `side` as the diff shows it ("" when out of range). */
  quoteOf: (line: number, side: NoteSide) => string;
  onNotice?: (m: string) => void;
}

const where = (path: string, line: number | null, side: NoteSide) =>
  `${path}${line ? `:${line}` : ""}${side === "added" ? " (added)" : side === "removed" ? " (removed)" : side === "file" ? " (whole file)" : ""}`;

export function ReviewNotesPanel({ path, picked, quoteOf, onNotice }: Props) {
  const [review, setReview] = useState<ReviewView | null>(null);
  const [line, setLine] = useState("");
  const [side, setSide] = useState<NoteSide>("added");
  const [text, setText] = useState("");
  const [editing, setEditing] = useState<{ n: number; text: string } | null>(null);
  const [held, setHeld] = useState<string | null>(null);
  const [copyOnly, setCopyOnly] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const say = useCallback((m: string) => { setMsg(m); onNotice?.(m); }, [onNotice]);

  const load = useCallback(async () => {
    try { setReview(await reviewNotesList()); } catch (e) { say((e as Error).message); }
  }, [say]);
  useEffect(() => { void load(); }, [load]);
  // A click in the diff fills the line and side.
  useEffect(() => { if (picked) { setLine(String(picked.line)); setSide(picked.side); } }, [picked]);

  const run = async (f: () => Promise<ReviewView>) => {
    try { setReview(await f()); } catch (e) { say((e as Error).message); }
  };

  const add = () => run(async () => {
    const n = line.trim() === "" ? null : Number(line);
    if (n !== null && (!Number.isInteger(n) || n < 1)) throw new Error("A line number is a whole number from 1.");
    const s: NoteSide = n === null ? "file" : side;
    const r = await reviewNoteAdd(path, n, s, n === null ? "" : quoteOf(n, s), text);
    setText("");
    return r;
  });

  const send = async () => {
    try {
      const out = await reviewNotesSend();
      setReview(out.review);
      setCopyOnly(null);
      if (out.delivery === "now") {
        putChatDraft(out.prompt);
        say("The notes are in the Agent chat's message box. Read them, then press Send.");
      } else if (out.delivery === "when_idle") {
        setHeld(out.prompt);
        say("The agent is answering; the notes are held. Put them in the chat when it finishes, or withdraw them.");
      } else {
        setCopyOnly(out.prompt);
        say("The agent is waiting on your answer to a request, so the notes were not typed anywhere. Copy them instead.");
      }
    } catch (e) {
      say((e as Error).message);
    }
  };

  const putHeld = () => run(async () => {
    const r = await reviewNotesDelivered();
    if (held) putChatDraft(held);
    setHeld(null);
    say("The notes are in the Agent chat's message box. Read them, then press Send.");
    return r;
  });
  const withdraw = () => run(async () => { const r = await reviewNotesWithdraw(); setHeld(null); say("Notes withdrawn; you can edit them again."); return r; });
  const copy = async () => {
    if (!copyOnly) return;
    try { await navigator.clipboard.writeText(copyOnly); say("Copied."); } catch { say("Copy failed; select the text and copy it by hand."); }
  };

  const notes = review?.notes ?? [];
  const pending = review?.pending ?? [];
  const anySent = notes.some((x) => x.sent && !x.dirty);

  return (
    <aside aria-label="Review notes" className="flex w-80 shrink-0 flex-col gap-2 overflow-y-auto border-l border-ide-line bg-ide-side p-2 text-xs">
      <h3 className="flex items-center gap-1 font-semibold uppercase text-ide-dim"><MessageSquarePlus size={12} aria-hidden />Review notes ({notes.length})</h3>
      <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void add(); }}>
        <div className="flex gap-1">
          <input aria-label="Note line" value={line} inputMode="numeric" maxLength={7} onChange={(e) => setLine(e.target.value.replace(/[^0-9]/g, ""))} placeholder="Line (empty: whole file)"
            className="min-w-0 flex-1 rounded border border-[#3c3c3c] bg-[#313131] px-1 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
          <select aria-label="Note side" value={side} disabled={line.trim() === ""} onChange={(e) => setSide(e.target.value as NoteSide)} className="rounded border border-ide-line bg-ide-bg px-1 text-ide-bright disabled:opacity-50">
            <option value="added">added (right)</option>
            <option value="removed">removed (left)</option>
            <option value="unchanged">unchanged (right)</option>
          </select>
        </div>
        <textarea aria-label="Note text" rows={3} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} placeholder="What should change here?"
          className="resize-y rounded border border-[#3c3c3c] bg-[#313131] px-1 py-0.5 text-ide-bright outline-none focus:border-ide-focus" />
        <button type="submit" disabled={!text.trim()} className="self-start rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">Add note</button>
        <p className="text-ide-dim">Click a line in the diff to pick it. Notes stay until you clear them, open another folder or close the IDE.</p>
      </form>
      <ol aria-label="Notes" className="flex flex-col gap-1">
        {notes.map((x) => (
          <li key={x.n} className="rounded border border-ide-line p-1">
            <div className="flex items-center gap-1">
              <span className="font-semibold text-ide-bright">{x.n}.</span>
              <span className="min-w-0 flex-1 truncate font-mono text-ide-dim" title={where(x.path, x.line, x.side)}>{where(x.path, x.line, x.side)}</span>
              <span className="shrink-0 text-ide-dim">{pending.includes(x.n) ? "held" : x.dirty ? "edited" : x.sent ? "sent" : "new"}</span>
              <button type="button" aria-label={`Edit note ${x.n}`} onClick={() => setEditing({ n: x.n, text: x.text })} className="rounded px-1 hover:bg-ide-hover">Edit</button>
              <button type="button" aria-label={`Remove note ${x.n}`} onClick={() => void run(() => reviewNoteRemove(x.n))} className="rounded p-0.5 hover:bg-ide-hover"><Trash2 size={11} aria-hidden /></button>
            </div>
            {x.quote ? <pre className="mt-0.5 overflow-x-auto whitespace-pre rounded bg-[#1e1e1e] px-1 font-mono text-[11px] text-ide-dim">{x.quote}</pre> : null}
            {editing?.n === x.n ? (
              <form className="mt-0.5 flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); const ed = editing; setEditing(null); void run(() => reviewNoteEdit(ed.n, ed.text)); }}>
                <textarea aria-label={`Note ${x.n} text`} rows={3} maxLength={4000} value={editing.text} onChange={(e) => setEditing({ n: x.n, text: e.target.value })}
                  className="resize-y rounded border border-[#3c3c3c] bg-[#313131] px-1 text-ide-bright" />
                <div className="flex gap-1">
                  <button type="submit" className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Save</button>
                  <button type="button" onClick={() => setEditing(null)} className="rounded px-1.5 hover:bg-ide-hover">Cancel</button>
                </div>
              </form>
            ) : (
              <p className="mt-0.5 whitespace-pre-wrap break-words text-ide-bright">{x.text}</p>
            )}
          </li>
        ))}
      </ol>
      {notes.length > 0 ? (
        <div className="flex flex-wrap gap-1">
          <button type="button" disabled={pending.length > 0} onClick={() => void send()} className="rounded bg-ide-accent px-2 py-0.5 text-white disabled:opacity-50">{review?.send_label ?? "Send to agent"}</button>
          {anySent ? <button type="button" onClick={() => void run(reviewNotesClearSent)} className="rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover">Clear sent</button> : null}
        </div>
      ) : null}
      {pending.length > 0 ? (
        <div role="status" className="flex flex-col gap-1 rounded border border-[#cca700] p-1">
          <span className="text-ide-bright">Notes {pending.join(", ")} are held while the agent answers.</span>
          <div className="flex gap-1">
            <button type="button" onClick={() => void putHeld()} className="rounded bg-ide-accent px-1.5 text-white">Put in chat</button>
            <button type="button" onClick={() => void withdraw()} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Withdraw</button>
          </div>
        </div>
      ) : null}
      {copyOnly !== null ? (
        <div className="flex flex-col gap-1">
          <pre aria-label="Review prompt" className="max-h-48 overflow-auto whitespace-pre-wrap rounded bg-[#1e1e1e] p-1 font-mono text-[11px] text-ide-bright">{copyOnly}</pre>
          <button type="button" onClick={() => void copy()} className="flex items-center gap-1 self-start rounded border border-ide-line px-1.5 hover:bg-ide-hover"><Copy size={11} aria-hidden />Copy</button>
        </div>
      ) : null}
      {msg ? <p role="status" aria-label="Review notes status" className="text-ide-dim">{msg}</p> : null}
    </aside>
  );
}

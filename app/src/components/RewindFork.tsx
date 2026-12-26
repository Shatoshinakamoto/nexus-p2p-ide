/**
 * RewindFork.tsx -- the two panels of "Rewind and fork" in the Agent chat (plan SHP-9, docs/features/rewind-and-fork.md).
 *
 * Purpose: RewindPanel shows what rewinding a stopped chat to before one prompt removes, and offers to put the files
 * back too. That option needs the checkpoint taken when the turn started (SHP-2, opt-in); when there is none the box
 * is greyed out and the reason is shown. Files go back only when the box is ticked AND the person typed the words the
 * core named. ForkPanel shows the excerpt a fork would carry into a new agent worktree (SHP-3), lets the person edit
 * it, and only then makes the fork. A fork runs nothing and sends nothing: the new chat waits for the person.
 *
 * Trust boundary: the prompt, the excerpt and checkpoint labels are untrusted text (model output, git); React renders
 * them as text or as a textarea value, never as HTML (CWE-79). Only the chat id, an index, the typed words, the agent
 * name and the edited excerpt go to the Rust core, which checks all of them again and works out every folder itself.
 * Dependencies: React, lucide-react icons.
 */
import { useEffect, useState } from "react";
import { GitFork, Undo2 } from "lucide-react";
import { chatFork, chatForkPreview, chatRewind, chatRewindPreview, type Forked, type ForkExcerpt, type RewindPreview, type Rewound } from "../ipc.ts";
import { ComboInput } from "./pickers.tsx";
import { AGENT_NAMES } from "../lib/easy.ts";

interface RewindProps {
  chatId: string;
  /** Position of the prompt in the saved chat. */
  index: number;
  onNotice: (m: string) => void;
  onDone: (r: Rewound) => void;
  onClose: () => void;
}

/** Asks before a rewind; the files box is the only way to a restore, and it needs the typed words. */
export function RewindPanel({ chatId, index, onNotice, onDone, onClose }: RewindProps) {
  const [pre, setPre] = useState<RewindPreview | null>(null);
  const [files, setFiles] = useState(false);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    setPre(null);
    setFiles(false);
    setTyped("");
    chatRewindPreview(chatId, index).then((p) => { if (live) setPre(p); }).catch((e) => { onNotice((e as Error).message); onClose(); });
    return () => { live = false; };
    // One load per chat and message: re-running when a callback changes would drop what the person typed.
  }, [chatId, index]);

  if (!pre) return null;
  const ready = !files || typed.trim() === pre.confirm_words;
  const go = async () => {
    setBusy(true);
    try {
      // SECURITY: the core compares the typed words itself; this check only keeps the button honest.
      onDone(await chatRewind(chatId, index, files, files ? typed : ""));
    } catch (e) {
      onNotice((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section role="dialog" aria-label="Rewind chat" className="flex max-h-72 shrink-0 flex-col gap-1 overflow-y-auto border-t border-[#cca700] bg-[#3a3000] px-3 py-2 text-xs">
      <div className="flex items-center gap-1 font-semibold text-ide-bright"><Undo2 size={12} aria-hidden />Rewind to before this prompt</div>
      <pre className="whitespace-pre-wrap break-all rounded bg-ide-bg p-1 font-mono text-ide-bright">{pre.prompt}</pre>
      <p className="text-ide-dim">This prompt and everything after it ({pre.removed} {pre.removed === 1 ? "message" : "messages"}) leave the conversation. The prompt goes back into the message box. You can put the messages back until you send something new or close the app.</p>
      <label className={`flex items-start gap-1 ${pre.files.available ? "text-ide-bright" : "text-ide-dim"}`}>
        <input type="checkbox" aria-label="Also put the files back" checked={files} disabled={!pre.files.available || busy} onChange={(e) => { setFiles(e.target.checked); setTyped(""); }} />
        <span>Also put the files back as they were when this turn started</span>
      </label>
      {pre.files.available ? null : <p role="note" aria-label="Why the files cannot go back" className="text-ide-dim">{pre.files.reason}</p>}
      {files ? (
        <div role="group" aria-label="Confirm putting the files back" className="flex flex-col gap-1 rounded border border-[#f48771] p-1">
          <p className="text-ide-bright">
            Every file in this folder goes back to the checkpoint "{pre.files.label}" of {new Date(pre.files.created_ms).toLocaleString()}. Changes made since then are undone, yours too, and commits made on this branch since then come off the branch.
          </p>
          <p className="text-ide-dim">The state as it is now is saved as a checkpoint first, so you can go back (Source Control, Checkpoints). Files that checkpoint does not hold, such as ignored files and likely secret files, are not touched.</p>
          <input aria-label={`Type ${pre.confirm_words} to confirm`} value={typed} disabled={busy} maxLength={40} onChange={(e) => setTyped(e.target.value)} placeholder={`Type: ${pre.confirm_words}`}
            className="rounded border border-ide-line bg-ide-bg px-2 py-0.5 text-ide-bright" />
        </div>
      ) : null}
      <div className="flex gap-2">
        <button type="button" disabled={busy || !ready} onClick={() => void go()} className={`rounded px-2 py-1 text-white disabled:opacity-50 ${files ? "bg-[#a1260d]" : "bg-ide-accent"}`}>{files ? "Rewind and put files back" : "Rewind conversation"}</button>
        <button type="button" disabled={busy} onClick={onClose} className="rounded border border-ide-line px-2 py-1 text-ide-bright">Cancel</button>
      </div>
    </section>
  );
}

interface ForkProps {
  chatId: string;
  /** Position of the response in the saved chat. */
  index: number;
  onNotice: (m: string) => void;
  /** Opens the new worktree and its chat (the caller switches the folder). */
  onOpen: (f: Forked) => void;
  onClose: () => void;
}

/** Bytes of UTF-8, which is what the core's cap counts. */
const bytes = (t: string) => new TextEncoder().encode(t).length;

/** Shows the excerpt for review and editing, then makes the fork on the person's click. */
export function ForkPanel({ chatId, index, onNotice, onOpen, onClose }: ForkProps) {
  const [pre, setPre] = useState<ForkExcerpt | null>(null);
  const [text, setText] = useState("");
  const [agent, setAgent] = useState("");
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState<Forked | null>(null);

  useEffect(() => {
    let live = true;
    setPre(null);
    setMade(null);
    chatForkPreview(chatId, index).then((p) => { if (live) { setPre(p); setText(p.text); } }).catch((e) => { onNotice((e as Error).message); onClose(); });
    return () => { live = false; };
    // One load per chat and message, as in RewindPanel.
  }, [chatId, index]);

  if (!pre) return null;
  const size = bytes(text);
  const tooBig = size > pre.max_bytes;
  const go = async () => {
    setBusy(true);
    try {
      const f = await chatFork(chatId, index, agent.trim(), text);
      setMade(f);
      onNotice(f.chat_id ? `Fork made on branch ${f.worktree.branch}` : `Worktree made on branch ${f.worktree.branch}, but its chat could not be saved; copy the excerpt before you close this`);
    } catch (e) {
      onNotice((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section role="dialog" aria-label="Fork chat" className="flex max-h-96 shrink-0 flex-col gap-1 overflow-y-auto border-t border-ide-accent bg-ide-bg px-3 py-2 text-xs">
      <div className="flex items-center gap-1 font-semibold text-ide-bright"><GitFork size={12} aria-hidden />Fork from this answer into a new worktree</div>
      <p className="text-ide-dim">A new worktree on its own branch is made at the last commit; changes you have not committed stay here. A new chat there starts with the text below. Nothing is run again and nothing is sent until you write a prompt in that chat.</p>
      {made ? (
        <>
          <p role="status" className="text-ide-bright">Fork made: {made.worktree.agent} on branch {made.worktree.branch}.</p>
          <div className="flex gap-2">
            <button type="button" onClick={() => onOpen(made)} className="rounded bg-ide-accent px-2 py-1 text-white">Open the fork</button>
            <button type="button" onClick={onClose} className="rounded border border-ide-line px-2 py-1 text-ide-bright">Stay here</button>
          </div>
        </>
      ) : (
        <>
          <ComboInput choices={AGENT_NAMES} aria-label="Fork agent name" value={agent} maxLength={40} disabled={busy} onChange={setAgent} placeholder="Agent name (letters, digits, . _ -)"
            className="text-xs" />
          <p className="text-ide-dim">Put in front of it: "{pre.header}"</p>
          {pre.left_out > 0 ? <p className="text-ide-dim">The {pre.left_out} oldest messages were left out to fit.</p> : null}
          {/* SECURITY: the excerpt is untrusted text; a textarea value is never parsed as markup. */}
          <textarea aria-label="Excerpt to carry over" value={text} disabled={busy} rows={8} onChange={(e) => setText(e.target.value)}
            className="resize-y rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
          <p role="status" aria-label="Excerpt size" className={tooBig ? "text-[#f48771]" : "text-ide-dim"}>{size} of {pre.max_bytes} bytes{tooBig ? ": too long, shorten it" : ""}. Tool steps are listed by name only.</p>
          <div className="flex gap-2">
            <button type="button" disabled={busy || tooBig || text.trim() === "" || agent.trim() === ""} onClick={() => void go()} className="rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50">Create fork</button>
            <button type="button" disabled={busy} onClick={onClose} className="rounded border border-ide-line px-2 py-1 text-ide-bright">Cancel</button>
          </div>
        </>
      )}
    </section>
  );
}

/**
 * SpecCard.tsx -- the inside of a "Spec change" card on the board (roadmap OMS-I4, docs/features/ade-board.md).
 *
 * Purpose: shows and edits why something should change (proposal), what the specification says afterwards (delta), the
 * tasks and the numbered decisions, and ends the card as built or as superseded by another one. An ended card is a
 * record: it can only be read. Trust boundary: a model may write proposal, delta, tasks and decisions; React renders them
 * as text (CWE-79). Security: only the person ends a card, and "built" needs every task, check and linked file; the core
 * enforces both (p2p_ide_core::ade_spec, NIST SA-11), the buttons here only ask. Dependencies: React.
 */
import { useState } from "react";
import type { AdeItem, AdeSpec } from "../ipc.ts";

interface Props {
  id: string;
  title: string;
  spec: AdeSpec;
  /** The other spec cards of the board: what this one can be superseded by. */
  others: AdeItem[];
  /** Resolves to false when the core refused; what was typed is then kept. */
  act: (action: string, payload: Record<string, unknown>, done?: string) => Promise<boolean>;
}

const small = "rounded border border-ide-line px-1.5 hover:bg-ide-hover disabled:opacity-50";
const field = "rounded border border-ide-line bg-ide-bg px-1 text-ide-bright";

export function SpecCard({ id, title, spec, others, act }: Props) {
  const [texts, setTexts] = useState<{ proposal: string; delta: string } | null>(null);
  const [task, setTask] = useState("");
  const [decision, setDecision] = useState("");
  const [by, setBy] = useState("");
  const open = spec.outcome === "";
  const left = spec.tasks.filter((t) => !t.done).length;

  return (
    <div className="mt-1 flex flex-col gap-1 text-xs">
      {!open ? (
        <p className="text-ide-bright">
          {spec.outcome === "built" ? "Archived: built" : `Archived: superseded${spec.superseded_by ? ` by ${others.find((o) => o.id === spec.superseded_by)?.title ?? "a removed card"}` : ""}`}
        </p>
      ) : null}
      {texts ? (
        <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void act("specSet", { id, ...texts }, "Saved the spec change").then((ok) => { if (ok) setTexts(null); }); }}>
          <label className="flex flex-col text-ide-dim">Proposal: why it should change
            <textarea rows={3} maxLength={16384} value={texts.proposal} onChange={(e) => setTexts({ ...texts, proposal: e.target.value })} className={field} />
          </label>
          <label className="flex flex-col text-ide-dim">Change to the specification
            <textarea rows={3} maxLength={16384} value={texts.delta} onChange={(e) => setTexts({ ...texts, delta: e.target.value })} className={`${field} font-mono`} />
          </label>
          <div className="flex gap-1">
            <button type="submit" className="rounded bg-ide-accent px-2 text-white">Save</button>
            <button type="button" onClick={() => setTexts(null)} className={small}>Cancel</button>
          </div>
        </form>
      ) : (
        <>
          {spec.proposal ? <p className="whitespace-pre-wrap break-words">{spec.proposal}</p> : null}
          {spec.delta ? <pre aria-label="Change to the specification" className="whitespace-pre-wrap break-words rounded bg-ide-bg p-1 font-mono">{spec.delta}</pre> : null}
          {open ? <button type="button" aria-label={`Edit the proposal of ${title}`} onClick={() => setTexts({ proposal: spec.proposal, delta: spec.delta })} className={`self-start ${small}`}>{spec.proposal || spec.delta ? "Edit proposal" : "Write proposal"}</button> : null}
        </>
      )}

      {spec.tasks.length > 0 ? (
        <ul aria-label={`Tasks of ${title}`} className="flex flex-col">
          {spec.tasks.map((t, i) => (
            <li key={i}>
              <label className="flex gap-1">
                <input type="checkbox" checked={t.done} disabled={!open} onChange={(e) => void act("specTaskSet", { id, n: i + 1, done: e.target.checked })} />
                <span className="min-w-0 break-words">{t.text}</span>
              </label>
            </li>
          ))}
        </ul>
      ) : null}
      {open ? (
        <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); void act("specTaskAdd", { id, text: task.trim() }).then((ok) => { if (ok) setTask(""); }); }}>
          <input aria-label={`New task for ${title}`} value={task} maxLength={200} onChange={(e) => setTask(e.target.value)} placeholder="Add a task" className={`min-w-0 flex-1 ${field}`} />
          <button type="submit" disabled={!task.trim()} className={small}>Add task</button>
        </form>
      ) : null}

      {spec.decisions.length > 0 ? (
        <ol aria-label={`Decisions of ${title}`} className="flex flex-col">
          {spec.decisions.map((d) => <li key={d.n} className="break-words">D{d.n}. {d.text} <span className="text-ide-dim">by {d.by}</span></li>)}
        </ol>
      ) : null}
      {open ? (
        <>
          <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); void act("specDecide", { id, text: decision.trim() }).then((ok) => { if (ok) setDecision(""); }); }}>
            <input aria-label={`New decision for ${title}`} value={decision} maxLength={2000} onChange={(e) => setDecision(e.target.value)} placeholder="Record a decision" className={`min-w-0 flex-1 ${field}`} />
            <button type="submit" disabled={!decision.trim()} className={small}>Add decision</button>
          </form>
          <div className="flex flex-wrap items-center gap-1">
            <button type="button" disabled={left > 0} title={left > 0 ? `${left} tasks are open` : undefined} onClick={() => void act("specArchive", { id, outcome: "built" }, `Archived ${title} as built`)} className={small}>Archive as built</button>
            <select aria-label={`What replaces ${title}`} value={by} onChange={(e) => setBy(e.target.value)} className={field}>
              <option value="">Replaced by nothing here</option>
              {others.map((o) => <option key={o.id} value={o.id}>{o.title}</option>)}
            </select>
            <button type="button" onClick={() => void act("specArchive", { id, outcome: "superseded", by: by || null }, `Archived ${title} as superseded`)} className={small}>Archive as superseded</button>
          </div>
        </>
      ) : null}
    </div>
  );
}

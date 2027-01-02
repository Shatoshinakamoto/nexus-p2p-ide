/**
 * DiffReview.tsx -- side-by-side review of one change the assistant proposed (phase I3, docs/features/agent-tools.md).
 *
 * Purpose: shows the file as it is on disk (left) and as the assistant proposes it (right) in Monaco's diff editor,
 * over the editor area, with Accept and Reject. Accept writes the whole change, or only the chosen
 * parts of it (the others are dropped), through the core with the version check; nothing is written before the person
 * presses it. Phase I5 reuses it read-only (no Accept or Reject) for the Source
 * Control view's diff of a changed file against the last commit, with its own labels.
 * Trust boundary: both texts are untrusted (file content and model output). Monaco renders them as text in
 * read-only models; links are off; nothing in them is run (CWE-79, OWASP LLM01/LLM06).
 * SHP-6 (docs/features/review-notes.md): a Review notes panel beside the diff takes numbered notes on lines or the
 * whole file; a click on a line of either side picks it (left: removed or unchanged, right: added or unchanged). The
 * quoted line is read from the same read-only models and rendered as text only (CWE-79).
 * Dependencies: monaco-editor (already loaded by monaco.ts).
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Check, X } from "lucide-react";
import { monaco } from "../monaco.ts";
import { languageFor } from "../lib/paths.ts";
import { changeParts, type ChangePart, type ChangeText, type NoteSide } from "../ipc.ts";
import { ReviewNotesPanel, type PickedLine } from "./ReviewNotesPanel.tsx";

interface Props {
  change: ChangeText;
  /** Without onAccept and onReject the diff is view-only (Source Control). */
  /** `parts`: the ids of the chosen parts, or null for the whole change. */
  onAccept?: (parts: number[] | null) => void;
  onReject?: () => void;
  onClose: () => void;
  /** Title prefix and the left/right legend; defaults describe a proposed change. */
  title?: string;
  legend?: string;
  onNotice?: (m: string) => void;
}

export function DiffReview({ change, onAccept, onReject, onClose, title, legend, onNotice }: Props) {
  const host = useRef<HTMLDivElement>(null);
  // SHP-6: the read-only models (for quoting a line) and the line the person last clicked.
  const models = useRef<{ before: string[]; after: string[] }>({ before: [], after: [] });
  const [picked, setPicked] = useState<PickedLine | null>(null);
  // The separate parts of a proposed change, and the ones the person unticked (docs/features/per-hunk-accept-undo.md).
  const [parts, setParts] = useState<ChangePart[]>([]);
  const [dropped, setDropped] = useState<ReadonlySet<number>>(new Set());
  const canChoose = onAccept !== undefined && !change.created;
  useEffect(() => {
    let live = true;
    setParts([]);
    setDropped(new Set());
    if (canChoose) void changeParts(change.rel).then((p) => { if (live) setParts(p); }).catch(() => undefined);
    return () => { live = false; };
  }, [change, canChoose]);
  const kept = parts.filter((p) => !dropped.has(p.id)).map((p) => p.id);
  const some = dropped.size > 0;
  const quoteOf = useCallback((line: number, side: NoteSide) => {
    const lines = side === "removed" ? models.current.before : models.current.after;
    return lines[line - 1] ?? "";
  }, []);

  useEffect(() => {
    if (!host.current) return;
    const lang = languageFor(change.rel);
    // Private in-memory URIs: these models are not the editor's file models and are disposed on close.
    const original = monaco.editor.createModel(change.before, lang, monaco.Uri.from({ scheme: "p2preview", path: `/before/${change.rel}` }));
    const modified = monaco.editor.createModel(change.after, lang, monaco.Uri.from({ scheme: "p2preview", path: `/after/${change.rel}` }));
    const diff = monaco.editor.createDiffEditor(host.current, {
      theme: "p2p-dark",
      automaticLayout: true,
      readOnly: true,
      originalEditable: false,
      renderSideBySide: true,
      // SECURITY: no link opening from reviewed text.
      links: false,
      fontSize: 13,
    });
    diff.setModel({ original, modified });
    models.current = { before: change.before.split(/\r?\n/), after: change.after.split(/\r?\n/) };
    setPicked(null);
    // SHP-6: a click on a line picks it for a note. A line inside a change is "removed" (left) or "added" (right);
    // any other line is "unchanged", numbered on the right side as the prompt shows it.
    const inChange = (line: number, left: boolean) => (diff.getLineChanges() ?? []).some((c) => {
      const [a, b] = left ? [c.originalStartLineNumber, c.originalEndLineNumber] : [c.modifiedStartLineNumber, c.modifiedEndLineNumber];
      return b > 0 && line >= a && line <= b;
    });
    const subs = [
      diff.getModifiedEditor().onMouseDown((e) => {
        const line = e.target.position?.lineNumber;
        if (line) setPicked({ line, side: inChange(line, false) ? "added" : "unchanged" });
      }),
      diff.getOriginalEditor().onMouseDown((e) => {
        const line = e.target.position?.lineNumber;
        if (line && inChange(line, true)) setPicked({ line, side: "removed" });
      }),
    ];
    return () => {
      subs.forEach((d) => d.dispose());
      diff.dispose();
      original.dispose();
      modified.dispose();
    };
  }, [change]);

  return (
    <div role="dialog" aria-label={`Review change to ${change.rel}`} className="absolute inset-0 z-10 flex flex-col bg-ide-bg">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-ide-line bg-ide-side px-3 py-1.5">
        <span className="truncate text-ide-bright" title={change.rel}>{title ?? (change.created ? "New file: " : "Change: ")}{change.rel}</span>
        <span className="text-xs text-ide-dim">{legend ?? (change.created ? "right: proposed (not written yet)" : "left: the text the change starts from · right: proposed (not written yet)")}</span>
        <span className="flex-1" />
        {onAccept ? <button type="button" disabled={some && kept.length === 0} onClick={() => onAccept(some ? kept : null)} className="flex items-center gap-1 rounded bg-ide-accent px-3 py-1 text-white disabled:opacity-50"><Check size={14} aria-hidden />{some ? `Accept ${kept.length} of ${parts.length} parts` : "Accept and save"}</button> : null}
        {onReject ? <button type="button" onClick={onReject} className="flex items-center gap-1 rounded border border-ide-line px-3 py-1"><X size={14} aria-hidden />Reject</button> : null}
        <button type="button" onClick={onClose} className="rounded px-2 py-1 hover:bg-ide-hover">Close</button>
      </div>
      {parts.length > 1 ? (
        <fieldset className="flex max-h-28 shrink-0 flex-wrap gap-x-4 gap-y-1 overflow-auto border-b border-ide-line px-3 py-1.5 text-xs">
          <legend className="sr-only">Parts of this change</legend>
          <span className="text-ide-dim">Parts to save (the others are dropped):</span>
          {parts.map((p) => (
            <label key={p.id} className="flex items-center gap-1">
              <input type="checkbox" checked={!dropped.has(p.id)} onChange={(e) => {
                const next = new Set(dropped);
                if (e.target.checked) next.delete(p.id); else next.add(p.id);
                setDropped(next);
              }} />
              line {p.before_start + 1}: +{p.after_lines.length} -{p.before_len}
            </label>
          ))}
        </fieldset>
      ) : null}
      <div className="flex min-h-0 flex-1">
        <div ref={host} aria-label="Diff" className="min-h-0 min-w-0 flex-1" />
        <ReviewNotesPanel path={change.rel} picked={picked} quoteOf={quoteOf} onNotice={onNotice} />
      </div>
    </div>
  );
}

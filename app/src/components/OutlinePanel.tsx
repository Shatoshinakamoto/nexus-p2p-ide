/**
 * OutlinePanel.tsx -- the outline of the active file under the folder tree (docs/features/symbol-outline.md): its
 * functions, types and classes; a click goes to the line.
 *
 * Trust boundary: names come from the file (untrusted) and are rendered as text (CWE-79). The core finds them with a
 * bounded scan of the editor's text and runs nothing (CWE-400).
 * Dependencies: React and the core through ipc.ts.
 */
import { useEffect, useState } from "react";
import { symbolOutline, type Outline, type OutlineSymbol } from "../ipc.ts";

interface Props {
  rel: string | null;
  /** The editor's text of a file, unsaved edits included. */
  textOf: (rel: string) => string | null;
  /** Changes whenever the text of the file does. */
  tick: number;
  onGo: (rel: string, line: number) => void;
}

/** Typing has to pause this long before the outline is made again. */
const PAUSE_MS = 400;

export function OutlinePanel({ rel, textOf, tick, onGo }: Props) {
  const [open, setOpen] = useState(false);
  const [found, setFound] = useState<{ rel: string; outline: Outline | null } | null>(null);
  useEffect(() => {
    if (!open || !rel) return;
    let live = true;
    const t = setTimeout(() => {
      const text = textOf(rel);
      if (text !== null) symbolOutline(rel, text).then((outline) => { if (live) setFound({ rel, outline }); }).catch(() => undefined);
    }, PAUSE_MS);
    return () => { live = false; clearTimeout(t); };
  }, [open, rel, tick, textOf]);

  const shown = found?.rel === rel ? found : null;
  const rows = (list: OutlineSymbol[], depth: number) => list.map((s) => (
    <li key={`${s.line}:${s.name}`}>
      <button type="button" title={`${s.kind} ${s.name}, line ${s.line}`} onClick={() => rel && onGo(rel, s.line)}
        className="flex w-full items-center gap-2 py-[2px] pr-2 text-left hover:bg-ide-hover" style={{ paddingLeft: 12 + depth * 12 }}>
        <span className="truncate text-ide-bright">{s.name}</span>
        <span className="ml-auto shrink-0 text-xs text-ide-dim">{s.kind}</span>
      </button>
      {s.children.length ? <ul>{rows(s.children, depth + 1)}</ul> : null}
    </li>
  ));
  return (
    <section aria-label="Outline" className="flex max-h-[40%] shrink-0 flex-col border-t border-ide-line">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
        className="px-3 py-1 text-left text-[11px] font-semibold uppercase tracking-wide text-ide-bright hover:bg-ide-hover">Outline</button>
      {open ? (
        <div className="min-h-0 overflow-auto pb-2 text-ide-dim">
          {!rel ? <p className="px-3 text-xs">Open a file to see its outline.</p>
            : !shown ? null
            : !shown.outline ? <p className="px-3 text-xs">No outline for this kind of file. It knows Rust, JavaScript, TypeScript, Python and Go.</p>
            : shown.outline.symbols.length === 0 ? <p className="px-3 text-xs">Nothing to list in this file.</p>
            : <ul>{rows(shown.outline.symbols, 0)}</ul>}
          {shown?.outline?.truncated ? <p className="px-3 text-xs">The file is large; the list is not complete.</p> : null}
        </div>
      ) : null}
    </section>
  );
}

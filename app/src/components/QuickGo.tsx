/**
 * QuickGo.tsx -- "Go to a view or task": one search over every view and every goal (UIX-31), opened with Ctrl+Shift+P or
 * from the title bar. Views that the short activity bar leaves out are found here too.
 *
 * Security: it only opens views of this window. The entries are fixed texts (lib/easy.ts); the typed text is matched as
 * plain text and sent nowhere (CWE-79, CWE-1333).
 * Accessibility: a modal dialog with the WAI-ARIA combobox pattern; Escape closes it and gives the focus back.
 * Dependencies: react.
 */
import { useEffect, useRef, useState } from "react";
import { findPlaces, type ViewId } from "../lib/easy.ts";

export function QuickGo({ views, onGo, onClose }: { views: readonly { id: ViewId; label: string }[]; onGo: (v: ViewId) => void; onClose: () => void }) {
  const [text, setText] = useState("");
  const [at, setAt] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const found = findPlaces(views, text);
  useEffect(() => {
    const before = document.activeElement;
    input.current?.focus();
    return () => { if (before instanceof HTMLElement) before.focus(); };
  }, []);
  useEffect(() => { list.current?.children[at]?.scrollIntoView({ block: "nearest" }); }, [at]);
  const go = (i: number) => { const f = found[i]; if (f) { onClose(); onGo(f.view); } };

  return (
    <div className="fixed inset-0 z-50 flex justify-center bg-black/50 pt-16" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <section role="dialog" aria-modal="true" aria-label="Go to a view or task" className="flex h-fit max-h-[70vh] w-[560px] max-w-[90vw] flex-col rounded border border-ide-line bg-ide-side text-ide-text shadow-lg">
        <input
          ref={input} role="combobox" aria-expanded={found.length > 0} aria-controls="quick-go-list" aria-label="What do you want to do?"
          aria-activedescendant={found[at] ? `quick-go-${at}` : undefined} aria-autocomplete="list" autoComplete="off" spellCheck={false}
          value={text} maxLength={100} placeholder="What do you want to do?"
          onChange={(e) => { setText(e.target.value); setAt(0); }}
          onKeyDown={(e) => {
            if (e.key === "Escape") { e.preventDefault(); onClose(); }
            else if (e.key === "Enter") { e.preventDefault(); go(at); }
            else if (e.key === "Tab") e.preventDefault(); // the focus stays in the dialog; the arrow keys move in the list
            else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && found.length) {
              e.preventDefault();
              setAt((i) => (i + (e.key === "ArrowDown" ? 1 : found.length - 1)) % found.length);
            }
          }}
          className="m-2 rounded border border-ide-line bg-ide-bg px-2 py-1.5 text-ide-bright placeholder:text-ide-dim"
        />
        <ul ref={list} id="quick-go-list" role="listbox" aria-label="Views and tasks" className="min-h-0 overflow-y-auto px-2 pb-2">
          {found.map((f, i) => (
            <li key={f.key} id={`quick-go-${i}`} role="option" aria-selected={i === at} onMouseDown={(e) => e.preventDefault()} onClick={() => go(i)}
              className={`cursor-pointer rounded px-2 py-1 ${i === at ? "bg-ide-sel text-ide-bright" : "hover:bg-ide-hover"}`}>
              {f.title}{f.text ? <span className="block text-xs text-ide-dim">{f.text}</span> : null}
            </li>
          ))}
        </ul>
        {found.length === 0 ? <p role="status" className="px-4 pb-3 text-ide-dim">Nothing has these words. Try one word, for example "test".</p> : null}
      </section>
    </div>
  );
}

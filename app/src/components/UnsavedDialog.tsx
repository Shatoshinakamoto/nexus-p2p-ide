/**
 * UnsavedDialog.tsx -- "Save all, discard, or go back?" before a step that drops unsaved editor text.
 *
 * Purpose: shown by App.tsx for {@link mayLeave} (lib/unsaved.ts). Go back has the focus and is what Escape does, so a
 * stray key never discards work.
 * Security: file names are untrusted text and rendered by React as text (CWE-79).
 */
import { useEffect, useRef } from "react";

export type LeaveAnswer = "save" | "discard" | "back";

export function UnsavedDialog({ files, onAnswer }: { files: string[]; onAnswer: (a: LeaveAnswer) => void }) {
  const back = useRef<HTMLButtonElement>(null);
  useEffect(() => { back.current?.focus(); }, []);
  const btn = "rounded border border-ide-line px-3 py-1 hover:bg-ide-hover";
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" onKeyDown={(e) => { if (e.key === "Escape") onAnswer("back"); }}>
      <section role="alertdialog" aria-modal="true" aria-labelledby="unsaved-title" className="flex max-w-md flex-col gap-2 rounded border border-ide-line bg-ide-side p-4 text-ide-text shadow-lg">
        <h2 id="unsaved-title" className="font-semibold text-ide-bright">{files.length === 1 ? "1 file has unsaved changes" : `${files.length} files have unsaved changes`}</h2>
        <ul className="max-h-40 list-disc overflow-y-auto pl-5 text-xs">
          {files.map((f) => <li key={f} className="break-all">{f}</li>)}
        </ul>
        <div className="flex justify-end gap-2">
          <button ref={back} type="button" onClick={() => onAnswer("back")} className={btn}>Go back</button>
          <button type="button" onClick={() => onAnswer("discard")} className={btn}>Discard changes</button>
          <button type="button" onClick={() => onAnswer("save")} className="rounded bg-ide-accent px-3 py-1 text-white">Save all</button>
        </div>
      </section>
    </div>
  );
}

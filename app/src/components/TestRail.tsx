/**
 * TestRail.tsx -- the panel beside the editor that lists tests while a run is going (plan SHP-8,
 * docs/features/test-rail.md): counts, failed tests first, then the newest others, and the verdict at the end.
 *
 * Trust boundary: test names are output of the program under test (untrusted); React renders them as text, never HTML or
 * links (CWE-79). The verdict comes from the command's exit status only (lib/testRail.ts).
 * Dependencies: React, lucide-react icons.
 */
import { Check, CircleSlash, X } from "lucide-react";
import type { RailTest } from "../ipc.ts";
import { railNote, railRows, type RailRun } from "../lib/testRail.ts";

const MARK = {
  passed: <Check size={12} aria-label="passed" className="shrink-0 text-[#89d185]" />,
  failed: <X size={12} aria-label="failed" className="shrink-0 text-[#f48771]" />,
  skipped: <CircleSlash size={12} aria-label="skipped" className="shrink-0 text-ide-dim" />,
};

function Rows({ label, tests }: { label: string; tests: RailTest[] }) {
  return tests.length === 0 ? null : (
    <ul aria-label={label} className="text-xs">
      {tests.map((t) => (
        <li key={t.id} className="flex items-center gap-1 py-px">
          {MARK[t.state]}
          <span className={`truncate font-mono ${t.state === "failed" ? "text-[#f48771]" : "text-ide-bright"}`} title={t.name}>{t.name}</span>
        </li>
      ))}
    </ul>
  );
}

export function TestRail({ run, onClose }: { run: RailRun; onClose: () => void }) {
  const { failed, others, hidden } = railRows(run);
  const note = railNote(run);
  return (
    <aside aria-label="Test rail" className="flex w-72 shrink-0 flex-col border-l border-ide-line bg-ide-side">
      <div className="flex items-center gap-2 px-3 py-2">
        <span className="min-w-0 flex-1 truncate text-[11px] uppercase tracking-wide text-ide-dim" title={run.title}>Tests: {run.title}</span>
        <button type="button" onClick={onClose} aria-label="Close the test rail" className="rounded p-0.5 hover:bg-ide-hover"><X size={14} aria-hidden /></button>
      </div>
      <div className="border-b border-ide-line px-3 pb-2 text-xs">
        <p role="status" className={run.verdict ? (run.verdict.ok ? "text-[#89d185]" : "text-[#f48771]") : "text-ide-bright"}>{run.verdict?.text ?? "Running…"}</p>
        <p>
          <span className="text-[#89d185]">{run.passed} passed</span>, <span className={run.failed ? "text-[#f48771]" : ""}>{run.failed} failed</span>, {run.skipped} skipped
        </p>
        {run.more ? <p className="text-ide-dim">There is more output than the rail reads; the counts are not complete.</p> : null}
        {note ? <p className="text-ide-dim">{note}</p> : null}
        {!run.verdict && run.list.length === 0 ? <p className="text-ide-dim">{run.live ? "Tests appear here as they end." : "The gateway sends its output when the run is over, so tests appear then."}</p> : null}
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-3 py-1">
        <Rows label="Failed tests" tests={failed} />
        <Rows label="Other tests, newest first" tests={others} />
        {hidden > 0 ? <p className="text-xs text-ide-dim">and {hidden} more</p> : null}
      </div>
    </aside>
  );
}

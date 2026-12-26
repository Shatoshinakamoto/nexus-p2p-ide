/**
 * RecordsPanel.tsx -- "Records on this computer": what the IDE did and which runs ended how, with the result of checking
 * both (docs/features/activity-audit-chain.md, docs/features/signed-execution-receipts.md).
 *
 * Trust boundary: read only. The lines come from files that a program with the person's rights could change, so they are
 * rendered as text (CWE-79), and the check's result is shown above them (NIST AU-9, AU-10).
 * Dependencies: React and the core through ipc.ts.
 */
import { useState } from "react";
import { recordsGet, type RecordsView } from "../ipc.ts";

const when = (s: number) => new Date(s * 1000).toLocaleString();

export function RecordsPanel({ onNotice }: { onNotice: (m: string) => void }) {
  const [r, setR] = useState<RecordsView | null>(null);
  const load = () => { recordsGet().then(setR).catch((e) => onNotice((e as Error).message)); };
  const bad = r !== null && (r.damaged > 0 || !r.runs_ok);
  return (
    <section aria-label="Records on this computer" className="mt-2 rounded border border-ide-line p-2 text-xs">
      <div className="font-semibold text-ide-bright">Records on this computer</div>
      <p className="mt-0.5 text-[11px] text-ide-dim">What the IDE did and how runs ended. No file contents and no output. Nothing is sent anywhere.</p>
      <button type="button" onClick={load} className="mt-1 rounded border border-ide-line px-2 py-0.5 text-[11px] hover:bg-ide-hover">{r ? "Look again" : "Show the records"}</button>
      {r ? (
        <div className="mt-1.5 flex flex-col gap-1.5">
          <p role="status" className={bad ? "font-semibold text-[#f48771]" : "text-ide-bright"}>
            {bad
              ? `Changed or damaged: ${[r.damaged ? `${r.damaged} of ${r.files} activity files` : "", r.runs_ok ? "" : "the run receipts"].filter(Boolean).join(" and ")}.`
              : `${r.events} events and ${r.runs} runs checked. No record was changed.`}
          </p>
          {r.lost ? <p className="text-[#cca700]">{r.lost} records of this start could not be written.</p> : null}
          <details>
            <summary>Runs ({r.receipts.length} newest)</summary>
            <ul aria-label="Run receipts" className="max-h-40 overflow-auto">
              {r.receipts.map((x, i) => (
                <li key={i} className="py-0.5"><span className="text-ide-dim">{when(x.time)}</span> <code className="break-all text-ide-bright">{x.command}</code> {x.exit_code === null ? "no exit code" : `exit code ${x.exit_code}`}, {(x.duration_ms / 1000).toFixed(1)} s</li>
              ))}
            </ul>
          </details>
          <details>
            <summary>Activity ({r.activity.length} newest)</summary>
            <ul aria-label="Activity" className="max-h-40 overflow-auto">
              {r.activity.map((x, i) => <li key={i}><span className="text-ide-dim">{when(x.time)}</span> {x.event}: {x.kind}</li>)}
            </ul>
          </details>
        </div>
      ) : null}
    </section>
  );
}

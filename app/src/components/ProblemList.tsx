/**
 * ProblemList.tsx -- the problems a file checker found, as a short list that opens on a click (roadmap OMS-I3).
 *
 * Used for proposed changes in the chat and for files on board cards. Trust boundary: messages quote file text; React
 * renders them as text only (CWE-79). At most 20 are listed (CWE-400). Dependencies: React.
 */
import type { FileProblem } from "../ipc.ts";

const SHOWN = 20;

export function ProblemList({ name, problems }: { name: string; problems: FileProblem[] }) {
  return (
    <details className="w-full text-xs">
      <summary className="cursor-pointer text-[#f48771]">{problems.length === 1 ? "1 problem" : `${problems.length} problems`}<span className="sr-only"> in {name}</span></summary>
      <ul className="flex flex-col gap-0.5 pl-3">
        {problems.slice(0, SHOWN).map((p, i) => (
          <li key={i} className="break-words">
            {p.line > 0 ? `${p.line}:${p.column}: ` : ""}{p.message}
            {p.help ? <span className="text-ide-dim"> ({p.help})</span> : null}
          </li>
        ))}
        {problems.length > SHOWN ? <li className="text-ide-dim">and {problems.length - SHOWN} more</li> : null}
      </ul>
    </details>
  );
}

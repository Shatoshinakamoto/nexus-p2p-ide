/**
 * SecretFindings.tsx -- lists the lines that look like a secret, before they are committed
 * (docs/features/precommit-secret-scan.md).
 *
 * Trust boundary: paths and lines come from the changed files (untrusted) and are rendered as text only (CWE-79). The
 * values are masked by the core before they reach the window (CWE-312, CWE-532).
 * Dependencies: React only.
 */
import type { SecretFinding } from "../ipc.ts";

/** Lines shown; the rest are counted. */
const SHOWN = 20;

export function SecretFindings({ found, truncated = false }: { found: SecretFinding[]; truncated?: boolean }) {
  return (
    <>
      {found.length ? (
        <ul aria-label="Likely secrets" className="max-h-40 overflow-auto text-xs">
          {found.slice(0, SHOWN).map((f, i) => (
            <li key={i} className="py-0.5">
              <div className="break-all text-ide-bright">{f.path}{f.line ? `, line ${f.line}` : ""} <span className="text-ide-dim">({f.kinds.join(", ")})</span></div>
              <code className="break-all text-ide-dim">{f.redacted_preview}</code>
            </li>
          ))}
        </ul>
      ) : null}
      {found.length > SHOWN ? <p className="text-xs">and {found.length - SHOWN} more</p> : null}
      {truncated ? <p className="text-xs">The change is too large to look through completely.</p> : null}
    </>
  );
}

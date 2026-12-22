/**
 * PathLocksPanel.tsx -- agent path locks of the open folder in the Agent workspace (plan SHP-1,
 * docs/features/agent-path-locks.md): which agent holds which paths, for how long, who waits, and a person-only
 * "Force unlock" that needs a second click.
 *
 * Trust boundary: holder ids, paths and reasons were written by agents (untrusted model output). React renders them
 * as text, never HTML (CWE-79). The paths to unlock are checked again in the Rust core (CWE-22).
 * Security: force unlock is the person's action only (NIST AC-3): it is offered here, behind two clicks, and no agent
 * tool can reach the command.
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { Lock, RefreshCw, Unlock } from "lucide-react";
import { agentLockForceUnlock, agentLocksList, type LocksView } from "../ipc.ts";

interface Props {
  hasFolder: boolean;
  onNotice: (m: string) => void;
}

/** "45 s", "12 min", "3 h" from milliseconds (never negative). */
function age(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  return `${Math.floor(s / 3600)} h`;
}

/** The path as shown: "" is the whole folder. */
const shown = (p: string) => (p === "" ? "(whole folder)" : p);

export function PathLocksPanel({ hasFolder, onNotice }: Props) {
  const [locks, setLocks] = useState<LocksView | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!hasFolder) return;
    try { setLocks(await agentLocksList()); } catch (e) { onNotice((e as Error).message); }
  }, [hasFolder, onNotice]);
  useEffect(() => { void load(); }, [load]);

  const unlock = async (path: string) => {
    // SECURITY: the first click only arms the button; the second one sends (destructive for the agent's work).
    if (confirm !== path) { setConfirm(path); return; }
    setConfirm(null);
    setBusy(true);
    try {
      setLocks(await agentLockForceUnlock([path]));
      onNotice(`Force unlocked ${shown(path)}`);
    } catch (e) {
      onNotice((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (!hasFolder) return null;
  const now = locks?.now_ms ?? 0;

  return (
    <section aria-label="Path locks" className="flex flex-col gap-1">
      <h2 className="flex items-center gap-1 text-xs uppercase tracking-wide text-ide-dim">
        <Lock size={12} aria-hidden />Path locks ({locks?.leases.length ?? 0})
        <button type="button" aria-label="Refresh path locks" onClick={() => void load()} className="ml-auto rounded p-0.5 hover:bg-ide-hover"><RefreshCw size={11} aria-hidden /></button>
      </h2>
      <p className="text-xs text-ide-dim">Agents claim the files they are about to edit so two agents never rewrite the same file. A lock ends when its agent releases it or after {age(locks?.idle_ttl_ms ?? 900000)} without use.</p>
      {locks && locks.leases.length === 0 ? <p className="text-xs text-ide-dim">No agent holds a lock in this folder.</p> : null}
      <ul aria-label="Held paths" className="flex flex-col">
        {(locks?.leases ?? []).map((l) => (
          <li key={`${l.holder}\u0000${l.path}`} className="py-0.5 text-xs">
            <div className="flex items-center gap-2">
              <span className="min-w-0 flex-1 truncate font-mono text-ide-bright" title={shown(l.path)}>{shown(l.path)}</span>
              <span className="shrink-0 text-ide-dim">{l.holder}</span>
              <span className="shrink-0 text-ide-dim" title={`idle ${age(now - l.renewed_ms)}`}>{age(now - l.granted_ms)}</span>
              {confirm === l.path ? (
                <button type="button" disabled={busy} onClick={() => void unlock(l.path)} className="rounded bg-[#a1260d] px-1 text-white">Yes, force unlock</button>
              ) : (
                <button type="button" disabled={busy} onClick={() => void unlock(l.path)} aria-label={`Force unlock ${shown(l.path)}`} title="Force unlock" className="rounded p-0.5 hover:bg-ide-hover"><Unlock size={12} aria-hidden /></button>
              )}
            </div>
            {l.reason || l.turn_scoped ? <div className="truncate text-ide-dim">{l.turn_scoped ? "until the end of its turn" : ""}{l.turn_scoped && l.reason ? " · " : ""}{l.reason}</div> : null}
            {confirm === l.path ? <p role="status" className="text-ide-dim">The agent loses its lock on this path and on everything under it; its unsaved plan may clash with another agent. Click again to confirm.</p> : null}
          </li>
        ))}
      </ul>
      {locks && locks.waiters.length > 0 ? (
        <>
          <h3 className="text-xs text-ide-dim">Waiting ({locks.waiters.length})</h3>
          <ul aria-label="Waiting agents" className="flex flex-col">
            {locks.waiters.map((w, i) => (
              <li key={`${w.holder}-${i}`} className="text-xs">
                <span className="text-ide-bright">{w.holder}</span>
                <span className="text-ide-dim"> waits {age(now - w.since_ms)} for </span>
                <span className="font-mono text-ide-bright">{w.paths.map(shown).join(", ")}</span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </section>
  );
}

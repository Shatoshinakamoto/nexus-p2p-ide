/**
 * DevOrchView.tsx -- the Dev-Orchestrator page (roadmap M7, docs/features/ide-dev-orchestrator.md).
 *
 * Purpose: lets the person run the P2P-AI Go gateway as a local "Dev-Orchestrator" sidecar, lower its slot caps,
 * see the slot board and "My sandboxes", release or unblock a node, and read the setup command lines for a public
 * host and for helper nodes (display only: the IDE never runs them).
 *
 * OPT-IN: OFF by default. Nothing starts until the person turns it on, pins the program (absolute path and SHA-256)
 * and presses Start. The core re-verifies the pin on every start (CWE-494, CWE-426).
 * Trust boundary: node names, states and refusal reasons come from nodes and are untrusted; they are shown as React
 * text and labelled "claimed" (CWE-79). All values go through ipc.ts to the Rust core, which checks them again.
 * Dependencies: React.
 */
import { useCallback, useEffect, useState } from "react";
import {
  devorchBoard, devorchGet, devorchPeerAction, devorchSet, devorchSetupSteps, devorchStart, devorchStop,
  type DevOrchBoard, type DevOrchSettings, type DevOrchView as View, type SetupStep,
} from "../ipc.ts";
import { devorchProblem, hostOk, peerOk, poolLine, shellLine } from "../lib/devorch.ts";
import { ComboInput, ProgramInput } from "./pickers.tsx";

const input = "w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright placeholder:text-ide-dim";
const btn = "rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50";

interface Props { onNotice: (m: string) => void }

export function DevOrchView({ onNotice }: Props) {
  const [view, setView] = useState<View | null>(null);
  const [draft, setDraft] = useState<DevOrchSettings | null>(null);
  const [board, setBoard] = useState<DevOrchBoard | null>(null);
  const [host, setHost] = useState("");
  const [steps, setSteps] = useState<SetupStep[]>([]);
  const [peer, setPeer] = useState("");

  const fail = useCallback((e: unknown) => onNotice((e as Error).message), [onNotice]);
  const take = (v: View) => { setView(v); setDraft(v.settings); };
  useEffect(() => { devorchGet().then(take).catch(fail); }, [fail]);

  const refreshBoard = useCallback(() => { devorchBoard().then(setBoard).catch(fail); }, [fail]);
  useEffect(() => { if (view?.running) refreshBoard(); else setBoard(null); }, [view?.running, refreshBoard]);

  if (!view || !draft) return <p className="px-3 text-ide-dim">Loading.</p>;
  const problem = devorchProblem(draft, view.pools);
  const set = (p: Partial<DevOrchSettings>) => setDraft({ ...draft, ...p });
  const save = (next: DevOrchSettings) => devorchSet(next).then((v) => { take(v); onNotice("Dev-Orchestrator settings saved"); }).catch(fail);

  return (
    <div className="flex flex-col gap-2 px-3 text-xs">
      <p className="text-ide-dim">
        Optional. Runs the P2P-AI gateway program on this computer, on 127.0.0.1 only, to hand out helper slots.
        Off until you turn it on; nothing is started or opened to the network by this page.
      </p>
      {!view.supported && <p role="status" className="text-ide-dim">The sidecar launch is not built for this system yet; settings and setup lines still work.</p>}
      <label className="flex items-center gap-2 text-ide-bright">
        <input type="checkbox" aria-label="Turn the Dev-Orchestrator on" checked={draft.enabled} onChange={(e) => { const next = { ...draft, enabled: e.target.checked }; setDraft(next); if (!next.enabled) void save(next); }} />
        Turn the Dev-Orchestrator on
      </label>

      <fieldset className="flex flex-col gap-1" disabled={!draft.enabled}>
        <legend className="text-ide-dim">Gateway program (pinned)</legend>
        <ProgramInput name="Program" path={draft.program_path} sha256={draft.program_sha256} placeholder="/absolute/path/to/gateway" className={input} onChange={(p) => set({ program_path: p.path, program_sha256: p.sha256 })} onProblem={onNotice} />
        <div className="flex gap-2">
          <label className="flex-1 text-ide-dim">API port
            <input aria-label="API port" type="number" className={input} value={draft.port} min={1024} max={65535} onChange={(e) => set({ port: Number(e.target.value) })} />
          </label>
          <label className="flex-1 text-ide-dim">Node port
            <input aria-label="Node port" type="number" className={input} value={draft.node_port} min={1024} max={65535} onChange={(e) => set({ node_port: Number(e.target.value) })} />
          </label>
        </div>
        <details>
          <summary className="cursor-pointer text-ide-dim">Slot caps (lower only)</summary>
          <div className="grid grid-cols-2 gap-1 pt-1">
            {view.pools.map(([key, max]) => (
              <label key={key} className="text-ide-dim">{key} (max {max})
                <input aria-label={`Cap for ${key}`} type="number" className={input} min={0} max={max} value={draft.slots[key] ?? max}
                  onChange={(e) => {
                    const n = Number(e.target.value);
                    const slots = { ...draft.slots };
                    if (n >= max) delete slots[key]; else slots[key] = n;
                    set({ slots });
                  }} />
              </label>
            ))}
          </div>
        </details>
        {problem && <p role="alert" className="text-red-400">{problem}</p>}
        <div className="flex gap-2">
          <button type="button" className={btn} disabled={problem !== ""} onClick={() => void save(draft)}>Save</button>
          {view.running
            ? <button type="button" className={btn} onClick={() => devorchStop().then(take).catch(fail)}>Stop</button>
            : <button type="button" className={btn} disabled={!view.supported || !view.settings.enabled || problem !== ""} onClick={() => devorchStart().then((v) => { take(v); onNotice("Dev-Orchestrator started on 127.0.0.1"); }).catch(fail)}>Start</button>}
        </div>
      </fieldset>
      <p role="status" className="text-ide-dim">{view.running ? "Running on 127.0.0.1." : "Not running."}</p>

      {board && (
        <section aria-label="Slot board" className="flex flex-col gap-1">
          <div className="flex items-center justify-between"><h3 className="font-semibold text-ide-bright">Slot board</h3><button type="button" className={btn} onClick={refreshBoard}>Refresh</button></div>
          <ul className="text-ide-dim">{view.pools.map(([key]) => <li key={key}>{key}: {poolLine(key, board.board)}</li>)}</ul>
          <p className="text-ide-dim">Blocked keys: {board.board.blocked_keys}. Names below are claimed by the nodes.</p>
          <ul>
            {board.board.nodes.map((n) => (
              <li key={n.peer_id} className="border-t border-ide-line py-1">
                <span className="text-ide-bright">{n.name_claimed || "(no name)"}</span> <span className="text-ide-dim">(claimed)</span> {n.state} {n.pool}
                <div className="text-ide-dim">{n.peer_id.slice(0, 12)}... tools: {n.tools.join(", ") || "none"}</div>
              </li>
            ))}
          </ul>
          <h3 className="font-semibold text-ide-bright">My sandboxes</h3>
          {board.sandboxes.length === 0 ? <p className="text-ide-dim">No node offers a sandbox yet.</p> : (
            <ul>{board.sandboxes.map((s) => <li key={`${s.peer_id}-${s.os}`} className="text-ide-dim">{s.os}: {s.name_claimed || s.peer_id.slice(0, 12)} ({s.state})</li>)}</ul>
          )}
          {board.board.recent.length > 0 && (
            <>
              <h3 className="font-semibold text-ide-bright">Recent refusals</h3>
              <ul>{board.board.recent.map((r, i) => <li key={i} className="text-ide-dim">{r.at} {r.peer_id.slice(0, 12)}... {r.reason}</li>)}</ul>
            </>
          )}
          <label className="text-ide-dim">Node (40-digit peer id)
            {/* The nodes of the board; the name is only what the node claims, so the id is what gets picked. */}
            <ComboInput aria-label="Peer id" className={input} value={peer} maxLength={40} onChange={(v) => setPeer(v.trim())}
              choices={board.board.nodes.map((n) => ({ value: n.peer_id, note: `${n.name_claimed || "no name"} (claimed), ${n.state}` }))} />
          </label>
          <div className="flex gap-2">
            {(["release", "unblock"] as const).map((a) => (
              <button key={a} type="button" className={btn} disabled={!peerOk(peer)} onClick={() => devorchPeerAction(a, peer).then(() => { onNotice(`Node ${a}d`); refreshBoard(); }).catch(fail)}>{a === "release" ? "Release slots" : "Unblock"}</button>
            ))}
          </div>
        </section>
      )}

      <section aria-label="Setup pages" className="flex flex-col gap-1">
        <h3 className="font-semibold text-ide-bright">Setup command lines</h3>
        <p className="text-ide-dim">Shown for you to run on the other computer. The IDE does not run them.</p>
        <input aria-label="Public host" className={input} value={host} maxLength={253} placeholder="public host name or address" onChange={(e) => setHost(e.target.value.trim())} />
        <button type="button" className={btn} disabled={!hostOk(host)} onClick={() => devorchSetupSteps(host, draft.slots).then(setSteps).catch(fail)}>Show command lines</button>
        {steps.map((s) => (
          <div key={s.title} className="border-t border-ide-line pt-1">
            <div className="text-ide-bright">{s.title}</div>
            <pre className="whitespace-pre-wrap break-all rounded bg-ide-bg p-1 text-ide-bright">{shellLine(s.argv)}</pre>
            <div className="text-ide-dim">{s.note}</div>
          </div>
        ))}
      </section>
    </div>
  );
}

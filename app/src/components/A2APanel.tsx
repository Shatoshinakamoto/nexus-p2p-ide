/**
 * A2APanel.tsx -- "Outside agents (A2A)" inside the Agent workspace (plan A2A-3, docs/features/a2a-dispatch.md).
 *
 * Purpose: the person keeps a short allow-list of A2A 1.0 agents (each pinned to its Ed25519 card key), sends one
 * board item to one of them as a remote task, refreshes it, and answers the write question the remote agent asks.
 * Every remote answer is also written to the board's notes by the model actor (shell side, src-tauri/src/a2a.rs).
 *
 * OPT-IN: shown only inside the opt-in Agent workspace; the shell refuses every network call unless
 * NEXUS_A2A_CLIENT=1 is set and NEXUS Offline Mode is off. The panel says so when the switch is off.
 * Trust boundary: remote task text, tool names and arguments are untrusted; React renders them as text only and
 * the panel labels them (CWE-79, OWASP LLM01). Approve/Reject send the exact approval id and arguments SHA-256 the
 * person sees, so a remote agent cannot swap the write after the click (CWE-345).
 * Tokens are never typed here: only the name of a NEXUS_A2A_TOKEN_* environment variable (CWE-522).
 * Adopt from directory (A2A-4a): lists the members of an allow-listed NEXUS hub's signed directory; adopting sends
 * only the hub name, member id and the new name, so the shell (not this view) decides the card address and key from
 * the verified list and checks the member's card before saving (CWE-345, CWE-347).
 * Dependencies: React.
 */
import { useCallback, useEffect, useState } from "react";
import { a2aAdd, a2aAdopt, a2aAgents, a2aDirectory, a2aDecide, a2aDispatch, a2aRemove, a2aStatus, a2aTask, type A2AAgent, type A2AMember, type A2ATask, type AdeItem } from "../ipc.ts";

interface Props {
  items: AdeItem[];
  onNotice: (m: string) => void;
  /** Called after a remote answer was noted on the board, so the board reloads. */
  onChanged: () => void;
}

export function A2APanel({ items, onNotice, onChanged }: Props) {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [agents, setAgents] = useState<A2AAgent[]>([]);
  const [agent, setAgent] = useState("");
  const [item, setItem] = useState("");
  const [task, setTask] = useState<A2ATask | null>(null);
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [card, setCard] = useState("");
  const [key, setKey] = useState("");
  const [tok, setTok] = useState("");
  const [hub, setHub] = useState("");
  const [members, setMembers] = useState<A2AMember[] | null>(null);
  const [member, setMember] = useState("");
  const [adoptName, setAdoptName] = useState("");
  const [adoptTok, setAdoptTok] = useState("");

  const load = useCallback(async () => {
    try {
      setEnabled((await a2aStatus()).enabled);
      const list = await a2aAgents();
      setAgents(list);
      setAgent((a) => a || list[0]?.name || "");
    } catch (e) { onNotice((e as Error).message); }
  }, [onNotice]);
  useEffect(() => { void load(); }, [load]);

  const run = async (f: () => Promise<A2ATask>) => {
    setBusy(true);
    try { const t = await f(); setTask(t); onChanged(); } catch (e) { onNotice((e as Error).message); } finally { setBusy(false); }
  };

  const open = items.filter((i) => i.state !== "done" && i.kind !== "note");

  return (
    <section aria-label="Outside agents (A2A)" className="flex min-w-0 flex-col gap-1">
      <h2 className="text-xs uppercase tracking-wide text-ide-dim">Outside agents (A2A)</h2>
      {enabled === false && (
        <p className="text-xs text-ide-dim">A2A is off. Start the IDE with NEXUS_A2A_CLIENT=1 and turn NEXUS Offline Mode off to send items to an outside agent. You can still review and remove agents below.</p>
      )}
      <p className="text-xs text-ide-dim">Each agent is pinned to its card key; a card that is not signed with that key is refused. Answers from outside agents are untrusted and land in Notes as the model.</p>

      {agents.map((a) => (
        <div key={a.name} className="flex items-center gap-1 text-xs">
          <span className="text-ide-bright">{a.name}</span>
          <span className="min-w-0 flex-1 truncate text-ide-dim">{a.card_url} · key {a.key}…{a.token_env ? ` · token ${a.token_env}` : ""}</span>
          <button type="button" aria-label={`Remove agent ${a.name}`} onClick={() => void a2aRemove(a.name).then(setAgents).catch((e: Error) => onNotice(e.message))} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Remove</button>
        </div>
      ))}

      {agents.length > 0 && (
        <form className="flex flex-wrap gap-1" onSubmit={(e) => { e.preventDefault(); if (agent && item) void run(() => a2aDispatch(agent, item)); }}>
          <label htmlFor="a2a-agent" className="sr-only">Agent</label>
          <select id="a2a-agent" value={agent} onChange={(e) => setAgent(e.target.value)} className="min-w-0 max-w-full rounded border border-ide-line bg-ide-bg px-1 text-ide-bright">
            {agents.map((a) => <option key={a.name} value={a.name}>{a.name}</option>)}
          </select>
          <label htmlFor="a2a-item" className="sr-only">Item</label>
          <select id="a2a-item" value={item} onChange={(e) => setItem(e.target.value)} className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-1 text-ide-bright">
            <option value="">Item to send…</option>
            {open.map((i) => <option key={i.id} value={i.id}>{i.title}</option>)}
          </select>
          <button type="submit" disabled={busy || !enabled || !agent || !item} className="rounded bg-ide-accent px-2 text-white disabled:opacity-50">{busy ? "Waiting…" : "Send"}</button>
        </form>
      )}

      {task && (
        <div className="min-w-0 rounded border border-ide-line p-2 text-xs">
          <div className="break-words text-ide-bright">Task {task.id} on {task.agent} · {task.state}</div>
          <div className="text-[#cca700]">From an outside agent: untrusted text, shown as text only.</div>
          <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-ide-bg p-1 font-mono">{task.text}</pre>
          {task.question && (
            <div className="mt-1 flex flex-col gap-1">
              <div>The agent asks to run <b>{task.question.tool}</b> ({task.question.access}) with:</div>
              <pre className="whitespace-pre-wrap break-all rounded bg-ide-bg p-1 font-mono">{task.question.arguments}</pre>
              <div className="break-all text-ide-dim">arguments SHA-256 {task.question.arguments_sha256} · expires {task.question.expires_at}</div>
              <div className="flex gap-1">
                <button type="button" disabled={busy || !enabled} onClick={() => { const q = task.question!; void run(() => a2aDecide(task.agent, task.id, q.approval_id, q.arguments_sha256, true)); }} className="rounded bg-ide-accent px-2 text-white disabled:opacity-50">Approve this write</button>
                <button type="button" disabled={busy || !enabled} onClick={() => { const q = task.question!; void run(() => a2aDecide(task.agent, task.id, q.approval_id, q.arguments_sha256, false)); }} className="rounded border border-ide-line px-2 hover:bg-ide-hover disabled:opacity-50">Reject</button>
              </div>
            </div>
          )}
          <button type="button" disabled={busy || !enabled} onClick={() => void run(() => a2aTask(task.agent, task.id))} className="mt-1 rounded border border-ide-line px-1.5 hover:bg-ide-hover disabled:opacity-50">Refresh</button>
        </div>
      )}

      {agents.length > 0 && (
        <div className="flex flex-col gap-1 rounded border border-ide-line p-2 text-xs">
          <div className="text-ide-bright">Adopt from a NEXUS hub's directory</div>
          <p className="text-ide-dim">A hub on your list can publish a signed list of its federation members. The list must be signed with the hub's pinned key; a member is added only after its own card checks out with the key the list gives.</p>
          <div className="flex flex-wrap gap-1">
            <label htmlFor="a2a-hub" className="sr-only">Hub</label>
            <select id="a2a-hub" value={hub} onChange={(e) => { setHub(e.target.value); setMembers(null); setMember(""); }} className="min-w-0 max-w-full rounded border border-ide-line bg-ide-bg px-1 text-ide-bright">
              <option value="">Hub…</option>
              {agents.map((a) => <option key={a.name} value={a.name}>{a.name}</option>)}
            </select>
            <button type="button" disabled={busy || !enabled || !hub} onClick={() => { setBusy(true); void a2aDirectory(hub).then((r) => { setMembers(r.members); setMember(r.members[0]?.id ?? ""); if (!r.members.length) onNotice("The hub's directory is empty"); }).catch((er: Error) => onNotice(er.message)).finally(() => setBusy(false)); }} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover disabled:opacity-50">Show members</button>
          </div>
          {members && members.length > 0 && (
            <>
              <div className="text-[#cca700]">Member names and addresses come from the hub: untrusted text, shown as text only.</div>
              <ul className="flex flex-col gap-0.5">
                {members.map((m) => (
                  <li key={m.id} className="flex min-w-0 gap-1">
                    <input type="radio" name="a2a-member" id={`a2a-m-${m.id}`} checked={member === m.id} onChange={() => setMember(m.id)} />
                    <label htmlFor={`a2a-m-${m.id}`} className="min-w-0 flex-1 truncate"><span className="text-ide-bright">{m.name || m.id}</span> <span className="text-ide-dim">{m.id} · {m.card_url} · key {m.key.slice(0, 16)}…</span></label>
                  </li>
                ))}
              </ul>
              <form className="flex flex-wrap gap-1" onSubmit={(e) => { e.preventDefault(); const n = adoptName.trim(); setBusy(true); void a2aAdopt(hub, member, n, adoptTok.trim()).then((r) => { setAgents(r.agents); setAdoptName(""); setAdoptTok(""); onNotice(`Added ${r.card_name || n} from ${hub}'s directory: its card signature checked out`); }).catch((er: Error) => onNotice(er.message)).finally(() => setBusy(false)); }}>
                <label htmlFor="a2a-adopt-name" className="sr-only">Name for the adopted agent</label>
                <input id="a2a-adopt-name" value={adoptName} maxLength={32} onChange={(e) => setAdoptName(e.target.value)} placeholder="add as (a-z, 0-9, -)" className="w-36 max-w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
                <label htmlFor="a2a-adopt-tok" className="sr-only">Token variable for the adopted agent</label>
                <input id="a2a-adopt-tok" value={adoptTok} maxLength={56} onChange={(e) => setAdoptTok(e.target.value)} placeholder="NEXUS_A2A_TOKEN_… (optional)" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
                <button type="submit" disabled={busy || !enabled || !member || !adoptName.trim()} className="rounded border border-ide-line px-2 hover:bg-ide-hover disabled:opacity-50">Check card and add</button>
              </form>
            </>
          )}
        </div>
      )}

      <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void a2aAdd(name.trim(), card.trim(), key.trim(), tok.trim()).then((r) => { setAgents(r.agents); setAgent((a) => a || name.trim()); setName(""); setCard(""); setKey(""); setTok(""); onNotice(`Added ${r.card_name || "agent"}: its card signature checked out`); }).catch((er: Error) => onNotice(er.message)); }}>
        <div className="flex flex-wrap gap-1">
          <label htmlFor="a2a-name" className="sr-only">Agent name</label>
          <input id="a2a-name" value={name} maxLength={32} onChange={(e) => setName(e.target.value)} placeholder="name (a-z, 0-9, -)" className="w-36 max-w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
          <label htmlFor="a2a-card" className="sr-only">Agent Card address</label>
          <input id="a2a-card" value={card} maxLength={2048} onChange={(e) => setCard(e.target.value)} placeholder="https://…/.well-known/agent-card.json" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
        </div>
        <div className="flex flex-wrap gap-1">
          <label htmlFor="a2a-key" className="sr-only">Card key</label>
          <input id="a2a-key" value={key} maxLength={64} onChange={(e) => setKey(e.target.value)} placeholder="card key: 64 hex digits from the agent's owner" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
          <label htmlFor="a2a-tok" className="sr-only">Token variable</label>
          <input id="a2a-tok" value={tok} maxLength={56} onChange={(e) => setTok(e.target.value)} placeholder="NEXUS_A2A_TOKEN_… (optional)" className="w-56 max-w-full rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
        </div>
        <button type="submit" disabled={!enabled || !name.trim() || !card.trim() || !key.trim()} className="self-start rounded border border-ide-line px-2 py-0.5 hover:bg-ide-hover disabled:opacity-50">Check card and add agent</button>
      </form>
    </section>
  );
}

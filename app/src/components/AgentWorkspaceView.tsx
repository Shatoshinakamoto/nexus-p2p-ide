/**
 * AgentWorkspaceView.tsx -- the Agent workspace (the ADE half of the hybrid IDE + ADE; roadmap HX-3,
 * docs/features/ade-board.md, plan docs/roadmap/HYBRID-IDE-ADE-PLAN.md).
 *
 * Purpose: goals, plans and todos for the open folder in a focus / queue / review / done layout (FocusQueue idea),
 * notes, and validation checks whose commands the person approves. The assistant can add and move items with ```ade
 * blocks in its replies (Agent chat: "Apply to board"), but only the person approves checks, records results, sets
 * instructions, removes items or finishes an item with failing or unapproved checks (core: p2p_ide_core::ade).
 *
 * SHP-1 (docs/features/agent-path-locks.md): a Path locks panel lists which agent holds which paths of the folder and
 * who waits, with a person-only Force unlock behind two clicks; shown whether or not the board is on.
 * SHP-5 (docs/features/repository-memory.md): a Repository memory panel (RepoMemoryPanel.tsx), also shown either way.
 * OMS-I3 and OMS-I4 (docs/features/sheets-and-checkers.md): a card can list structured files, which must have no
 * problems before it can be done, and a "Spec change" card carries a proposal, tasks and decisions (SpecCard.tsx).
 * FQK-6/8/42 (docs/features/project-handoff.md): hand-off folders to and from NEXUS Develop (HandoffPanel.tsx).
 * OPT-IN: off by default; nothing is read or written until the person turns it on here.
 * Trust boundary: titles, bodies and commands may come from a model; React renders them as text only (CWE-79).
 * A check's command is shown in full with its approval state before the person approves it (no hidden argv).
 * Dependencies: React, lucide-react icons.
 */
import { useCallback, useEffect, useState } from "react";
import { Check, CircleDot, ListTodo, Trash2, X } from "lucide-react";
import { A2APanel } from "./A2APanel.tsx";
import { HandoffPanel } from "./HandoffPanel.tsx";
import { PathLocksPanel } from "./PathLocksPanel.tsx";
import { ProblemList } from "./ProblemList.tsx";
import { SpecCard } from "./SpecCard.tsx";
import { RepoMemoryPanel } from "./RepoMemoryPanel.tsx";
import { adeAct, adeCheckRun, adeEnabled, adeExportDevelop, adeGet, filesCheck, setAdeEnabled, type FileProblem, type AdeBoard, type AdeExchange, type AdeItem, type AdeKind, type AdeState } from "../ipc.ts";

interface Props {
  hasFolder: boolean;
  /** HX-10: where checks run (the runner and container image chosen in Run and test). */
  runner: string;
  image: string;
  onNotice: (m: string) => void;
}

/** Where an imported record came from and what NEXUS says about it that this board has no column for. */
const cameFrom = (r: AdeExchange) => [typeof r.held?.state === "string" && `in NEXUS: ${r.held.state}`, r.origin].filter(Boolean).map((t) => ` · ${t}`).join("");

const COLUMNS: { state: AdeState; label: string }[] = [
  { state: "focus", label: "Today's focus" },
  { state: "queued", label: "Queue" },
  { state: "review", label: "Needs your review" },
  { state: "done", label: "Done" },
];

export function AgentWorkspaceView({ hasFolder, runner, image, onNotice }: Props) {
  const [running, setRunning] = useState<string | null>(null);
  // Which files the last run of a check did not get, in the core's words.
  const [leftOut, setLeftOut] = useState<Record<string, string>>({});
  // The record whose bin was pressed once.
  const [armed, setArmed] = useState<string | null>(null);
  const [on, setOn] = useState(adeEnabled());
  const [board, setBoard] = useState<AdeBoard | null>(null);
  const [title, setTitle] = useState("");
  const [kind, setKind] = useState<AdeKind>("todo");
  const [checkTitle, setCheckTitle] = useState("");
  const [checkCmd, setCheckCmd] = useState("");
  const [instr, setInstr] = useState<string | null>(null);
  // I8e: export to NEXUS Develop. The JSON is shown as text for the person to copy; nothing is sent anywhere.
  const [pj, setPj] = useState("");
  const [exported, setExported] = useState("");
  // OMS-I3: problems of the files on the cards, by path, as they are on disk. Null: the file is gone. Not in the list: it can't be read.
  const [problems, setProblems] = useState<Record<string, FileProblem[] | null>>({});
  // HX-11: the credits ledger (what this work borrowed and under which licence).
  const [cWhat, setCWhat] = useState("");
  const [cLic, setCLic] = useState("");
  const [cSrc, setCSrc] = useState("");

  const load = useCallback(async () => {
    if (!on || !hasFolder) return;
    try {
      const b = await adeGet();
      setBoard(b);
      // The shell checks 64 files at a time; done cards need no check.
      const files = [...new Set(b.items.filter((i) => i.state !== "done").flatMap((i) => i.files ?? []))];
      const found: Record<string, FileProblem[]> = {};
      for (let i = 0; i < files.length; i += 64) Object.assign(found, await filesCheck(files.slice(i, i + 64)));
      setProblems(found);
    } catch (e) { onNotice((e as Error).message); }
  }, [on, hasFolder, onNotice]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const f = () => { setOn(adeEnabled()); void load(); };
    window.addEventListener("ide-ade-changed", f);
    return () => window.removeEventListener("ide-ade-changed", f);
  }, [load]);

  const act = async (action: string, payload: Record<string, unknown>, done?: string): Promise<boolean> => {
    try {
      await adeAct(action, payload);
      if (done) onNotice(done);
      await load();
      return true;
    } catch (e) {
      onNotice((e as Error).message);
      return false; // the caller keeps what was typed
    }
  };

  if (!on) {
    return (
      <div className="flex flex-col gap-3 px-3">
        <p className="text-ide-dim">
          The Agent workspace keeps goals, a focus queue, notes and checks for this folder next to the code. The assistant
          can add and move items; only you approve checks and finish work. It is new and off by default.
        </p>
        <button type="button" onClick={() => { setAdeEnabled(true); setOn(true); }} className="rounded bg-ide-accent px-3 py-1.5 text-white">Turn on Agent workspace</button>
        {/* SHP-1: path locks are shown even with the board off; they protect files, not board items. */}
        <PathLocksPanel hasFolder={hasFolder} onNotice={onNotice} />
        {/* SHP-5: repository notes do not depend on the board either. */}
        <RepoMemoryPanel hasFolder={hasFolder} onNotice={onNotice} />
      </div>
    );
  }
  if (!hasFolder) return <p className="px-3 text-ide-dim">Open a folder to use its Agent workspace.</p>;
  if (!board) return <p className="px-3 text-ide-dim">Loading…</p>;

  const checkById = (id: string) => board.checks.find((c) => c.id === id);
  const move = (it: AdeItem, state: AdeState) => void act("itemMove", { id: it.id, state });
  // Removing takes a second click: a removed item or check does not come back.
  const remove = (action: "itemRemove" | "checkRemove", id: string, title: string) => {
    if (armed !== id) { setArmed(id); onNotice(`Press the bin again to remove "${title}"`); return; }
    setArmed(null);
    void act(action, { id });
  };
  // Shell-like splitting on spaces only; quotes are not interpreted, so what you see is exactly the argv (CWE-78).
  const argvOf = (s: string) => s.trim().split(/\s+/).filter(Boolean).slice(0, 64);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto px-3 pb-4 text-sm">
      <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); if (title.trim()) void act("itemAdd", { kind, title: title.trim() }).then(() => setTitle("")); }}>
        <label htmlFor="ade-kind" className="sr-only">Kind</label>
        <select id="ade-kind" value={kind} onChange={(e) => setKind(e.target.value as AdeKind)} className="rounded border border-ide-line bg-ide-bg px-1 text-ide-bright">
          <option value="goal">Goal</option><option value="plan">Plan</option><option value="todo">Todo</option><option value="spec">Spec change</option>
        </select>
        <label htmlFor="ade-title" className="sr-only">Title</label>
        <input id="ade-title" value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} placeholder="Add a goal, plan, todo or spec change" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
        <button type="submit" disabled={!title.trim()} className="rounded bg-ide-accent px-2 text-white disabled:opacity-50">Add</button>
      </form>

      <PathLocksPanel hasFolder={hasFolder} onNotice={onNotice} />
      <RepoMemoryPanel hasFolder={hasFolder} onNotice={onNotice} />

      {COLUMNS.map((col) => {
        const items = board.items.filter((i) => i.state === col.state && i.kind !== "note");
        return (
          <section key={col.state} aria-label={col.label} className="flex flex-col gap-1">
            <h2 className="text-xs uppercase tracking-wide text-ide-dim">{col.label} ({items.length})</h2>
            {items.map((it) => (
              <div key={it.id} className="rounded border border-ide-line p-2">
                <div className="flex items-start gap-1">
                  <ListTodo size={13} className="mt-0.5 shrink-0 text-ide-dim" aria-hidden />
                  <div className="min-w-0 flex-1">
                    <div className="break-words text-ide-bright">{it.title}</div>
                    <div className="text-xs text-ide-dim">{it.kind === "spec" ? "spec change" : it.kind} · by {it.by}{cameFrom(it)}{it.checks.length ? ` · checks: ${it.checks.map((c) => checkById(c)?.last || "not run").join(", ")}` : ""}</div>
                  </div>
                  <button type="button" aria-label={armed === it.id ? `Confirm remove ${it.title}` : `Remove ${it.title}`} title={armed === it.id ? "Press again to remove it" : "Remove"} onClick={() => remove("itemRemove", it.id, it.title)} className={`rounded p-1 hover:bg-ide-hover ${armed === it.id ? "text-[#f48771]" : ""}`}><Trash2 size={12} aria-hidden /></button>
                </div>
                {(it.files ?? []).map((f) => (
                  <div key={f} className="mt-1 flex flex-wrap items-center gap-1 text-xs">
                    <span className="min-w-0 flex-1 break-all text-ide-dim">{f}</span>
                    {col.state === "done" ? null : (
                      <>
                        <FileState problems={problems[f]} />
                        <button type="button" aria-label={`Take ${f} off ${it.title}`} title="Take this file off the card" onClick={() => void act("itemUnlinkFile", { id: it.id, path: f })} className="rounded p-0.5 hover:bg-ide-hover"><X size={11} aria-hidden /></button>
                        {problems[f]?.length ? <ProblemList name={f} problems={problems[f] ?? []} /> : null}
                      </>
                    )}
                  </div>
                ))}
                {it.spec ? <SpecCard id={it.id} title={it.title} spec={it.spec} others={board.items.filter((o) => o.spec && o.id !== it.id)} act={act} /> : null}
                <div className="mt-1 flex flex-wrap gap-1 text-xs">
                  {col.state !== "focus" && col.state !== "done" && <button type="button" onClick={() => move(it, "focus")} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Focus</button>}
                  {col.state !== "queued" && col.state !== "done" && <button type="button" onClick={() => move(it, "queued")} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Back to queue</button>}
                  {/* A spec change ends with its own buttons, which say how it ended. */}
                  {col.state !== "done" && !it.spec && <button type="button" onClick={() => move(it, "done")} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Done</button>}
                  {board.checks.length > 0 && col.state !== "done" && (
                    <select aria-label={`Link a check to ${it.title}`} value="" onChange={(e) => e.target.value && void act("itemLinkCheck", { id: it.id, check: e.target.value })} className="rounded border border-ide-line bg-ide-bg px-1">
                      <option value="">Link check…</option>
                      {board.checks.filter((c) => !it.checks.includes(c.id)).map((c) => <option key={c.id} value={c.id}>{c.title}</option>)}
                    </select>
                  )}
                  {col.state !== "done" && <LinkFile title={it.title} link={(path) => act("itemLinkFile", { id: it.id, path })} />}
                </div>
              </div>
            ))}
          </section>
        );
      })}

      <section aria-label="Checks" className="flex flex-col gap-1">
        <h2 className="text-xs uppercase tracking-wide text-ide-dim">Checks</h2>
        <p className="text-xs text-ide-dim">An item with checks is done only when every check passed with the exact command you approved. Changing a command clears its approval.</p>
        {board.checks.map((c) => (
          <div key={c.id} className="rounded border border-ide-line p-2">
            <div className="flex items-center gap-1 text-ide-bright">
              {c.last === "pass" ? <Check size={13} aria-label="passed" /> : c.last === "fail" ? <X size={13} aria-label="failed" /> : <CircleDot size={13} aria-label="not run" />}
              <span className="min-w-0 flex-1 truncate">{c.title}</span>
              <button type="button" aria-label={armed === c.id ? `Confirm remove check ${c.title}` : `Remove check ${c.title}`} title={armed === c.id ? "Press again to remove it" : "Remove"} onClick={() => remove("checkRemove", c.id, c.title)} className={`rounded p-1 hover:bg-ide-hover ${armed === c.id ? "text-[#f48771]" : ""}`}><Trash2 size={12} aria-hidden /></button>
            </div>
            <pre className="mt-1 whitespace-pre-wrap break-all rounded bg-ide-bg p-1 font-mono text-xs">{c.argv.join(" ")}{c.workdir ? `   (in ${c.workdir})` : ""}</pre>
            {leftOut[c.id] ? <p className="mt-1 break-words text-xs text-[#cca700]">{leftOut[c.id]}</p> : null}
            <div className="mt-1 flex flex-wrap gap-1 text-xs">
              <span className="text-ide-dim">{c.approved ? "approved" : "not approved"}{cameFrom(c)}</span>
              {!c.approved && <button type="button" onClick={() => void act("checkApprove", { id: c.id }, `Approved ${c.title}`)} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Approve this command</button>}
              {c.approved && (
                <button type="button" disabled={running !== null} onClick={() => { setRunning(c.id); void adeCheckRun(c.id, runner, image).then((r) => { setLeftOut((x) => ({ ...x, [c.id]: r.left_out ?? "" })); onNotice(`${c.title}: ${r.exit_code === 0 && !r.error && !r.timed_out ? "passed" : "failed"} (exit ${r.exit_code ?? "none"})`); }).catch((e: Error) => onNotice(e.message)).finally(() => { setRunning(null); void load(); }); }} className="rounded bg-ide-accent px-1.5 text-white disabled:opacity-50">
                  {running === c.id ? "Running…" : `Run (${runner === "local-os" ? "local sandbox" : runner === "container" ? "container" : runner === "codex-local" ? "Codex sandbox" : "gateway sandbox"})`}
                </button>
              )}
              {c.approved && <button type="button" onClick={() => void act("checkRecord", { id: c.id, passed: true })} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Record pass</button>}
              {c.approved && <button type="button" onClick={() => void act("checkRecord", { id: c.id, passed: false })} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Record fail</button>}
            </div>
          </div>
        ))}
        <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); const argv = argvOf(checkCmd); if (checkTitle.trim() && argv.length) void act("checkAdd", { title: checkTitle.trim(), argv }).then(() => { setCheckTitle(""); setCheckCmd(""); }); }}>
          <label htmlFor="ade-check-title" className="sr-only">Check name</label>
          <input id="ade-check-title" value={checkTitle} maxLength={200} onChange={(e) => setCheckTitle(e.target.value)} placeholder="Check name, e.g. unit tests" className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
          <label htmlFor="ade-check-cmd" className="sr-only">Check command</label>
          <input id="ade-check-cmd" value={checkCmd} maxLength={2000} onChange={(e) => setCheckCmd(e.target.value)} placeholder="Command, e.g. cargo test" className="rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
          <button type="submit" disabled={!checkTitle.trim() || !checkCmd.trim()} className="self-start rounded bg-ide-accent px-2 py-0.5 text-white disabled:opacity-50">Add check</button>
        </form>
      </section>

      <section aria-label="Notes" className="flex flex-col gap-1">
        <h2 className="text-xs uppercase tracking-wide text-ide-dim">Notes ({board.notes.length})</h2>
        {board.notes.slice(-20).reverse().map((n) => (
          <div key={n.id} className="rounded border border-ide-line p-2"><div className="text-ide-bright">{n.title}</div>{n.body && <p className="whitespace-pre-wrap text-xs">{n.body}</p>}<div className="text-xs text-ide-dim">by {n.by}{cameFrom(n)}</div></div>
        ))}
      </section>

      <A2APanel items={board.items} onNotice={onNotice} onChanged={() => void load()} />

      <section aria-label="Instructions" className="flex flex-col gap-1">
        <h2 className="text-xs uppercase tracking-wide text-ide-dim">Instructions for agents (only you can change these)</h2>
        <label htmlFor="ade-instr" className="sr-only">Instructions</label>
        <p className="text-xs text-ide-dim">While this view is on, they go with every message you send with Tools on, together with the titles on the board.</p>
        <textarea id="ade-instr" rows={3} maxLength={16384} value={instr ?? board.instructions} onChange={(e) => setInstr(e.target.value)} className="rounded border border-ide-line bg-ide-bg p-1 text-ide-bright" />
        {instr !== null && instr !== board.instructions && <button type="button" onClick={() => void act("instructionsSet", { text: instr }, "Saved instructions").then(() => setInstr(null))} className="self-start rounded bg-ide-accent px-2 py-0.5 text-white">Save instructions</button>}
      </section>

      <section aria-label="Credits" className="flex flex-col gap-1">
        <h2 className="text-xs uppercase tracking-wide text-ide-dim">Credits ({board.credits?.length ?? 0})</h2>
        <p className="text-xs text-ide-dim">What this work borrowed and its licence as the source states it. Entries the assistant adds stay unconfirmed until you check them.</p>
        {(board.credits ?? []).map((c) => (
          <div key={c.id} className="rounded border border-ide-line p-2 text-xs">
            <div className="text-ide-bright">{c.what} <span className="text-ide-dim">· {c.licence}</span></div>
            {c.source && <div className="select-text break-all text-ide-dim">{c.source}</div>}
            <div className="mt-1 flex gap-1">
              <span className={c.confirmed ? "text-ide-dim" : "text-[#cca700]"}>{c.confirmed ? `confirmed · by ${c.by}` : `not confirmed · by ${c.by}`}</span>
              {!c.confirmed && <button type="button" onClick={() => void act("creditConfirm", { id: c.id })} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Confirm</button>}
              <button type="button" aria-label={`Remove credit ${c.what}`} onClick={() => void act("creditRemove", { id: c.id })} className="rounded p-0.5 hover:bg-ide-hover"><Trash2 size={11} aria-hidden /></button>
            </div>
          </div>
        ))}
        <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void act("creditAdd", { what: cWhat.trim(), licence: cLic.trim(), source: cSrc.trim() }).then(() => { setCWhat(""); setCLic(""); setCSrc(""); }); }}>
          <label htmlFor="ade-c-what" className="sr-only">Credit: what was borrowed</label>
          <input id="ade-c-what" value={cWhat} maxLength={200} onChange={(e) => setCWhat(e.target.value)} placeholder="What was borrowed (idea, code, data, model)" className="rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
          <div className="flex gap-1">
            <label htmlFor="ade-c-lic" className="sr-only">Credit: licence</label>
            <input id="ade-c-lic" value={cLic} maxLength={100} onChange={(e) => setCLic(e.target.value)} placeholder="Licence (e.g. MIT)" className="w-28 rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
            <label htmlFor="ade-c-src" className="sr-only">Credit: https link</label>
            <input id="ade-c-src" value={cSrc} maxLength={2048} onChange={(e) => setCSrc(e.target.value)} placeholder="https:// link (optional)" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
          </div>
          <button type="submit" disabled={!cWhat.trim() || !cLic.trim()} className="self-start rounded bg-ide-accent px-2 py-0.5 text-white disabled:opacity-50">Add credit</button>
        </form>
      </section>

      <section aria-label="Share with NEXUS Develop" className="flex flex-col gap-1">
        <h2 className="text-xs uppercase tracking-wide text-ide-dim">Share with NEXUS Develop</h2>
        <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); void adeExportDevelop(pj.trim()).then((v) => setExported(JSON.stringify(v, null, 1))).catch((er: Error) => onNotice(er.message)); }}>
          <label htmlFor="ade-pj" className="sr-only">Develop project id</label>
          <input id="ade-pj" value={pj} maxLength={19} onChange={(e) => setPj(e.target.value)} placeholder="pj_… project id" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 font-mono text-ide-bright" />
          <button type="submit" disabled={!pj.trim()} className="rounded border border-ide-line px-2 hover:bg-ide-hover disabled:opacity-50">Export</button>
        </form>
        {exported && <textarea aria-label="Develop export" readOnly rows={6} value={exported} className="rounded border border-ide-line bg-ide-bg p-1 font-mono text-xs" />}
        <p className="text-xs text-ide-dim">Ids keep their 16-hex core, so the same item is the same item in both apps. Check approvals are not exported: approve again where the command runs. For a NEXUS that knows hand-off folders, use the folder below: it also carries deletions and the fields only NEXUS shows.</p>
      </section>
      <HandoffPanel project={board.develop_project ?? ""} onNotice={onNotice} onChanged={() => void load()} />

      <button type="button" onClick={() => { setAdeEnabled(false); setOn(false); }} className="self-start text-xs text-ide-dim underline">Turn off Agent workspace</button>
    </div>
  );
}

/** OMS-I3: puts a structured file (sheet, model file, JSON) on a card. The core checks the path and the kind. */
/** What the saved file on a card says about closing the card; the same answer as the core's rule for "done". */
function FileState({ problems }: { problems: FileProblem[] | null | undefined }) {
  if (problems === undefined) return <span className="text-[#f48771]">can't be read</span>;
  if (problems === null) return <span className="text-ide-dim">deleted, doesn't hold the card open</span>;
  return problems.length === 0 ? <span className="text-[#89d185]">no problems</span> : null;
}

function LinkFile({ title, link }: { title: string; link: (path: string) => Promise<boolean> }) {
  const [path, setPath] = useState<string | null>(null);
  if (path === null) return <button type="button" aria-label={`Link a file to ${title}`} onClick={() => setPath("")} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Link file…</button>;
  return (
    <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); if (path.trim()) void link(path.trim()).then((ok) => { if (ok) setPath(null); }); }}>
      <input aria-label={`File for ${title}`} autoFocus value={path} maxLength={1024} onChange={(e) => setPath(e.target.value)} placeholder="bench/runs.nxs" className="w-40 rounded border border-ide-line bg-ide-bg px-1 font-mono text-ide-bright" />
      <button type="submit" disabled={!path.trim()} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover disabled:opacity-50">Link</button>
      <button type="button" onClick={() => setPath(null)} className="rounded border border-ide-line px-1.5 hover:bg-ide-hover">Cancel</button>
    </form>
  );
}

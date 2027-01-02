/**
 * MissionsView.tsx -- the Missions side bar: Autopilot and Auto Improve on the gateway (phase I4,
 * docs/features/missions.md).
 *
 * Purpose: missions run on a Go gateway, on a project that holds a copy of the open folder. Here the person links
 * the folder to a project, sends the folder (secrets stay home), switches Autopilot and Auto Improve on for the
 * project, starts a mission with a goal (and, for Autopilot, the checks that say when it is done), watches it,
 * approves or rejects the write calls it asks for, triages Auto Improve's proposals, and brings the finished work
 * back into "Changes to review", where each file is accepted or rejected in the diff view as in Agent chat.
 * NBS-51 (docs/features/benchmark-scores.md): the model list says which models are below the person's minimum score for
 * the chosen kind of mission; the shell refuses such a mission before anything is sent.
 * Trust boundary: everything shown here comes from the gateway (untrusted). It is cleaned in Rust and rendered with
 * React text nodes only; approval arguments are shown verbatim in a <pre>; proposal sources are plain text, never
 * links (CWE-79, OWASP LLM01). Nothing a mission or proposal says is run by the IDE.
 */
import { useCallback, useEffect, useState } from "react";
import { Check, Download, Link2, Pause, Play, RefreshCw, Rocket, Send, Sparkles, Square, Unlink, X } from "lucide-react";
import {
  approvalDecide, approvalsList, gatewayCheck, missionControl, missionProject, missionPutBack, missionStart, missionsList, missionToolPlan, missionWritten, projectCollect,
  gatewayUsable, projectCreate, projectLink, projectPull, projectPush, projectsList, proposalAct, proposalsList, switchesSet,
  type ApprovalView, type CheckInput, type GatewayView, type MissionView, type ProjectState, type ProjectView,
  type ProposalView, type PushReport, type Skipped, type Switches, type ToolPlanView,
} from "../ipc.ts";
import { Tip } from "./Tip.tsx";
import { LongRunPanel } from "./LongRunPanel.tsx";
import { ProjectLicencePanel } from "./ProjectLicencePanel.tsx";
import { ModelScores, useBenchModels } from "./ModelScores.tsx";
import { optionText } from "../lib/benchScores.ts";
import { ComboInput } from "./pickers.tsx";
import { CHECK_COMMANDS, CHECK_IDS } from "../lib/easy.ts";

interface Props {
  gateway: GatewayView | null;
  folderName: string | null;
  onNotice: (m: string) => void;
  onOpenGateways: () => void;
  /** Files were added to "Changes to review"; the parent refreshes the list and may open Agent chat. */
  /** Files wait in "Changes to review". `stay`: do not switch to the chat, this view has a list to show. */
  onPulled: (count: number, stay: boolean) => void;
  /** Told for each file that was written outside the editor. */
  onFileWritten: (rel: string) => void;
  /** The linked project's switches (or null), for the status bar. */
  onSwitches: (s: Switches | null) => void;
}

interface CheckRow { id: string; kind: "tests" | "command"; framework: string; command: string }

const FRAMEWORKS = ["pytest", "unittest", "npm", "cargo", "go", "make"];
const btn = "flex items-center gap-1 rounded border border-ide-line px-2 py-1 hover:bg-ide-hover disabled:opacity-50";
const primary = "flex items-center gap-1 rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50";
const section = "flex flex-col gap-2 border-t border-ide-line px-3 py-2";
const head = "text-[11px] uppercase tracking-wide text-ide-dim";

/** Turns a command line typed by the person into words (split on spaces; no shell, no quoting rules). */
const words = (s: string) => s.split(" ").map((w) => w.trim()).filter(Boolean);

export function MissionsView({ gateway, folderName, onNotice, onOpenGateways, onPulled, onFileWritten, onSwitches }: Props) {
  const [st, setSt] = useState<ProjectState | null>(null);
  const [projects, setProjects] = useState<ProjectView[] | null>(null);
  const [newName, setNewName] = useState(folderName ?? "");
  const [busy, setBusy] = useState("");
  const [push, setPush] = useState<PushReport | null>(null);
  const [missions, setMissions] = useState<MissionView[]>([]);
  const [proposals, setProposals] = useState<ProposalView[]>([]);
  const [approvals, setApprovals] = useState<Record<string, ApprovalView[]>>({});
  const [models, setModels] = useState<string[]>([]);
  const [kind, setKind] = useState<"autopilot" | "improve">("autopilot");
  const [goal, setGoal] = useState("");
  const [model, setModel] = useState("");
  const bench = useBenchModels(models);
  const [checks, setChecks] = useState<CheckRow[]>([{ id: "tests", kind: "tests", framework: "pytest", command: "" }]);
  const [stopArmed, setStopArmed] = useState<string | null>(null);
  // I8c: where the mission's checks would run, and the person's per-mission yes for a public sandbox (never stored).
  const [toolPlan, setToolPlan] = useState<ToolPlanView | null>(null);
  const [sandboxAck, setSandboxAck] = useState(false);
  // I8d: missions whose plan panel is open.
  const [openPlans, setOpenPlans] = useState<Record<string, boolean>>({});

  const fail = useCallback((e: unknown) => onNotice((e as Error).message), [onNotice]);

  const hasCreds = gatewayUsable(gateway);
  const supportsMissions = Boolean(gateway && hasCreds && gateway.kind !== "tandemforge" && gateway.kind !== "nexus");
  // Files only the project has, while the person decides about them; and what the last "Review changes" left out.
  const [onlyThere, setOnlyThere] = useState<string[] | null>(null);
  const [left, setLeft] = useState<Skipped[]>([]);
  // Files wait for review in the chat, while this view stays open because of the list above.
  const [waiting, setWaiting] = useState(0);
  // The gateway asked for the person's yes: these steering files would change (with the answer about removals).
  const [flowAsk, setFlowAsk] = useState<{ files: string[]; remove: string[] | null } | null>(null);
  // Files accepted from the last "Review changes", which can be put back in one step.
  const [written, setWritten] = useState<string[]>([]);
  const refresh = useCallback(async () => {
    if (!supportsMissions || !folderName) return;
    try {
      const s = await missionProject();
      setSt(s);
      setWritten(await missionWritten().catch(() => []));
      onSwitches(s.switches);
      if (s.project_id) {
        setMissions(await missionsList().catch(() => []));
        setProposals(await proposalsList().catch(() => []));
      }
    } catch (e) {
      fail(e);
    }
  }, [supportsMissions, folderName, fail, onSwitches]);

  useEffect(() => {
    setSt(null);
    setProjects(null);
    setPush(null);
    setOnlyThere(null);
    setFlowAsk(null);
    setLeft([]);
    setWaiting(0);
    setMissions([]);
    setProposals([]);
    setNewName(folderName ?? "");
    void refresh();
  }, [gateway?.id, folderName, refresh]);

  useEffect(() => {
    setModels([]);
    if (!supportsMissions || !gateway) return;
    gatewayCheck(gateway.id).then((r) => {
      setModels(r.models);
      setModel((m) => (r.models.includes(m) ? m : (r.models[0] ?? "")));
    }).catch(() => undefined);
  }, [gateway?.id, supportsMissions]);

  // I8c: re-check the tool lane when the kind, gateway or project changes; the confirmation resets each time.
  const linkedProject = st?.project_id ?? null;
  useEffect(() => {
    setToolPlan(null);
    setSandboxAck(false);
    if (!supportsMissions || !linkedProject) return;
    missionToolPlan(kind).then(setToolPlan).catch(() => undefined);
  }, [kind, gateway?.id, linkedProject, supportsMissions]);

  // While a mission runs, refresh its state every 10 seconds.
  const running = missions.some((m) => m.state === "running");
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => void refresh(), 10_000);
    return () => clearInterval(t);
  }, [running, refresh]);

  const run = async (label: string, f: () => Promise<void>) => {
    setBusy(label);
    try { await f(); } catch (e) { fail(e); } finally { setBusy(""); }
  };

  if (!folderName) return <p className="px-3 text-ide-dim">Open a folder first. Missions work on a copy of the open folder on a gateway.</p>;
  if (!gateway) {
    return (
      <div className="flex flex-col gap-2 px-3">
        <p className="text-ide-dim">Missions run on a gateway. Add one first.</p>
        <button type="button" className={primary} onClick={onOpenGateways}>Open Gateways</button>
      </div>
    );
  }
  if (gateway.kind === "tandemforge" || gateway.kind === "nexus") {
    return (
      <div className="flex flex-col gap-3 px-3">
        <p className="text-ide-dim">Missions run on a P2P-AI gateway project. {gateway.name} is a local model engine on this computer — use Agent chat for local work, or switch to a remote gateway.</p>
        <button type="button" onClick={onOpenGateways} className="rounded bg-ide-accent px-3 py-1.5 text-white">Open Gateways</button>
      </div>
    );
  }
  if (!hasCreds) return <p className="px-3 text-ide-dim">Add a key (or link an account) for {gateway.name} in the Gateways view first.</p>;
  if (!st) return <p className="px-3 text-ide-dim">Loading…</p>;
  // A plain model endpoint (Ollama, LM Studio and the like) answers 404 to the projects API: say so instead of
  // offering a link that would only fail when the folder is sent.
  if (st.no_projects) {
    return (
      <div className="flex flex-col gap-3 px-3">
        <p className="text-ide-dim">Missions run on a P2P-AI gateway project. {st.gateway_name} is a model endpoint without projects (for example Ollama): use Agent chat with it, or switch to a P2P-AI gateway.</p>
        <button type="button" onClick={onOpenGateways} className={primary}>Open Gateways</button>
      </div>
    );
  }

  // ---- not linked yet: pick or create a project
  if (!st.project_id) {
    return (
      <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3 pb-3">
        <p className="text-ide-dim">Link this folder to a project on {st.gateway_name}. The folder is sent there for missions; files that may hold secrets (.env, keys, .git) stay on this computer.</p>
        <label className="flex flex-col gap-1">New project name
          <input aria-label="New project name" value={newName} onChange={(e) => setNewName(e.target.value)} className="rounded border border-ide-line bg-ide-bg px-2 py-1" />
        </label>
        <button type="button" className={primary} disabled={!!busy || !newName.trim()} onClick={() => void run("create", async () => {
          const p = await projectCreate(newName.trim());
          onNotice(`Created project ${p.name}`);
          await refresh();
        })}>Create project and link</button>
        <button type="button" className={btn} disabled={!!busy} onClick={() => void run("list", async () => setProjects(await projectsList()))}>
          <Link2 size={14} aria-hidden />Link an existing project…
        </button>
        {projects ? (
          <ul aria-label="Gateway projects" className="flex flex-col gap-1">
            {projects.length === 0 ? <li className="text-ide-dim">No projects for this key yet.</li> : null}
            {projects.map((p) => (
              <li key={p.id} className="flex items-center gap-2">
                <span className="flex-1 truncate" title={p.name}>{p.name}</span>
                <span className="text-xs text-ide-dim">{p.role} · {p.file_count} files</span>
                <button type="button" className={btn} onClick={() => void run("link", async () => { await projectLink(p.id, p.name); await refresh(); })}>Link</button>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    );
  }

  const sw = st.switches;
  const copyReady = st.sync?.state === "ready";
  const setSwitch = (autopilot: boolean, autoImprove: boolean) =>
    void run("switch", async () => { const s = await switchesSet(autopilot, autoImprove); setSt({ ...st, switches: s }); onSwitches(s); });

  const start = () => void run("start", async () => {
    const list: CheckInput[] = kind === "autopilot"
      ? checks.map((c) => (c.kind === "tests" ? { id: c.id, kind: "tests", framework: c.framework } : { id: c.id, kind: "command", argv: words(c.command) }))
      : [];
    const m = await missionStart(kind, goal, model, list, sandboxAck);
    onNotice(`${m.kind === "autopilot" ? "Autopilot" : "Auto Improve"} started`);
    setGoal("");
    setSandboxAck(false); // per mission: the next one asks again
    await refresh();
  });

  /** Sends the folder. `remove` null asks first when the project has files that this folder does not have. */
  const sendFolder = (remove: string[] | null, confirmFlow = false) => void run("push", async () => {
    const r = await projectPush(remove, confirmFlow);
    if (remove === null && r.kept?.length) { setFlowAsk(null); setOnlyThere(r.kept); return; }
    setOnlyThere(null);
    setFlowAsk(r.asks_flow ? { files: r.flow_files ?? [], remove } : null);
    if (r.asks_flow) return;
    setPush(r);
    onNotice(`Sent ${r.uploaded} files, removed ${r.deleted}, ${r.unchanged} unchanged${r.kept?.length ? `, ${r.kept.length} kept in the project only` : ""}`);
    await refresh();
  });

  const showApprovals = (m: MissionView) => void run("approvals", async () => {
    const a = await approvalsList(m.run_id);
    setApprovals((x) => ({ ...x, [m.id]: a }));
  });

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-y-auto pb-3">
      <div className="flex flex-col gap-1 px-3 pb-2">
        <div className="flex items-center gap-2">
          <span className="flex-1 truncate text-ide-bright" title={st.project_name}>{st.project_name}</span>
          <Tip text="Refresh"><button type="button" aria-label="Refresh missions" className="rounded p-1 hover:bg-ide-hover" onClick={() => void refresh()}><RefreshCw size={14} aria-hidden /></button></Tip>
          <Tip text="Unlink this folder from the project (nothing is deleted on the gateway)">
            <button type="button" aria-label="Unlink project" className="rounded p-1 hover:bg-ide-hover" onClick={() => void run("unlink", async () => { await projectLink(null, ""); await refresh(); })}><Unlink size={14} aria-hidden /></button>
          </Tip>
        </div>
        <span className="text-xs text-ide-dim">on {st.gateway_name} · copy on a node: {st.sync?.state || "none"}</span>
        {st.note ? <span className="text-xs text-[#f48771]">{st.note}</span> : null}
        <button type="button" className={primary} disabled={!!busy || onlyThere !== null || flowAsk !== null} onClick={() => sendFolder(null)}><Send size={14} aria-hidden />{busy === "push" ? "Sending…" : "Send folder to the project"}</button>
        {onlyThere ? (
          <div role="alertdialog" aria-label="Files only in the project" className="flex flex-col gap-1 rounded border border-[#cca700] bg-[#3a3000] p-2 text-xs text-ide-bright">
            <span>Nothing was sent yet. {onlyThere.length === 1 ? "One file is" : `${onlyThere.length} files are`} in the project but not in this folder. A mission may have made {onlyThere.length === 1 ? "it" : "them"}: then use "Bring the work back" first.</span>
            <ul className="max-h-32 overflow-auto font-mono">{onlyThere.slice(0, 200).map((f) => <li key={f} className="break-all">{f}</li>)}</ul>
            {onlyThere.length > 200 ? <span>and {onlyThere.length - 200} more</span> : null}
            <div className="flex flex-wrap gap-1">
              <button type="button" className={primary} disabled={!!busy} onClick={() => sendFolder([])}>Send and keep them</button>
              <button type="button" className={btn} disabled={!!busy} onClick={() => sendFolder(onlyThere)}>Send and remove them</button>
              <button type="button" className={btn} disabled={!!busy} onClick={() => setOnlyThere(null)}>Cancel</button>
            </div>
          </div>
        ) : null}
        {flowAsk ? (
          <div role="alertdialog" aria-label="Files that steer later runs" className="flex flex-col gap-1 rounded border border-[#cca700] bg-[#3a3000] p-2 text-xs text-ide-bright">
            <span>Nothing was sent yet. This would change files that tell the project's later missions and flows what to do. Send them only if you know what is in them.</span>
            {flowAsk.files.length ? <ul className="max-h-32 overflow-auto font-mono">{flowAsk.files.slice(0, 200).map((f) => <li key={f} className="break-all">{f}</li>)}</ul> : null}
            <div className="flex flex-wrap gap-1">
              <button type="button" className={btn} disabled={!!busy} onClick={() => sendFolder(flowAsk.remove, true)}>Change them</button>
              <button type="button" className={primary} disabled={!!busy} onClick={() => setFlowAsk(null)}>Cancel</button>
            </div>
          </div>
        ) : null}
        {push ? (
          <div aria-label="Last send" className="text-xs text-ide-dim">
            Version {push.version}: {push.uploaded} sent, {push.deleted} removed, {push.unchanged} unchanged. Copy: {push.copy || "none"}.
            {push.skipped.length ? (
              <details><summary>{push.skipped.length} kept on this computer</summary>
                <ul>{push.skipped.slice(0, 100).map((s) => <li key={s.rel}>{s.rel}: {s.reason}</li>)}</ul>
              </details>
            ) : null}
          </div>
        ) : null}
      </div>

      <div className={section}>
        <span className={head}>Switches for this project</span>
        {sw?.disabled ? <span className="text-xs text-[#f48771]">The gateway's administrator has switched missions off.</span> : null}
        <Tip text={sw?.autopilot_available ? "Autopilot works on a goal until your checks pass. Every file change waits for your approval." : "This gateway does not offer Autopilot."}>
          <label className="flex items-center gap-2"><input type="checkbox" aria-label="Autopilot" disabled={!sw?.autopilot_available || !!busy} checked={!!sw?.autopilot} onChange={(e) => setSwitch(e.target.checked, !!sw?.auto_improve)} /><Rocket size={14} aria-hidden />Autopilot</label>
        </Tip>
        <Tip text={sw?.improve_available ? "Auto Improve suggests ideas from a summary of the project. It never changes files." : "This gateway does not offer Auto Improve."}>
          <label className="flex items-center gap-2"><input type="checkbox" aria-label="Auto Improve" disabled={!sw?.improve_available || !!busy} checked={!!sw?.auto_improve} onChange={(e) => setSwitch(!!sw?.autopilot, e.target.checked)} /><Sparkles size={14} aria-hidden />Auto Improve</label>
        </Tip>
      </div>

      <div className={section}>
        <ProjectLicencePanel />
      </div>

      <div className={section}>
        <span className={head}>Start a mission</span>
        <div className="flex gap-3">
          <label className="flex items-center gap-1"><input type="radio" name="kind" checked={kind === "autopilot"} onChange={() => setKind("autopilot")} />Autopilot</label>
          <label className="flex items-center gap-1"><input type="radio" name="kind" checked={kind === "improve"} onChange={() => setKind("improve")} />Auto Improve</label>
        </div>
        <textarea aria-label="Mission goal" value={goal} onChange={(e) => setGoal(e.target.value)} rows={3} placeholder={kind === "autopilot" ? "What should be done? e.g. Make the tests pass" : "What should it look for? e.g. Integrations for CI systems"} className="rounded border border-ide-line bg-ide-bg px-2 py-1" />
        <select aria-label="Mission model" value={model} onChange={(e) => setModel(e.target.value)} className="rounded border border-ide-line bg-ide-bg px-1 py-1">
          {models.map((m) => <option key={m} value={m}>{optionText(m, bench.models[m], kind)}</option>)}
        </select>
        <ModelScores views={bench} model={model} role={kind} />
        {kind === "autopilot" ? (
          <div className="flex flex-col gap-1" aria-label="Done when">
            <span className="text-xs text-ide-dim">Done when these checks pass (run by the gateway, not the model):</span>
            {checks.map((c, i) => (
              <div key={i} className="flex items-center gap-1">
                <ComboInput choices={CHECK_IDS} aria-label="Check name" value={c.id} onChange={(t) => setChecks(checks.map((x, j) => (j === i ? { ...x, id: t } : x)))} className="max-w-24" />
                <select aria-label="Check type" value={c.kind} onChange={(e) => setChecks(checks.map((x, j) => (j === i ? { ...x, kind: e.target.value as CheckRow["kind"] } : x)))} className="rounded border border-ide-line bg-ide-bg">
                  <option value="tests">tests</option><option value="command">command</option>
                </select>
                {c.kind === "tests" ? (
                  <select aria-label="Test framework" value={c.framework} onChange={(e) => setChecks(checks.map((x, j) => (j === i ? { ...x, framework: e.target.value } : x)))} className="flex-1 rounded border border-ide-line bg-ide-bg">
                    {FRAMEWORKS.map((f) => <option key={f} value={f}>{f}</option>)}
                  </select>
                ) : (
                  <ComboInput choices={CHECK_COMMANDS} aria-label="Check command" placeholder="ruff check ." value={c.command} onChange={(t) => setChecks(checks.map((x, j) => (j === i ? { ...x, command: t } : x)))} className="flex-1 font-mono" />
                )}
                <button type="button" aria-label="Remove check" className="rounded p-0.5 hover:bg-ide-hover" disabled={checks.length === 1} onClick={() => setChecks(checks.filter((_, j) => j !== i))}><X size={12} aria-hidden /></button>
              </div>
            ))}
            {checks.length < 8 ? <button type="button" className="self-start text-xs underline" onClick={() => setChecks([...checks, { id: `check${checks.length + 1}`, kind: "command", framework: "pytest", command: "" }])}>Add a check</button> : null}
            {!copyReady ? <span className="text-xs text-ide-dim">Autopilot works on the node copy; send the folder first and wait until the copy is ready.</span> : null}
          </div>
        ) : null}
        {toolPlan?.plan.lane === "no_tools" ? (
          <div aria-label="Tool lane" className="flex flex-col gap-1 text-xs text-[#f48771]">
            <span>{toolPlan.plan.message}</span>
            <button type="button" className={btn} onClick={onOpenGateways}>Find a gateway that runs tools</button>
          </div>
        ) : null}
        {toolPlan?.plan.lane === "needs_ack" ? (
          <label aria-label="Tool lane" className="flex items-start gap-2 text-xs">
            <input type="checkbox" aria-label="Confirm public sandbox for this mission" checked={sandboxAck} onChange={(e) => setSandboxAck(e.target.checked)} />
            <span>{toolPlan.plan.message}</span>
          </label>
        ) : null}
        {toolPlan?.lane && toolPlan.lane.oses.length ? <span className="text-xs text-ide-dim">Checks can run on: {toolPlan.lane.oses.join(", ")}</span> : null}
        <button type="button" className={primary} disabled={!!busy || goal.trim().length < 3 || !model || (kind === "autopilot" ? !sw?.autopilot : !sw?.auto_improve) || toolPlan?.plan.lane === "no_tools" || (toolPlan?.plan.lane === "needs_ack" && !sandboxAck)} onClick={start}>
          <Play size={14} aria-hidden />Start {kind === "autopilot" ? "Autopilot" : "Auto Improve"}
        </button>
      </div>

      <div className={section}>
        <span className={head}>Missions</span>
        {missions.length === 0 ? <span className="text-ide-dim">No missions on this project yet.</span> : null}
        <ul aria-label="Missions" className="flex flex-col gap-2">
          {missions.map((m) => (
            <li key={m.id} className="flex flex-col gap-1 rounded border border-ide-line p-2">
              <div className="flex items-center gap-1">
                {m.kind === "autopilot" ? <Rocket size={13} aria-hidden /> : <Sparkles size={13} aria-hidden />}
                <span className="flex-1 truncate" title={m.goal}>{m.goal}</span>
                <span className="text-xs">{m.state}</span>
              </div>
              <span className="text-xs text-ide-dim">
                cycle {m.cycle}/{m.max_cycles} · {m.tokens} tokens
                {m.kind === "autopilot" ? ` · checks ${m.checks_passed}/${m.checks_total} · tasks ${m.tasks_done}/${m.tasks_total}` : ` · ${m.proposals_created} ideas`}
              </span>
              {m.reason ? <span className="text-xs text-ide-dim">{m.reason}</span> : null}
              <div className="flex flex-wrap gap-1">
                {m.state === "running" ? <button type="button" className={btn} onClick={() => void run("ctl", async () => { await missionControl(m.id, "pause"); await refresh(); })}><Pause size={12} aria-hidden />Pause</button> : null}
                {m.state === "paused" || m.state === "stalled" ? <button type="button" className={btn} onClick={() => void run("ctl", async () => { await missionControl(m.id, "resume"); await refresh(); })}><Play size={12} aria-hidden />Resume</button> : null}
                {["running", "paused", "stalled"].includes(m.state) ? (
                  stopArmed === m.id
                    ? <button type="button" className={btn} onClick={() => void run("ctl", async () => { setStopArmed(null); await missionControl(m.id, "stop"); await refresh(); })}><Square size={12} aria-hidden />Stop for good</button>
                    : <button type="button" className={btn} onClick={() => setStopArmed(m.id)}><Square size={12} aria-hidden />Stop</button>
                ) : null}
                {m.waiting_approval && m.run_id ? <button type="button" className={primary} onClick={() => showApprovals(m)}>Review approval</button> : null}
                <button type="button" className={btn} aria-expanded={!!openPlans[m.id]} onClick={() => setOpenPlans((x) => ({ ...x, [m.id]: !x[m.id] }))}>{openPlans[m.id] ? "Hide plan" : "Plan and log"}</button>
              </div>
              {openPlans[m.id] ? <LongRunPanel id={m.id} onNotice={onNotice} /> : null}
              {(approvals[m.id] ?? []).map((a) => (
                <div key={a.id} aria-label={`Approval ${a.tool}`} className="flex flex-col gap-1 rounded bg-ide-bg p-1">
                  <span className="text-xs">The mission wants to run <b>{a.tool}</b> ({a.access}):</span>
                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-xs">{a.arguments}</pre>
                  <div className="flex gap-1">
                    <button type="button" className={primary} onClick={() => void run("decide", async () => { await approvalDecide(m.run_id, a.id, "approve", a.arguments_sha256); setApprovals((x) => ({ ...x, [m.id]: [] })); await refresh(); })}><Check size={12} aria-hidden />Approve</button>
                    <button type="button" className={btn} onClick={() => void run("decide", async () => { await approvalDecide(m.run_id, a.id, "reject", a.arguments_sha256); setApprovals((x) => ({ ...x, [m.id]: [] })); await refresh(); })}><X size={12} aria-hidden />Reject</button>
                  </div>
                </div>
              ))}
              {m.tasks.length ? (
                <details><summary className="text-xs">Tasks</summary>
                  <ul className="text-xs">{m.tasks.map((t, i) => <li key={i}>{t.state}: {t.title}</li>)}</ul>
                </details>
              ) : null}
            </li>
          ))}
        </ul>
      </div>

      {proposals.length ? (
        <div className={section}>
          <span className={head}>Auto Improve ideas</span>
          <ul aria-label="Proposals" className="flex flex-col gap-2">
            {proposals.map((p) => (
              <li key={p.id} className="flex flex-col gap-1 rounded border border-ide-line p-2">
                <span className="text-ide-bright">{p.title}</span>
                <span className="text-xs text-ide-dim">{p.kind} · effort {p.effort} · {p.state}</span>
                <span className="whitespace-pre-wrap text-xs">{p.rationale}</span>
                {p.sources.length ? <span className="break-all text-xs text-ide-dim">Sources (not opened): {p.sources.join(", ")}</span> : null}
                {p.state === "new" ? (
                  <div className="flex gap-1">
                    <button type="button" className={btn} onClick={() => void run("prop", async () => { await proposalAct(p.id, "accept"); await refresh(); })}>Accept</button>
                    <button type="button" className={btn} onClick={() => void run("prop", async () => { await proposalAct(p.id, "dismiss"); await refresh(); })}>Dismiss</button>
                    <button type="button" className={btn} onClick={() => void run("prop", async () => { await proposalAct(p.id, "snooze"); await refresh(); })}>Snooze a week</button>
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className={section}>
        <span className={head}>Bring the work back</span>
        <span className="text-xs text-ide-dim">1. Collect the node copy's approved changes into the project. 2. Review them here file by file; nothing is written until you accept.</span>
        {st.sync?.delta_state ? (
          <span aria-label="Last collect" className="text-xs">
            Last collect: {st.sync.delta_state}
            {st.sync.delta_state === "committed" ? ` (version ${st.sync.delta_version}: ${st.sync.delta_added} added, ${st.sync.delta_modified} changed, ${st.sync.delta_deleted} deleted)` : ""}
            {st.sync.delta_error ? `: ${st.sync.delta_error}` : ""}
            {st.sync.delta_conflicts.length ? `; changed on both sides: ${st.sync.delta_conflicts.join(", ")}` : ""}
          </span>
        ) : null}
        {st.sync?.delta_asks_flow ? (
          <div role="group" aria-label="Collected files that steer later runs" className="flex flex-col gap-1 rounded border border-[#cca700] bg-[#3a3000] p-2 text-xs text-ide-bright">
            <span>The node copy changed files that tell the project's later missions and flows what to do, so nothing was collected. A mission wrote them: read them in the project before you agree.</span>
            <button type="button" className={btn} disabled={!!busy || !copyReady} onClick={() => void run("collect", async () => {
              const s = await projectCollect(true);
              setSt({ ...st, sync: s });
            })}>Collect them too</button>
          </div>
        ) : null}
        <div className="flex gap-1">
          <button type="button" className={btn} disabled={!!busy || !copyReady} onClick={() => void run("collect", async () => {
            const s = await projectCollect();
            setSt({ ...st, sync: s });
          })}>Collect changes</button>
          <button type="button" className={primary} disabled={!!busy} onClick={() => void run("pull", async () => {
            const r = await projectPull();
            setLeft(r.skipped);
            onNotice(r.proposed ? `${r.proposed} files wait in Changes to review` : "No changed files to review");
            if (r.skipped.length) onNotice(`${r.proposed} files to review; ${r.skipped.length} left out (${r.skipped[0].rel}: ${r.skipped[0].reason})`);
            setWaiting(r.skipped.length ? r.proposed : 0);
            // With a list of files that were not brought back, this view stays, so that the list can be read.
            onPulled(r.proposed, r.skipped.length > 0);
          })}><Download size={14} aria-hidden />Review changes</button>
        </div>
        {left.length ? (
          <details open className="text-xs text-ide-dim"><summary>{left.length} files were not brought back</summary>
            <ul className="max-h-32 overflow-auto">{left.slice(0, 200).map((s) => <li key={s.rel} className="break-all">{s.rel}: {s.reason}</li>)}</ul>
          </details>
        ) : null}
        {waiting ? <button type="button" className={btn} onClick={() => { setWaiting(0); onPulled(waiting, false); }}>Go to the {waiting} {waiting === 1 ? "file" : "files"} to review</button> : null}
        {written.length ? (
          <div role="group" aria-label="Put files back" className="flex flex-col gap-1 rounded bg-ide-bg p-1 text-xs">
            <span>You accepted {written.length} {written.length === 1 ? "file" : "files"} from the project: {written.slice(0, 5).join(", ")}{written.length > 5 ? ` and ${written.length - 5} more` : ""}</span>
            <button type="button" className={btn} disabled={!!busy} onClick={() => void run("putback", async () => {
              const r = await missionPutBack();
              const back = [...r.restored, ...r.recreated];
              back.forEach(onFileWritten);
              const stay = [
                r.conflicts.length ? `changed or deleted since, left as they are: ${r.conflicts.join(", ")}` : "",
                r.created_since.length ? `new files, delete them yourself if you do not want them: ${r.created_since.join(", ")}` : "",
                r.errors.length ? `could not be written: ${r.errors.join(", ")}` : "",
              ].filter(Boolean);
              onNotice([`${back.length} files put back`, ...stay].join("; "));
              await refresh();
            })}>Put them back as they were</button>
          </div>
        ) : null}
      </div>
    </div>
  );
}

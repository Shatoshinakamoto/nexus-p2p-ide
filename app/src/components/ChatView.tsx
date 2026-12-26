/**
 * ChatView.tsx -- the Agent chat side bar (phase I2: chat without tools, docs/features/gateways-and-chat.md).
 *
 * Purpose: chat with a model on the active gateway. Answers stream in; every chat is saved in this folder's history
 * (on this computer) and can be reopened, searched and deleted, like Hermes or OpenClaw. The agent's tools and diff
 * review arrived in phase I3 (docs/features/agent-tools.md): with **Tools** on and a folder open, the model can list,
 * read and search the folder and propose edits; proposed edits wait in **Changes** until the person reviews the diff
 * and accepts or rejects each file. Every tool step is shown in the chat.
 * Phase I5b (docs/features/run-and-test.md): with **Runs** on (off by default) the assistant may also ask to run the
 * project's tests or one program in the gateway sandbox. Each request shows an approval card with exactly what would
 * run; nothing runs until the person presses Allow, and Decline, Stop or no answer means it does not run.
 * SHP-14 (docs/features/task-budgets.md): a Task budget bar above the message box sets optional turn, token and second
 * limits for Agent turns (Tools on); the shell reserves a turn before each one and pauses at a limit; only the person
 * extends or resumes. SHP-6: review notes from the diff view arrive in the message box through CHAT_DRAFT_EVENT and
 * are sent only when the person presses Send.
 * SHP-9 (docs/features/rewind-and-fork.md, RewindFork.tsx): on a stopped, saved chat each of the person's prompts has
 * "Rewind to here" and each answer "Fork from here". The id of the checkpoint taken when an Agent turn started (if the
 * person switched automatic checkpoints on) is stored on that turn's prompt, so a rewind can offer the files too.
 * NBS-51 (docs/features/benchmark-scores.md): the model list says which models are below the person's minimum score for
 * chat or agent work, with the scores of the chosen one below it; the shell refuses such a model before anything is sent.
 * Trust boundary: model answers are untrusted text. They are rendered with React text nodes only (code fences in a
 * <pre>), never as HTML or Markdown-to-HTML, so an answer cannot inject markup or script (CWE-79). Links in answers
 * are not clickable. Nothing an answer says is run. Tool lines show only the tool name and its target as text.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Eye, FileDiff, FlaskConical, GitFork, History, Plus, Search, Send, Square, Trash2, Undo2, Wrench, X } from "lucide-react";
import {
  adeAct, agentDecide, agentSend, changeAccept, changeGet, changeReject, changeUndo, changeUndoNext, changesList, chatDelete, chatLoad, chatSave, chatSend, chatsList,
  chatsSearch, chatStop, gatewayCheck, routingGet,
  type ChangeText, type ChangeView, type Chat, type ChatHit, type ChatMessage, type ChatSummary, type GatewayView, type Msg, type RiskNote, adeApplyReply, adeEnabled, chatContextWindow, chatFit, estimateTokens, folderExplain, licenceText, servedText, type ModelFit, CHAT_DRAFT_EVENT, chatRewindUndo, chatTurnCheckpoint, type Forked, type Rewound } from "../ipc.ts";
import { ForkPanel, RewindPanel } from "./RewindFork.tsx";
import { ContextRing } from "./ContextRing.tsx";
import { ProblemList } from "./ProblemList.tsx";
import { BudgetBar } from "./BudgetBar.tsx";
import { ModelScores, useBenchModels } from "./ModelScores.tsx";
import { optionText } from "../lib/benchScores.ts";

/** A change open in the diff view, with what Accept and Reject do. */
export interface Review { change: ChangeText; accept: (parts: number[] | null) => void; reject: () => void }

interface Props {
  /** The active gateway, or null when none is set. */
  gateway: GatewayView | null;
  /** Changes when the open folder changes (each folder has its own history). */
  workspaceKey: string;
  onNotice: (m: string) => void;
  onOpenGateways: () => void;
  /** A folder is open (the tools work on it). */
  hasFolder: boolean;
  /** Opens (or closes, with null) the diff view over the editor area. */
  onReview: (r: Review | null) => void;
  /** An accepted change was written to this file. */
  onFileWritten: (rel: string) => void;
  /** Changes when files were pulled back from a mission (phase I4); the Changes list reloads. */
  changesTick?: number;
  /** Where approved runs go (phase I5c): the runner chosen in Run and test. */
  runner?: string;
  /** The container image for commands (phase I5d), chosen in Run and test. */
  image?: string;
  /** SHP-9: opens an agent worktree as the current folder (the same step as in Source Control). */
  onOpenWorktree?: (id: string | null) => Promise<void>;
}

const empty = (gateway: string, model: string): Chat => ({ id: "", title: "", gateway, model, created: 0, updated: 0, messages: [] });
const now = () => Math.floor(Date.now() / 1000);
/** Most characters of unsent text kept when the folder changes (the newest part is kept beyond that). */
const HELD_MAX = 100_000;

/** Where an approved run goes, by the shell's runner word. */
const RUN_PLACE: Record<string, string> = {
  "local-os": "in the local sandbox on this computer",
  "codex-local": "in the Codex sandbox on this computer",
  container: "in a local container on this computer",
  gateway: "in the gateway sandbox",
};
/** Requests longer than this do not fit the card's box, so the card says to scroll. */
const LONG_REQUEST = 700;

/** Renders untrusted answer text: plain text, with ``` fenced blocks shown as code. React escapes everything. */
function Text({ text }: { text: string }) {
  const parts = text.split("```");
  return (
    <>
      {parts.map((p, i) =>
        i % 2 === 1 ? (
          <pre key={i} className="my-1 overflow-x-auto rounded bg-ide-bg p-2 font-mono text-xs">{p.replace(/^[\w+-]*\n/, "")}</pre>
        ) : (
          <span key={i} className="whitespace-pre-wrap break-words">{p}</span>
        ),
      )}
    </>
  );
}

export function ChatView({ gateway, workspaceKey, onNotice, onOpenGateways, hasFolder, onReview, onFileWritten, changesTick = 0, runner = "gateway", image = "python", onOpenWorktree }: Props) {
  const [tools, setTools] = useState(true);
  // SECURITY: runs are off until the person turns them on; even then each run needs its own Allow (OWASP LLM06).
  const [runs, setRuns] = useState(false);
  // HX-17: offer the local NEXUS Proxy's read-only MCP-NX tools to the agent (off by default; each call approved).
  const [nexusTools, setNexusTools] = useState(false);
  const [ask, setAsk] = useState<{ id: string; summary: string; detail: string; risk: RiskNote | null; runner: string } | null>(null);
  // The file whose accepted change can be taken back.
  const [undoRel, setUndoRel] = useState<string | null>(null);
  const [changes, setChanges] = useState<ChangeView[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [model, setModel] = useState("");
  // NBS-51: with Tools on (and a folder) the model does agent work, else it only answers.
  const bench = useBenchModels(models);
  const benchRole = tools && hasFolder ? "agent" : "chat";
  // I8a: read-only label of the routing this gateway was asked for ("" = gateway decides).
  const [routeLabel, setRouteLabel] = useState("");
  // HX-12 / I8a: which engine kind the gateway says served the last answer (text only; "" when not reported).
  const [servedLabel, setServedLabel] = useState("");
  // I8b: the licence of the model that served the last plain-chat answer, as the gateway reported it (text only).
  const [licenceLabel, setLicenceLabel] = useState("");
  // HX-13: the model's context window (null = the gateway does not say) for the context ring.
  const [ctxWindow, setCtxWindow] = useState<number | null>(null);
  // HX-13: NEXUS fit prediction (null unless the active gateway is a local NEXUS Runtime with the fit route on).
  const [fit, setFit] = useState<ModelFit | null>(null);
  const [chat, setChat] = useState<Chat>(empty("", ""));
  const [draft, setDraft] = useState("");
  // Unsent text from the folder that was open before. The message box belongs to the chat on screen, so text typed
  // for another folder's chat is not carried along (PC check 2026-12-22: it rode into a fork's new chat, one key
  // press from being sent there). It is kept here instead, and comes back only when the person asks.
  const [held, setHeld] = useState("");
  const draftNow = useRef("");
  useEffect(() => { draftNow.current = draft; }, [draft]); // declared before the folder effect, so it runs first
  const folderSeen = useRef(workspaceKey);
  const [busy, setBusy] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [history, setHistory] = useState<ChatSummary[]>([]);
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<ChatHit[] | null>(null);
  const [deleteArmed, setDeleteArmed] = useState<string | null>(null);
  const end = useRef<HTMLDivElement>(null);
  // SHP-14: bumped after every agent turn so the task budget reloads its counts.
  const [budgetTick, setBudgetTick] = useState(0);
  // SHP-9: the open rewind or fork panel (index into the saved chat), the chat whose newest rewind can be undone, and
  // the fork chat to show once its worktree is the open folder.
  const [act, setAct] = useState<{ kind: "rewind" | "fork"; index: number } | null>(null);
  const [undoFor, setUndoFor] = useState<string | null>(null);
  const openAfter = useRef<string | null>(null);

  // SHP-6: review notes put their prompt in the message box (never sent from here; the person presses Send).
  useEffect(() => {
    const put = (e: Event) => {
      const text = (e as CustomEvent<string>).detail;
      if (typeof text === "string" && text) setDraft((d) => (d.trim() ? `${d}\n\n${text}` : text));
    };
    window.addEventListener(CHAT_DRAFT_EVENT, put);
    return () => window.removeEventListener(CHAT_DRAFT_EVENT, put);
  }, []);

  useEffect(() => {
    setRouteLabel("");
    if (!gateway || gateway.kind === "nexus" || gateway.kind === "tandemforge") return;
    routingGet(gateway.id).then((v) => setRouteLabel(v.label)).catch(() => setRouteLabel(""));
  }, [gateway, changesTick]);

  // Load the active gateway's models (and keep the last choice when it is still offered).
  const canUse = Boolean(gateway && (gateway.has_key || gateway.account !== null || gateway.kind === "nexus"));
  useEffect(() => {
    setModels([]);
    if (!gateway || !canUse) return;
    gatewayCheck(gateway.id)
      .then((r) => {
        setModels(r.models);
        setModel((m) => (r.models.includes(m) ? m : (r.models[0] ?? "")));
      })
      .catch((e) => onNotice((e as Error).message));
  }, [gateway?.id, canUse, onNotice]);

  const refreshChanges = useCallback(async () => {
    // While an answer comes in, the changes are with it and the core says so: keep showing what was there.
    try { setChanges(await changesList()); } catch { /* the list on screen stays */ }
    setUndoRel(await changeUndoNext().catch(() => null));
  }, []);

  // A different folder has a different history and no pending changes: start fresh.
  useEffect(() => {
    // Only on a real change of folder (this effect also runs when the component mounts).
    if (folderSeen.current !== workspaceKey) {
      folderSeen.current = workspaceKey;
      const unsent = draftNow.current;
      // Nothing typed is thrown away: text already held stays in front of the newer text. Bounded, because the
      // box itself has no limit (CWE-400): beyond the cap the oldest part goes.
      if (unsent.trim()) setHeld((h) => (h ? `${h}\n\n${unsent}` : unsent).slice(-HELD_MAX));
      setDraft("");
    }
    setChat(empty("", ""));
    setHits(null);
    setShowHistory(false);
    setAct(null);
    setUndoFor(null);
    void refreshChanges();
    // SHP-9: the folder is a fork's worktree that was just opened: show the chat that carries its excerpt.
    const forked = openAfter.current;
    openAfter.current = null;
    if (forked) void chatLoad(forked).then(setChat).catch((e) => onNotice((e as Error).message));
  }, [workspaceKey, refreshChanges, onNotice]);

  // Files brought back from a mission join the same list.
  useEffect(() => {
    if (changesTick > 0) void refreshChanges();
  }, [changesTick, refreshChanges]);

  const accept = async (rel: string, parts: number[] | null = null) => {
    try {
      await changeAccept(rel, parts);
      onFileWritten(rel);
      // OMS-I3: with the board on, a checked file joins the one item in focus. The save stands if that is refused
      // (a full item); the reason is shown.
      if (adeEnabled() && changes.some((c) => c.rel === rel && c.problems !== null)) {
        await adeAct("fileWritten", { path: rel }).then(() => window.dispatchEvent(new Event("ide-ade-changed")), (e: Error) => onNotice(`Agent workspace: ${e.message}`));
      }
      onReview(null);
      onNotice(parts ? `Saved ${parts.length} chosen parts to ${rel}` : `Saved the change to ${rel}`);
    } catch (e) {
      onNotice((e as Error).message);
    }
    await refreshChanges();
  };
  const takeBack = async (rel: string) => {
    try {
      await changeUndo(rel);
      onFileWritten(rel);
      onNotice(`Took the change to ${rel} back`);
    } catch (e) {
      onNotice((e as Error).message);
    }
    await refreshChanges();
  };
  const reject = async (rel: string) => {
    try { await changeReject(rel); onReview(null); onNotice(`Rejected the change to ${rel}`); } catch (e) { onNotice((e as Error).message); }
    await refreshChanges();
  };
  const review = async (rel: string) => {
    try {
      const change = await changeGet(rel);
      onReview({ change, accept: (parts) => void accept(rel, parts), reject: () => void reject(rel) });
    } catch (e) {
      onNotice((e as Error).message);
      await refreshChanges();
    }
  };

  useEffect(() => { end.current?.scrollIntoView({ block: "end" }); }, [chat.messages]);
  // HX-13: ask the gateway for the model's context window whenever the model changes; unknown on any error.
  useEffect(() => {
    let live = true;
    setCtxWindow(null);
    setFit(null);
    if (model) {
      void chatContextWindow(model).then((w) => { if (live) setCtxWindow(w); }).catch(() => undefined);
      void chatFit(model, null).then((f) => { if (live) setFit(f); }).catch(() => undefined);
    }
    return () => { live = false; };
  }, [model, gateway?.id]);

  /** The person's answer on the approval card. */
  const decide = async (allow: boolean) => {
    if (!ask) return;
    const id = ask.id;
    setAsk(null);
    try { await agentDecide(id, allow); } catch (e) { onNotice((e as Error).message); }
  };

  const loadHistory = async () => {
    try { setHistory(await chatsList()); } catch (e) { onNotice((e as Error).message); }
  };

  const send = async () => {
    const text = draft.trim();
    if (!text || busy || !gateway || !model) return;
    setDraft("");
    setAct(null);
    setUndoFor(null);
    const useTools = tools && hasFolder;
    const useRuns = useTools && runs;
    const userMsg: ChatMessage = { role: "user", content: text, at: now() };
    const base: Chat = { ...chat, gateway: gateway.name, model, messages: [...chat.messages, userMsg] };
    // Only user and assistant text goes to the model; error and tool lines stay local.
    const wire: Msg[] = base.messages
      .filter((m) => (m.role === "user" || m.role === "assistant") && m.content !== "")
      .map((m) => ({ role: m.role as Msg["role"], content: m.content }));
    // The turn's messages after the user's: assistant text pieces and tool lines, in order.
    const turn: ChatMessage[] = [{ role: "assistant", content: "", at: now() }];
    const show = () => setChat({ ...base, messages: [...base.messages, ...turn] });
    show();
    setBusy(true);
    let failed: string | null = null;
    let unfinished = false;
    try {
      if (useTools) {
        const tend = await agentSend(model, wire, (e) => {
          if (e.kind === "delta") {
            const last = turn[turn.length - 1];
            if (last.role === "assistant") turn[turn.length - 1] = { ...last, content: last.content + e.text, at: now() };
            else turn.push({ role: "assistant", content: e.text, at: now() });
          } else if (e.kind === "retract") {
            // The model wrote its tool call as text; the core runs it, so take the raw JSON back off the screen.
            // Counted in code points to match the core's Rust chars().
            const last = turn[turn.length - 1];
            if (last.role === "assistant") {
              const cps = Array.from(last.content);
              turn[turn.length - 1] = { ...last, content: cps.slice(0, Math.max(0, cps.length - e.chars)).join(""), at: now() };
            }
          } else if (e.kind === "approval") {
            setAsk({ id: e.id, summary: e.summary, detail: e.detail, risk: e.risk ?? null, runner: e.runner });
            turn.push({ role: "tool", content: `${e.runner === "nexus" ? "asks to use NEXUS tool" : "asks to run"}: ${e.summary}`, at: now() });
          } else if (e.kind === "run") {
            setAsk(null);
            const r = e.result;
            const t = r.tests ? `, tests ${r.tests.passed} passed, ${r.tests.failed} failed` : "";
            turn.push({ role: "tool", content: `ran ${r.summary}: ${r.error ? r.error : r.timed_out ? "time limit reached" : `exit code ${r.exit_code ?? "none"}`}${t}${r.left_out ? `; ${r.left_out}` : ""}`, at: now() });
          } else {
            // SECURITY: only the tool name and target are shown, as text. A run's target already names its tool.
            const isRun = e.name === "run_tests" || e.name === "run_command";
            const line = isRun ? `${e.ok ? "" : "not run or failed: "}${e.target || e.name}` : `${e.ok ? "" : "failed: "}${e.name} ${e.target}`;
            turn.push({ role: "tool", content: line.trim(), at: now() });
          }
          show();
        }, useRuns, runner, image, nexusTools, adeEnabled());
        // I8b: a tools turn makes several model calls; show every distinct licence the gateway reported for them.
        setLicenceLabel(licenceText(tend.licences ?? []));
        setServedLabel(servedText(tend.served_engines ?? []));
        unfinished = tend.out_of_steps === true;
      } else {
        const end = await chatSend(model, wire, (t) => {
          turn[0] = { ...turn[0], content: turn[0].content + t, at: now() };
          show();
        });
        setLicenceLabel(licenceText(end.licence ? [end.licence] : []));
        setServedLabel(servedText(end.served_engine ? [end.served_engine] : []));
      }
    } catch (e) {
      failed = (e as Error).message;
    } finally {
      setBusy(false);
      setAsk(null);
      if (useTools) setBudgetTick((t) => t + 1);
    }
    const kept = turn.filter((m) => !(m.role === "assistant" && m.content === ""));
    if (failed) kept.push({ role: "error", content: failed === "stopped" ? "Stopped." : failed, at: now() });
    if (unfinished) kept.push({ role: "error", content: "The assistant used all 12 steps of one answer and stopped before it was finished. Write \"go on\" to continue.", at: now() });
    // SHP-9: keep the id of this turn's start checkpoint (none unless the person switched them on) with its prompt.
    const held = useTools ? await chatTurnCheckpoint().catch(() => null) : null;
    const prompt: ChatMessage = held ? { ...userMsg, checkpoint: held } : userMsg;
    const final: Chat = { ...base, messages: [...base.messages.slice(0, -1), prompt, ...kept] };
    if (useTools) await refreshChanges();
    try {
      const saved = await chatSave(final);
      setChat(saved);
    } catch (e) {
      setChat(final);
      onNotice((e as Error).message);
    }
  };

  const open = async (id: string) => {
    try {
      const c = await chatLoad(id);
      setChat(c);
      if (models.includes(c.model)) setModel(c.model);
      setShowHistory(false);
      setHits(null);
    } catch (e) {
      onNotice((e as Error).message);
    }
  };

  // SHP-9: the core cut the saved chat; show it, give the prompt back, and offer to put the messages back.
  const rewound = (r: Rewound) => {
    setAct(null);
    setChat(r.chat);
    setUndoFor(r.chat.id);
    setDraft((d) => (d.trim() ? `${r.prompt}\n\n${d}` : r.prompt));
    if (r.restored) {
      onReview(null);
      void refreshChanges();
      const kept = r.restored.kept;
      onNotice(`Rewound, and the files are back as they were. The state before is saved as "${r.restored.saved.label}".${kept.total ? ` Left as they are now: ${kept.names.slice(0, 5).join(", ")}${kept.total > 5 ? ` and ${kept.total - 5} more` : ""}` : ""}`);
    } else {
      onNotice(`Rewound: ${r.removed} ${r.removed === 1 ? "message" : "messages"} removed. No file was changed.`);
    }
  };
  const undoRewind = async () => {
    try {
      setChat(await chatRewindUndo(chat.id));
      setUndoFor(null);
      onNotice("The removed messages are back. Files were not changed.");
    } catch (e) {
      setUndoFor(null);
      onNotice((e as Error).message);
    }
  };
  const openFork = async (f: Forked) => {
    if (!onOpenWorktree) return;
    openAfter.current = f.chat_id;
    try {
      await onOpenWorktree(f.worktree.id);
      setAct(null);
    } catch (e) {
      openAfter.current = null;
      onNotice((e as Error).message);
    }
  };
  // Rewind and fork work on the saved chat, so they are offered only when it is saved and no answer is coming in.
  const canAct = !busy && chat.id !== "";

  const remove = async (id: string) => {
    if (deleteArmed !== id) { setDeleteArmed(id); onNotice("Click delete again to remove that chat"); return; }
    setDeleteArmed(null);
    try {
      await chatDelete(id);
      if (chat.id === id) setChat(empty("", ""));
      setHits((h) => h?.filter((x) => x.id !== id) ?? null);
      onNotice("Chat deleted");
    } catch (e) {
      onNotice((e as Error).message);
    }
    await loadHistory();
  };

  if (!gateway) {
    return (
      <div className="flex flex-col gap-2 px-3">
        <p className="text-ide-dim">Chat needs a gateway. Add one, then pick a model here.</p>
        <button type="button" onClick={onOpenGateways} className="self-start rounded bg-ide-accent px-3 py-1 text-white">Open Gateways</button>
      </div>
    );
  }

  const list = hits ?? history.map((h) => ({ id: h.id, title: h.title, preview: `${h.count} messages` }));

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center gap-1 px-3 pb-2">
        <select aria-label="Model" value={model} onChange={(e) => setModel(e.target.value)} className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-1 py-1 text-ide-bright">
          {models.length === 0 ? <option value="">{canUse ? "no models yet" : "add a key or link an account first"}</option> : null}
          {models.map((m) => <option key={m} value={m}>{optionText(m, bench.models[m], benchRole)}</option>)}
        </select>
        {model ? (
          <ContextRing
            used={estimateTokens([...chat.messages.filter((m) => m.role === "user" || m.role === "assistant").map((m) => m.content), ...(draft.trim() ? [draft] : [])])}
            window={ctxWindow}
            fit={fit}
          />
        ) : null}
        <button
          type="button"
          aria-label="Tools"
          aria-pressed={tools && hasFolder}
          disabled={!hasFolder}
          title={hasFolder ? (tools ? "Tools on: the assistant can read and search this folder and propose edits for your review" : "Tools off: plain chat") : "Open a folder to use tools"}
          onClick={() => setTools(!tools)}
          className={`flex items-center gap-1 rounded px-1.5 py-1 text-xs disabled:opacity-40 ${tools && hasFolder ? "bg-[#264f78] text-white" : "hover:bg-ide-hover"}`}
        ><Wrench size={13} aria-hidden />Tools</button>
        <button
          type="button"
          aria-label="Runs"
          aria-pressed={runs && tools && hasFolder}
          disabled={!hasFolder || !tools}
          title={runs ? `Runs on: the assistant may ask to run tests or a program (${runner === "local-os" ? "local sandbox" : runner === "codex-local" ? "Codex sandbox" : runner === "container" ? "local container" : "gateway sandbox"}, chosen in Run and test); you allow or decline each one` : "Runs off: the assistant cannot ask to run anything"}
          onClick={() => setRuns(!runs)}
          className={`flex items-center gap-1 rounded px-1.5 py-1 text-xs disabled:opacity-40 ${runs && tools && hasFolder ? "bg-[#264f78] text-white" : "hover:bg-ide-hover"}`}
        ><FlaskConical size={13} aria-hidden />Runs</button>
        <button
          type="button"
          aria-label="NEXUS tools"
          aria-pressed={nexusTools && tools && hasFolder}
          disabled={!hasFolder || !tools}
          title={nexusTools ? "NEXUS tools on: the assistant may ask to use read-only MCP tools from NEXUS Proxy on this computer (needs NEXUS_MCP_NX=1); you allow or decline each one" : "NEXUS tools off"}
          onClick={() => setNexusTools(!nexusTools)}
          className={`rounded px-1.5 py-1 text-xs disabled:opacity-40 ${nexusTools && tools && hasFolder ? "bg-[#264f78] text-white" : "hover:bg-ide-hover"}`}
        >NEXUS</button>
        <button type="button" aria-label="New chat" title="New chat" onClick={() => setChat(empty("", ""))} className="rounded p-1 hover:bg-ide-hover"><Plus size={16} aria-hidden /></button>
        <button type="button" aria-label="Chat history" aria-pressed={showHistory} title="History" onClick={() => { setShowHistory(!showHistory); void loadHistory(); }} className="rounded p-1 hover:bg-ide-hover"><History size={16} aria-hidden /></button>
      </div>
      {model ? <div className="px-3 empty:hidden [&>*]:pb-1.5"><ModelScores views={bench} model={model} role={benchRole} /></div> : null}
      {gateway.kind === "nexus" && gateway.name.startsWith("NEXUS Runtime") && tools && hasFolder ? (
        <p className="px-3 pb-1.5 text-[11px] text-ide-dim">NEXUS Runtime supports chat only; connect NEXUS Proxy for Agent tools.</p>
      ) : null}
      {showHistory ? (
        <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3">
          <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); if (!query.trim()) { setHits(null); return; } chatsSearch(query).then(setHits).catch((er) => onNotice((er as Error).message)); }}>
            <input aria-label="Search chats" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search chats" className="min-w-0 flex-1 rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright" />
            <button type="submit" aria-label="Search" className="rounded p-1 hover:bg-ide-hover"><Search size={14} aria-hidden /></button>
          </form>
          {list.length === 0 ? <p className="text-ide-dim">{hits ? "No chats match." : "No chats yet in this folder."}</p> : null}
          <ul aria-label="Saved chats" className="flex flex-col">
            {list.map((h) => (
              <li key={h.id} className="group flex items-start gap-1 rounded hover:bg-ide-hover">
                <button type="button" onClick={() => void open(h.id)} className="min-w-0 flex-1 px-2 py-1 text-left">
                  <div className="truncate text-ide-bright">{h.title}</div>
                  <div className="truncate text-xs text-ide-dim">{h.preview}</div>
                </button>
                <button type="button" aria-label={deleteArmed === h.id ? `Confirm delete ${h.title}` : `Delete ${h.title}`} onClick={() => void remove(h.id)} className={`p-1 ${deleteArmed === h.id ? "text-[#f48771]" : "text-ide-dim"}`}><Trash2 size={14} aria-hidden /></button>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <div aria-label="Messages" role="log" className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-3">
          {chat.messages.length === 0 ? (
            <p className="text-ide-dim">
              {tools && hasFolder
                ? "Ask about your code. With Tools on, the assistant can read and search this folder and propose edits; nothing is saved until you review and accept it."
                : "Ask about your code. With Tools off (or no folder open) the model sees only what you paste here."}
            </p>
          ) : null}
          {chat.messages.length === 0 && hasFolder && !draft.trim() ? (
            <button
              type="button"
              className="self-start rounded border border-ide-line px-2 py-1 text-xs hover:bg-ide-hover"
              // HX-19: puts a draft in the box; nothing is sent until the person presses Send (OWASP LLM06).
              onClick={() => void folderExplain().then((r) => { setDraft(r.prompt); onNotice(`Draft ready: ${r.overview.files} files looked at. Review it, then Send.`); }).catch((e) => onNotice((e as Error).message ?? String(e)))}
            >Explain this folder</button>
          ) : null}
          {chat.messages.map((m, i) => (
            <div key={i} className={m.role === "user" ? "self-end rounded bg-[#264f78] px-2 py-1 text-white" : m.role === "error" ? "text-xs text-[#f48771]" : m.role === "tool" ? "flex items-center gap-1 font-mono text-xs text-ide-dim" : "text-ide-bright"}>
              {m.role === "tool" ? <Wrench size={11} aria-hidden /> : null}
              {m.role === "assistant" && m.content === "" && busy ? <span className="text-ide-dim">...</span> : <Text text={m.content} />}
              {/* HX-4: board changes the assistant proposed in ```ade blocks. Applied only on the person's click and
                  always as the model actor, so approvals and person-only actions are refused (OWASP LLM01). */}
              {m.role === "assistant" && !busy && adeEnabled() && m.content.includes("```ade") ? (
                <button type="button" onClick={() => void adeApplyReply(m.content).then((r) => onNotice(r.length ? `Agent workspace: ${r.filter((x) => x.ok).length} applied, ${r.filter((x) => !x.ok).length} refused` : "No board changes found")).catch((e: Error) => onNotice(e.message))} className="mt-1 rounded border border-ide-line px-1.5 text-xs hover:bg-ide-hover">
                  Apply to Agent workspace
                </button>
              ) : null}
              {canAct && m.role === "user" ? (
                <button type="button" aria-label={`Rewind to before prompt ${i + 1}`} title="Rewind the chat to before this prompt" onClick={() => setAct({ kind: "rewind", index: i })} className="ml-1 inline-flex items-center gap-0.5 rounded px-1 align-middle text-[11px] opacity-70 hover:bg-ide-hover hover:opacity-100"><Undo2 size={11} aria-hidden />Rewind</button>
              ) : null}
              {canAct && hasFolder && m.role === "assistant" && m.content.trim() !== "" ? (
                <button type="button" aria-label={`Fork from answer ${i + 1}`} title="Fork from this answer into a new agent worktree" onClick={() => setAct({ kind: "fork", index: i })} className="ml-1 inline-flex items-center gap-0.5 rounded px-1 align-middle text-[11px] text-ide-dim hover:bg-ide-hover"><GitFork size={11} aria-hidden />Fork</button>
              ) : null}
            </div>
          ))}
          <div ref={end} />
        </div>
      )}
      {ask ? (
        <section role="alertdialog" aria-label={ask.runner === "nexus" ? "NEXUS tool request" : "Run request"} className="flex shrink-0 flex-col gap-1 border-t border-[#cca700] bg-[#3a3000] px-3 py-2">
          <div className="text-xs font-semibold text-ide-bright">{ask.runner === "nexus" ? "The assistant asks to use this read-only NEXUS Proxy tool (tool id, then its arguments):" : `The assistant asks to run this ${RUN_PLACE[ask.runner] ?? "in a place the IDE does not know; decline it"}:`}</div>
          {/* SECURITY: the request is model output; shown as text, exactly as it would run. */}
          <pre tabIndex={0} aria-label="Full request" className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded bg-ide-bg p-1 font-mono text-xs text-ide-bright">{ask.detail}</pre>
          {/* A hint from the command's words, never a decision (OWASP LLM06). */}
          {ask.risk ? (
            <div aria-label="Risk" className={`text-xs ${ask.risk.level === "high" ? "font-semibold text-[#f48771]" : ask.risk.level === "medium" ? "text-[#cca700]" : "text-ide-dim"}`}>
              Risk: {ask.risk.level}{ask.risk.reasons.length ? ` (${ask.risk.reasons.join("; ")})` : ""}
            </div>
          ) : null}
          {ask.detail.length > LONG_REQUEST ? <div className="text-xs font-semibold text-[#cca700]">This request is long ({ask.detail.length.toLocaleString("en-US")} characters). Scroll through all of it before you allow it.</div> : null}
          <div className="text-xs text-ide-dim">{ask.runner === "nexus" ? "NEXUS lists it as reads only and applies its own policy; the result goes to the model." : "It runs on a copy of the files on disk (not the pending changes), with no network; its changes are not kept."}</div>
          <div className="flex gap-2">
            <button type="button" onClick={() => void decide(true)} className="rounded bg-ide-accent px-2 py-1 text-xs text-white">{ask.runner === "nexus" ? "Allow tool" : "Allow run"}</button>
            <button type="button" onClick={() => void decide(false)} className="rounded border border-ide-line px-2 py-1 text-xs text-ide-bright">Decline</button>
          </div>
        </section>
      ) : null}
      {canAct && act?.kind === "rewind" ? <RewindPanel chatId={chat.id} index={act.index} onNotice={onNotice} onDone={rewound} onClose={() => setAct(null)} /> : null}
      {canAct && act?.kind === "fork" ? <ForkPanel chatId={chat.id} index={act.index} onNotice={onNotice} onOpen={(f) => void openFork(f)} onClose={() => setAct(null)} /> : null}
      {canAct && undoFor === chat.id && !act ? (
        <div role="group" aria-label="Rewind undo" className="flex shrink-0 items-center gap-2 border-t border-ide-line px-3 py-1 text-xs text-ide-dim">
          <span className="min-w-0 flex-1">The chat was rewound. The removed messages are kept until you send something new.</span>
          <button type="button" onClick={() => void undoRewind()} className="rounded border border-ide-line px-2 py-0.5 text-ide-bright hover:bg-ide-hover">Put them back</button>
        </div>
      ) : null}
      {changes.length > 0 ? (
        <section aria-label="Changes" className="flex max-h-48 shrink-0 flex-col gap-1 overflow-y-auto border-t border-ide-line px-3 py-2">
          <h3 className="flex items-center gap-1 text-xs font-semibold uppercase text-ide-dim"><FileDiff size={12} aria-hidden />Changes to review ({changes.length})</h3>
          {busy ? <p className="text-xs text-ide-dim">You can review these when the answer has ended, or press Stop.</p> : null}
          <ul aria-label="Pending changes" className="flex flex-col">
            {changes.map((c) => (
              <li key={c.rel} className="flex flex-wrap items-center gap-1 text-xs">
                <span className="min-w-0 flex-1 truncate text-ide-bright" title={c.rel}>{c.rel}</span>
                <span className="text-[#89d185]">{c.created ? "new" : `+${c.added}`}</span>
                {c.created ? null : <span className="text-[#f48771]">-{c.removed}</span>}
                <button type="button" disabled={busy} aria-label={`Review ${c.rel}`} title="Review the diff" onClick={() => void review(c.rel)} className="rounded p-1 hover:bg-ide-hover disabled:opacity-40"><Eye size={13} aria-hidden /></button>
                <button type="button" disabled={busy} aria-label={`Accept ${c.rel}`} title="Accept and save" onClick={() => void accept(c.rel)} className="rounded p-1 text-[#89d185] hover:bg-ide-hover disabled:opacity-40"><Check size={13} aria-hidden /></button>
                <button type="button" disabled={busy} aria-label={`Reject ${c.rel}`} title="Reject" onClick={() => void reject(c.rel)} className="rounded p-1 text-[#f48771] hover:bg-ide-hover disabled:opacity-40"><X size={13} aria-hidden /></button>
                {c.problems?.length ? <ProblemList name={c.rel} problems={c.problems} /> : null}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {undoRel && !busy ? (
        <div role="group" aria-label="Take back a change" className="flex shrink-0 items-center gap-2 border-t border-ide-line px-3 py-1 text-xs text-ide-dim">
          <span className="min-w-0 flex-1 truncate" title={undoRel}>Last saved change: {undoRel}</span>
          <button type="button" onClick={() => void takeBack(undoRel)} className="rounded border border-ide-line px-2 py-0.5 text-ide-bright hover:bg-ide-hover">Take it back</button>
        </div>
      ) : null}
      {held ? (
        <div role="group" aria-label="Unsent text from another folder" className="flex shrink-0 flex-wrap items-center gap-2 border-t border-ide-line px-3 py-1 text-xs text-ide-dim">
          {/* role="status": the box was emptied without the person asking, so assistive technology is told (WCAG 4.1.3). */}
          <span role="status" className="min-w-0 flex-1">Text you had not sent in the folder before is kept ({held.length} characters). It was not sent.</span>
          <button type="button" onClick={() => { setDraft((d) => (d.trim() ? `${d}\n\n${held}` : held)); setHeld(""); }} className="rounded border border-ide-line px-2 py-0.5 text-ide-bright hover:bg-ide-hover">Put it in the message box</button>
          <button type="button" onClick={() => setHeld("")} className="rounded border border-ide-line px-2 py-0.5 text-ide-bright hover:bg-ide-hover">Discard</button>
        </div>
      ) : null}
      {hasFolder ? <BudgetBar refreshTick={budgetTick} busy={busy} onNotice={onNotice} /> : null}
      <form className="flex flex-col gap-1 border-t border-ide-line p-2" onSubmit={(e) => { e.preventDefault(); void send(); }}>
        <textarea
          aria-label="Message"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void send(); } }}
          rows={3}
          placeholder={model ? `Message ${model} (Ctrl+Enter to send)` : "Pick a model first"}
          className="resize-none rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright"
        />
        <div className="flex items-center gap-2 text-xs text-ide-dim">
          <span className="truncate">{gateway.name}{gateway.dev ? " (INSECURE — DEV ONLY)" : ""}</span>
          {licenceLabel ? <span className="truncate text-ide-dim" title="As the gateway reported it for the last answer. Check the licence's obligations before using the output.">{licenceLabel}</span> : null}
          {servedLabel ? <span className="truncate text-ide-dim" data-testid="served-engine" title="As the gateway reported it for the last answer (engine kind only, never a node).">{servedLabel}</span> : null}
          {routeLabel ? <span className="truncate text-ide-dim" title="Asked of the gateway (Gateways view, Routing). It applies only when the gateway has engine routing on.">{routeLabel}</span> : null}
          <span className="flex-1" />
          {busy ? (
            <button type="button" onClick={() => void chatStop()} className="flex items-center gap-1 rounded border border-ide-line px-2 py-1 text-ide-bright"><Square size={12} aria-hidden />Stop</button>
          ) : (
            <button type="submit" disabled={!model || !draft.trim()} className="flex items-center gap-1 rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50"><Send size={12} aria-hidden />Send</button>
          )}
        </div>
      </form>
    </div>
  );
}

/**
 * App.tsx -- the IDE window: title bar, activity bar, side bar, editor area and status bar (VS Code's layout).
 *
 * Purpose: phase I1 of docs/features/editor-shell.md (open a folder through the OS picker in Rust, browse, search,
 * edit in tabs, save) and phase I2 of docs/features/gateways-and-chat.md (Gateways view, Agent chat with history,
 * gateway chip in the status bar) and phase I3 of docs/features/agent-tools.md (chat tools on the open folder and
 * the diff review of proposed changes over the editor area) and phase I4 of docs/features/missions.md (the Missions view:
 * Autopilot and Auto Improve on a gateway project, with the work brought back into the same diff review) and phase I5 of docs/features/source-control.md (the Source Control
 * view with a read-only diff against the last commit). The Extensions view installs declarative Open VSX extensions (phase I6a).
 * Security: the webview never chooses the folder path (the Rust side shows the OS picker) and never touches files
 * itself; every call goes through ipc.ts to the checked core. All text is rendered by React or Monaco as text (CWE-79).
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import * as Tooltip from "@radix-ui/react-tooltip";
import { Blocks, Boxes, ChevronsDown, ChevronsUp, Share2, FlaskConical, KanbanSquare, Files, FolderOpen, GitBranch, ListChecks, MessageSquare, Network, Rocket, Search, ServerCog, Waypoints } from "lucide-react";
import { adeEnabled, folderElsewhere, agentWorktreeOpen, gatewaysList, pickFolder, unsavedSet, workspaceInfo, type GatewayList, type ScmDiff, type Switches, type WorkspaceInfo } from "./ipc.ts";
import { SourceControlView } from "./components/SourceControlView.tsx";
import { RunView } from "./components/RunView.tsx";
import { TestRail } from "./components/TestRail.tsx";
import type { RailRun } from "./lib/testRail.ts";
import { MissionsView } from "./components/MissionsView.tsx";
import { Explorer } from "./components/Explorer.tsx";
import { SearchView } from "./components/SearchView.tsx";
import { Editor, type EditorHandle } from "./components/Editor.tsx";
import { StatusBar } from "./components/StatusBar.tsx";
import { ExtNetConsent } from "./components/ExtNetConsent.tsx";
import { ExtensionsView } from "./components/ExtensionsView.tsx";
import { AgentWorkspaceView } from "./components/AgentWorkspaceView.tsx";
import { OutlinePanel } from "./components/OutlinePanel.tsx";
import { NetworkView } from "./components/NetworkView.tsx";
import { DevOrchView } from "./components/DevOrchView.tsx";
import { RoutingPagesView } from "./components/RoutingPagesView.tsx";
import { CodexboxPanel } from "./components/CodexboxPanel.tsx";
import { CommunityPanel } from "./components/CommunityPanel.tsx";
import { WaitDagWizardLedgerPanel } from "./components/WaitDagWizardLedgerPanel.tsx";
import { ChatView, type Review } from "./components/ChatView.tsx";
import { DiffReview } from "./components/DiffReview.tsx";
import { UnsavedDialog, type LeaveAnswer } from "./components/UnsavedDialog.tsx";
import { mayLeave, setLeaveGuard } from "./lib/unsaved.ts";
import { Tip } from "./components/Tip.tsx";
import { QuickGo } from "./components/QuickGo.tsx";
import { StartPage } from "./components/StartPage.tsx";
import { BAR_KEY, inBar, readBar, type BarLevel, type ViewId } from "./lib/easy.ts";

type View = ViewId;

const VIEWS: { id: View; label: string; icon: ReactNode }[] = [
  { id: "explorer", label: "Explorer", icon: <Files size={22} aria-hidden /> },
  { id: "search", label: "Search", icon: <Search size={22} aria-hidden /> },
  { id: "scm", label: "Source control", icon: <GitBranch size={22} aria-hidden /> },
  { id: "run", label: "Run and test", icon: <FlaskConical size={22} aria-hidden /> },
  { id: "chat", label: "Agent chat", icon: <MessageSquare size={22} aria-hidden /> },
  { id: "missions", label: "Missions: Autopilot and Auto Improve", icon: <Rocket size={22} aria-hidden /> },
  { id: "ade", label: "Agent workspace (opt-in)", icon: <KanbanSquare size={22} aria-hidden /> },
  { id: "devorch", label: "Dev-Orchestrator (opt-in)", icon: <ServerCog size={22} aria-hidden /> },
  { id: "routing", label: "Routing pages (opt-in)", icon: <Waypoints size={22} aria-hidden /> },
  { id: "codexbox", label: "Codex sandbox (opt-in)", icon: <Boxes size={22} aria-hidden /> },
  { id: "network", label: "Gateways", icon: <Network size={22} aria-hidden /> },
  { id: "extensions", label: "Extensions", icon: <Blocks size={22} aria-hidden /> },
  { id: "community", label: "Community hub", icon: <Share2 size={22} aria-hidden /> },
  { id: "waitdag", label: "WaitDAG & Repo Wizard", icon: <ListChecks size={22} aria-hidden /> },
];

export function App() {
  const [ws, setWs] = useState<WorkspaceInfo | null>(null);
  const [view, setView] = useState<View>("explorer");
  // UIX-31: the short activity bar leaves out opt-in views that are off; the choice stays on this computer.
  const [bar, setBar] = useState<BarLevel>(() => { try { return readBar(localStorage.getItem(BAR_KEY)); } catch { return "simple"; } });
  const changeBar = (l: BarLevel) => { setBar(l); try { localStorage.setItem(BAR_KEY, l); } catch { /* private mode: until the window closes */ } };
  const [quick, setQuick] = useState(false);
  const closeQuick = useCallback(() => setQuick(false), []);
  useEffect(() => {
    // Caught before the editor sees it, so the same keys work wherever the focus is.
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || !e.shiftKey || e.altKey || e.key.toLowerCase() !== "p") return;
      e.preventDefault();
      e.stopPropagation();
      setQuick(true);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, []);
  // Where runs go (phase I5c): chosen in Run and test, used by the chat's runs too.
  const [runner, setRunner] = useState("gateway");
  // The container image for commands (phase I5d), shared by Run and test and the chat's runs.
  const [runImage, setRunImage] = useState("python");
  // The tests of the last run started in Run and test, listed beside the editor while it goes on (SHP-8).
  const [rail, setRail] = useState<RailRun | null>(null);
  const [activeRel, setActiveRel] = useState<string | null>(null);
  const [cursor, setCursor] = useState({ line: 1, col: 1, language: "plaintext" });
  const [notice, setNotice] = useState("");
  // Bumped on every folder open, so the chat starts fresh even when two folders share a name.
  const [wsGen, setWsGen] = useState(0);
  const [gateways, setGateways] = useState<GatewayList>({ gateways: [], active: null });
  const editor = useRef<EditorHandle>(null);
  // The assistant's change being reviewed in the diff view, if any.
  const [review, setReview] = useState<Review | null>(null);
  const onReview = useCallback((r: Review | null) => { setScmDiffView(null); setReview(r); }, []);
  // The Source Control view's read-only diff of a changed file against the last commit, if any.
  const [scmDiffView, setScmDiffView] = useState<ScmDiff | null>(null);
  const onScmDiff = useCallback((d: ScmDiff | null) => { setReview(null); setScmDiffView(d); }, []);
  const onFileWritten = useCallback((rel: string) => editor.current?.fileWritten(rel), []);
  // Bumped when files are pulled back from a mission, so the chat's "Changes to review" list reloads.
  const [changesTick, setChangesTick] = useState(0);
  const [switches, setSwitches] = useState<Switches | null>(null);
  const onSwitches = useCallback((s: Switches | null) => setSwitches(s), []);
  // `stay`: the Missions view has something to say first (files that were not brought back), so it stays open.
  const onPulled = useCallback((n: number, stay: boolean) => {
    setChangesTick((t) => t + 1);
    if (n > 0 && !stay) setView("chat");
  }, []);

  // After a webview reload the Rust side may still have a workspace open; saved gateways come from the core too.
  useEffect(() => {
    workspaceInfo().then(setWs).catch(() => undefined);
    gatewaysList().then(setGateways).catch(() => undefined);
  }, []);
  // For the outline of the active file: its text with unsaved edits, and a count that changes with the text.
  const textOf = useCallback((rel: string) => editor.current?.text(rel) ?? null, []);
  const [editTick, setEditTick] = useState(0);
  const editTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const onEdit = useCallback(() => {
    clearTimeout(editTimer.current);
    editTimer.current = setTimeout(() => setEditTick((t) => t + 1), 250); // once per pause, not once per key
  }, []);
  // Whether another window of the IDE has this folder open; the shell looks every 10 seconds.
  const [elsewhere, setElsewhere] = useState(false);
  useEffect(() => {
    setElsewhere(ws?.elsewhere ?? false);
    if (!ws) return;
    const t = setInterval(() => { folderElsewhere().then(setElsewhere).catch(() => undefined); }, 10_000);
    return () => clearInterval(t);
  }, [ws]);
  const activeGateway = gateways.gateways.find((g) => g.id === gateways.active) ?? null;

  const onNotice = useCallback((m: string) => setNotice(m), []);
  const onCursor = useCallback((line: number, col: number, language: string) => setCursor({ line, col, language }), []);
  const onActive = useCallback((rel: string | null) => setActiveRel(rel), []);

  const folderOpened = (info: WorkspaceInfo) => {
    editor.current?.reset();
    setReview(null);
    setScmDiffView(null);
    setRail(null);
    setWs(info);
    setWsGen((g) => g + 1);
    setView("explorer");
    setNotice(`Opened ${info.name}`);
  };

  // SHP-3: an agent worktree (null: the repository's main folder). One click opens it, so unsaved edits are kept first.
  const openWorktree = async (id: string | null) => {
    if (editor.current?.hasUnsaved()) throw new Error("save or close your changed files first");
    folderOpened(await agentWorktreeOpen(id));
  };

  // Unsaved text: every step that drops the open files asks here first (lib/unsaved.ts); closing the window is asked by
  // the shell, which is told the number of files.
  const [leaving, setLeaving] = useState<{ files: string[]; answer: (a: LeaveAnswer) => void } | null>(null);
  const onUnsaved = useCallback((n: number) => { void unsavedSet(n).catch(() => undefined); }, []);
  useEffect(() => {
    setLeaveGuard(async () => {
      const files = editor.current?.unsaved() ?? [];
      if (files.length === 0) return true;
      const a = await new Promise<LeaveAnswer>((answer) => setLeaving({ files, answer }));
      setLeaving(null);
      if (a === "save") return (await editor.current?.saveAll()) ?? false;
      return a === "discard";
    });
    return () => setLeaveGuard(() => Promise.resolve(true));
  }, []);

  const openFolder = async () => {
    if (!(await mayLeave())) return;
    try {
      const info = await pickFolder();
      if (info) folderOpened(info);
    } catch (e) {
      setNotice((e as Error).message);
    }
  };

  const side = () => {
    switch (view) {
      case "explorer":
        // The tree itself stays mounted below (so expanded folders survive switching views); this is the empty state.
        return ws ? null : (
          <div className="flex flex-col gap-3 px-3">
            <p className="text-ide-dim">No folder is open.</p>
            <button type="button" onClick={() => void openFolder()} className="rounded bg-ide-accent px-3 py-1.5 text-white">Open folder</button>
          </div>
        );
      case "search":
        return ws ? <SearchView onOpenAt={(rel, line) => void editor.current?.open(rel, line)} onError={onNotice} /> : <p className="px-3 text-ide-dim">Open a folder to search it.</p>;
      case "scm":
        return ws ? <SourceControlView refreshTick={changesTick} onNotice={onNotice} onDiff={onScmDiff} onOpenWorktree={openWorktree} /> : <p className="px-3 text-ide-dim">Open a folder to see its source control.</p>;
      case "run":
        // RunView stays mounted below while a folder is open (so a run in progress and its result survive switching).
        return ws ? null : <p className="px-3 text-ide-dim">Open a folder to run its tests.</p>;
      case "chat":
        // ChatView stays mounted below (so a chat in progress and its pending changes survive switching views).
        return null;
      case "missions":
        return <MissionsView gateway={activeGateway} folderName={ws?.name ?? null} onNotice={onNotice} onOpenGateways={() => setView("network")} onPulled={onPulled} onFileWritten={onFileWritten} onSwitches={onSwitches} />;
      case "network":
        return <NetworkView onChanged={setGateways} onNotice={onNotice} />;
      case "extensions":
        return <ExtensionsView onNotice={onNotice} />;
      case "devorch":
        return <DevOrchView onNotice={onNotice} />;
      case "routing":
        return <RoutingPagesView onNotice={onNotice} />;
      case "codexbox":
        return <CodexboxPanel onNotice={onNotice} />;
      case "community":
        return <CommunityPanel hasFolder={ws !== null} onNotice={onNotice} />;
      case "waitdag":
        return (
          <div className="px-3 pb-3">
            <WaitDagWizardLedgerPanel onNotice={onNotice} />
          </div>
        );
      case "ade":
        return <AgentWorkspaceView hasFolder={ws !== null} runner={runner} image={runImage} onNotice={onNotice} />;
    }
  };

  const sideView = side();
  return (
    <Tooltip.Provider>
      <div className="flex h-full flex-col">
        <header className="flex h-[35px] shrink-0 items-center gap-3 border-b border-ide-line bg-ide-side px-3">
          <img src="/logo.png" alt="" width={20} height={20} className="rounded" />
          <span className="font-semibold text-ide-bright">NEXUS P2P IDE</span>
          <span className="flex-1 truncate text-center text-ide-dim">{ws ? ws.name : "No folder open"}</span>
          <button type="button" onClick={() => setQuick(true)} title="Ctrl+Shift+P" className="rounded px-2 py-1 hover:bg-ide-hover">Go to…</button>
          <button type="button" onClick={() => void openFolder()} className="flex items-center gap-1 rounded px-2 py-1 hover:bg-ide-hover">
            <FolderOpen size={15} aria-hidden />Open folder
          </button>
        </header>
        {ws && elsewhere ? (
          <p role="status" className="shrink-0 border-b border-ide-line bg-[#3a3000] px-3 py-1 text-xs text-ide-bright">
            This folder is also open in another window of the IDE. Work in one of them: a file that both change is saved by the first only, and the other one is asked.
          </p>
        ) : null}
        <div className="flex min-h-0 flex-1">
          <nav aria-label="Views" className="flex w-12 shrink-0 flex-col items-center overflow-y-auto border-r border-ide-line bg-ide-bar pt-1 [scrollbar-width:none]">
            {VIEWS.filter((v) => inBar(v.id, bar, view, adeEnabled() ? ["ade"] : [])).map((v) => (
              <Tip key={v.id} text={v.label} side="right">
                <button
                  type="button"
                  aria-label={v.label}
                  aria-pressed={view === v.id}
                  onClick={() => setView(v.id)}
                  className={`flex h-12 w-12 shrink-0 items-center justify-center ${view === v.id ? "text-white shadow-[inset_2px_0_0_var(--color-ide-focus)]" : "text-[#858585] hover:text-ide-bright"}`}
                >
                  {v.icon}
                </button>
              </Tip>
            ))}
            <Tip text={bar === "all" ? "Show fewer views" : "Show all views"} side="right">
              <button type="button" aria-label={bar === "all" ? "Show fewer views" : "Show all views"} onClick={() => changeBar(bar === "all" ? "simple" : "all")} className="flex h-9 w-12 shrink-0 items-center justify-center text-[#858585] hover:text-ide-bright">
                {bar === "all" ? <ChevronsUp size={16} aria-hidden /> : <ChevronsDown size={16} aria-hidden />}
              </button>
            </Tip>
          </nav>
          {/* overflow-hidden: nothing in the side bar may grow the window; each view scrolls inside it. */}
          <aside aria-label="Side bar" className={`flex ${view === "chat" || view === "network" || view === "missions" || view === "run" || view === "ade" || view === "devorch" || view === "routing" || view === "codexbox" || view === "community" || view === "waitdag" ? "w-96" : "w-64"} min-h-0 shrink-0 flex-col overflow-hidden border-r border-ide-line bg-ide-side`}>
            <div className="px-4 py-2 text-[11px] uppercase tracking-wide text-ide-dim">{VIEWS.find((v) => v.id === view)?.label}</div>
            {ws ? (
              <div className={view === "explorer" ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
                <Explorer workspaceName={ws.name} activeRel={activeRel} onOpenFile={(rel) => void editor.current?.open(rel)} onError={onNotice} />
                <OutlinePanel rel={activeRel} textOf={textOf} tick={editTick} onGo={(rel, line) => void editor.current?.open(rel, line)} />
              </div>
            ) : null}
            {ws ? (
              <div key={`run-${wsGen}`} className={view === "run" ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
                <RunView runner={runner} onRunner={setRunner} image={runImage} onImage={setRunImage} onNotice={onNotice} onOpenMissions={() => setView("missions")} visible={view === "run"} gatewayId={activeGateway?.id ?? null} onRail={setRail} />
              </div>
            ) : null}
            <div className={view === "chat" ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
              <ChatView gateway={activeGateway} workspaceKey={String(wsGen)} onNotice={onNotice} onOpenGateways={() => setView("network")} hasFolder={ws !== null} onReview={onReview} onFileWritten={onFileWritten} changesTick={changesTick} runner={runner} image={runImage} onOpenWorktree={openWorktree} />
            </div>
            {/* A view that brings no scrolling of its own (a short form, an empty state) scrolls here when the
                window is low. Views with their own scrolling fill this box exactly, so it never scrolls twice. */}
            {sideView ? <div className="flex min-h-0 flex-1 flex-col overflow-auto">{sideView}</div> : null}
          </aside>
          <div className="relative flex min-h-0 min-w-0 flex-1">
            <Editor ref={editor} onActiveChange={onActive} onCursor={onCursor} onNotice={onNotice} onUnsaved={onUnsaved} onEdit={onEdit}
              start={<StartPage hasFolder={ws !== null} connected={activeGateway !== null} onFolder={() => void openFolder()} onGo={setView} onMore={() => setQuick(true)} />} />
            {review ? <DiffReview change={review.change} onAccept={review.accept} onReject={review.reject} onClose={() => setReview(null)} onNotice={onNotice} /> : null}
            {scmDiffView ? (
              <DiffReview
                change={{ rel: scmDiffView.rel, before: scmDiffView.before, after: scmDiffView.after, created: scmDiffView.before === "" }}
                title={scmDiffView.deleted ? "Deleted: " : "Changes since the last commit: "}
                legend="left: last commit · right: on disk (view only)"
                onClose={() => setScmDiffView(null)}
                onNotice={onNotice}
              />
            ) : null}
          </div>
          {/* A command shows the rail only once its output names a test. */}
          {rail && (rail.tests || rail.list.length > 0) ? <TestRail run={rail} onClose={() => setRail(null)} /> : null}
        </div>
        {leaving ? <UnsavedDialog files={leaving.files} onAnswer={leaving.answer} /> : null}
        {quick ? <QuickGo views={VIEWS} onGo={setView} onClose={closeQuick} /> : null}
        <ExtNetConsent />
        <StatusBar line={cursor.line} col={cursor.col} language={cursor.language} notice={notice} gateway={activeGateway} onGateway={() => setView("network")} switches={switches} onMissions={() => setView("missions")} />
      </div>
    </Tooltip.Provider>
  );
}

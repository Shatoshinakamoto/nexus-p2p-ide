/**
 * ipc.ts -- typed wrappers for the Tauri commands in src-tauri/src/main.rs (files) and net.rs (gateways, chat).
 *
 * Purpose: one place where the webview talks to the Rust core, with the record shapes it returns.
 * Trust boundary: the webview is untrusted to the core; the core checks every argument (paths, sizes, queries).
 * Errors arrive as short fixed strings safe to show (CWE-209). Nothing here reads files or the network itself.
 */
import { Channel, invoke } from "@tauri-apps/api/core";

export type EntryKind = "file" | "dir" | "symlink";
export interface Entry { name: string; rel: string; kind: EntryKind; size: number }
export interface Listing { entries: Entry[]; truncated: boolean }
export interface FileText { text: string; version: string }
export interface Match { rel: string; line: number; preview: string }
export interface SearchResult { matches: Match[]; truncated: boolean }
export interface WorkspaceInfo {
  name: string;
  /** Another window of the IDE has this folder open too (docs/features/workspace-lease.md). */
  elsewhere?: boolean;
}
export const folderElsewhere = () => call<boolean>("folder_elsewhere");

/** The outline of the open file (docs/features/symbol-outline.md). Names are file text: show them as text only. */
export interface OutlineSymbol { kind: string; name: string; line: number; end_line: number; children: OutlineSymbol[] }
export interface Outline { symbols: OutlineSymbol[]; truncated: boolean }
/** Null for a language the outline does not know. */
export const symbolOutline = (rel: string, text: string) => call<Outline | null>("symbol_outline", { rel, text });

/** The IDE's own records on this computer and the result of checking them (src-tauri/src/records.rs). */
export interface RecordsView {
  files: number; damaged: number; events: number; activity: { time: number; event: string; kind: string }[];
  runs: number; runs_ok: boolean;
  receipts: { time: number; command: string; cwd: string; exit_code: number | null; duration_ms: number }[];
  lost: number;
}
export const recordsGet = () => call<RecordsView>("records_get");

/** Turns any rejection into a display string. */
function msg(e: unknown): Error {
  return new Error(typeof e === "string" ? e : "the app could not finish that");
}

/** Opens the OS folder picker; resolves to null when the person cancels. */
export async function pickFolder(): Promise<WorkspaceInfo | null> {
  try { return await invoke<WorkspaceInfo | null>("pick_folder"); } catch (e) { throw msg(e); }
}

/**
 * Lets the person pick a program in the system's file window and reads its SHA-256; null when cancelled. Nothing is saved.
 * @param name what the program is, from a fixed list in the shell ("Program" or "Helper"); it only chooses the window's title
 */
export const pickProgram = (name: string) => call<{ path: string; sha256: string } | null>("pick_program", { name });

/** Tells the shell how many files have unsaved edits, so that closing the window asks first. */
export const unsavedSet = (count: number) => call<void>("unsaved_set", { count });
/** The open workspace, if any (after a reload of the webview). */
export async function workspaceInfo(): Promise<WorkspaceInfo | null> {
  try { return await invoke<WorkspaceInfo | null>("workspace_info"); } catch (e) { throw msg(e); }
}

/** Lists one folder ("" = root). */
export async function listDir(rel: string): Promise<Listing> {
  try { return await invoke<Listing>("list_dir", { rel }); } catch (e) { throw msg(e); }
}

/** Reads a text file with its version. */
export async function readFile(rel: string): Promise<FileText> {
  try { return await invoke<FileText>("read_file", { rel }); } catch (e) { throw msg(e); }
}

/** Saves a file; baseVersion is the loaded version (null creates a new file). Resolves to the new version. */
export async function writeFile(rel: string, text: string, baseVersion: string | null): Promise<string> {
  try { return await invoke<string>("write_file", { rel, text, baseVersion }); } catch (e) { throw msg(e); }
}

/** Plain-text search across the workspace. */
export async function search(query: string): Promise<SearchResult> {
  try { return await invoke<SearchResult>("search", { query }); } catch (e) { throw msg(e); }
}

// ---- Phase I2: gateways and chat (src-tauri/src/net.rs). Keys go in, never come out: only `has_key` is returned.

export interface GatewayView {
  id: string;
  name: string;
  url: string;
  kind: "local" | "manual" | "public" | "tandemforge" | "nexus";
  /** Plain http on loopback: shown as INSECURE - DEV ONLY. */
  dev: boolean;
  pinned: boolean;
  has_key: boolean;
  /** Phase A3: the P2P-AI account this gateway signs in with (takes the place of the key). */
  account: AccountLink | null;
}
export interface AccountLink { home: string; audience: string }
/**
 * True when the core can talk to this gateway: it has a key or an account, or it needs none (the local NEXUS Engine, and
 * a plain-http gateway on this computer). Same rule as the core's `Client::new`, which decides again on its own.
 */
export const gatewayUsable = (g: GatewayView | null | undefined): boolean => Boolean(g && (g.has_key || g.account !== null || g.kind === "nexus" || g.dev));
export interface GatewayList { gateways: GatewayView[]; active: string | null }
export interface GatewayCheck { latency_ms: number; models: string[] }
export interface Msg { role: "system" | "user" | "assistant"; content: string }
/** I8b: the model licence a gateway reported for a served answer (allow-listed SPDX and obligation words). */
export interface LicenceReceipt { spdx: string; obligations: string[] }
/** I8b: the label for one or more licence receipts, as plain text (React escapes it). Empty when none was reported. */
export function licenceText(rs: LicenceReceipt[]): string {
  if (rs.length === 0) return "";
  const one = (r: LicenceReceipt) => `${r.spdx}${r.obligations.length ? ` · ${r.obligations.join(", ")}` : ""}`;
  return `${rs.length === 1 ? "model licence" : "model licences"} ${rs.map(one).join("; ")}`;
}
export interface StreamEnd { finish_reason: string | null; chars: number; licence?: LicenceReceipt; served_engine?: string }
/** HX-12 / I8a: words for the engine kinds the gateway reports (allow-listed in core/src/client.rs). */
const ENGINE_WORDS: Record<string, string> = { "ollama": "Ollama", "nexus-proxy": "NEXUS Proxy", "nexus-native": "NEXUS Runtime (native)" };
/** HX-12: "served by ..." for the engine kinds that served an answer or a turn; "" when the gateway sent none. */
export function servedText(engines: string[]): string {
  const words = engines.map((e) => ENGINE_WORDS[e]).filter((w): w is string => !!w);
  return words.length ? `served by ${words.join(" and ")}` : "";
}
/** `checkpoint` (SHP-9): on a prompt of an Agent turn, the id of the checkpoint taken when that turn started, if one was. */
export interface ChatMessage { role: "user" | "assistant" | "error" | "tool"; content: string; at: number; checkpoint?: string }
export interface Chat { id: string; title: string; gateway: string; model: string; created: number; updated: number; messages: ChatMessage[] }
export interface ChatSummary { id: string; title: string; updated: number; count: number }
export interface ChatHit { id: string; title: string; preview: string }
type ChatEvent = { kind: "delta"; text: string };
/** How people get access to a public gateway (from its signed advert, ADR-028 client_access). */
export interface ClientAccess {
  mode: "key" | "signup";
  api_url: string;
  signup_url: string;
  features: string[];
  terms_url: string;
  logs_prompts: boolean;
  retention_days: number;
}
/** One verified public gateway. Every string came from a signed advert: render it as text only (CWE-79). */
export interface PublicGateway {
  gateway_id: string;
  region: string;
  models: string[];
  access: ClientAccess;
  latency_ms: number | null;
  directories: number;
  /** Signed offers.sandbox (P2P-AI ADR-037): the gateway says it runs tools itself. A hint, never a right. */
  offers_sandbox: boolean;
  /** Signed TLS leaf pin (64 lowercase hex), or null when the gateway published none. */
  tls_pin_sha256: string | null;
}
export interface PublicList { gateways: PublicGateway[]; rejected: Record<string, number> }

/** Calls a command and turns a rejection into an Error with the core's fixed message. */
async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try { return await invoke<T>(cmd, args); } catch (e) { throw msg(e); }
}

export const gatewaysList = () => call<GatewayList>("gateways_list");
/** Adds a gateway by URL. The key (optional) goes straight to the OS keychain. */
export const gatewayAdd = (name: string, url: string, key: string | null) => call<string>("gateway_add", { name, url, key });
/** Adds the gateway set up on this computer; the person picks its setup folder in the OS dialog. */
export const gatewayAddLocal = (name: string, key: string | null) => call<string | null>("gateway_add_local", { name, key });
export const gatewayPickCa = (id: string) => call<boolean>("gateway_pick_ca", { id });
export const gatewayClearCa = (id: string) => call<void>("gateway_clear_ca", { id });
export const gatewaySetKey = (id: string, key: string) => call<void>("gateway_set_key", { id, key });
export const gatewayRemove = (id: string) => call<void>("gateway_remove", { id });
export const gatewaySetActive = (id: string) => call<void>("gateway_set_active", { id });
export const gatewayCheck = (id: string) => call<GatewayCheck>("gateway_check", { id });
/** I8a: a gateway's optional engine policy / route (sent as X-P2P-Engine-Policy / X-P2P-Route; default none). */
export interface RoutingView { engine_policy: string | null; route: string | null; label: string }
export const routingGet = (id: string) => call<RoutingView>("routing_get", { id });
/** Empty strings clear a field. The Rust core checks both against the gateway's allow-lists. */
export const routingSet = (id: string, enginePolicy: string, route: string) =>
  call<RoutingView>("routing_set", { id, enginePolicy, route });
// ---- Phase A3: sign in with a P2P-AI account (src-tauri/src/account.rs). Tokens never reach the webview.
export interface AccountHome { id: string; issuer: string; email: string; dev: boolean; signed_in: boolean; password_change_required: boolean }
export const accountsList = () => call<AccountHome[]>("accounts_list");
/** Opens the account service's sign-in page in the system browser; resolves when the browser comes back. */
export const accountSignIn = (home: string) => call<AccountHome>("account_sign_in", { home });
export const accountSignInCancel = () => call<void>("account_sign_in_cancel");
export const accountSignOut = (id: string) => call<void>("account_sign_out", { id });
export const accountChangePassword = (id: string, current: string, next: string) =>
  call<void>("account_change_password", { id, current, new: next });
/** Links a gateway to an account (home + the gateway's account id); an empty home goes back to the key. */
export const gatewaySetAccount = (id: string, home: string, audience: string) =>
  call<void>("gateway_set_account", { id, home, audience });
/** Phase I7: TandemForge on this computer. `running` means its engine file was found. */
export interface TandemForgeStatus { running: boolean; reason: string | null; id: string | null }
export const tandemforgeStatus = () => call<TandemForgeStatus>("tandemforge_status");
/** Pairs with the running TandemForge using the code it showed; the code goes to the OS keychain only. */
export const tandemforgeConnect = (code: string) => call<GatewayCheck>("tandemforge_connect", { code });

/** NEXUS Engine on this computer: nexus-proxy (11435) and nexus-runtime (11436). */
export type NexusRole = "proxy" | "runtime";
export interface NexusServiceStatus {
  service: "nexus-proxy" | "nexus-runtime";
  url: string;
  running: boolean;
  mock_upstream: boolean | null;
  airlock_threshold: number | null;
  active_model_mode: string | null;
  artifacts: number | null;
  episodic_memories: number | null;
  models_loaded: number | null;
  models_available: number | null;
  simd: string | null;
  id: string | null;
}
export interface NexusStatusView {
  proxy: NexusServiceStatus;
  runtime: NexusServiceStatus;
}
export const nexusStatus = () => call<NexusStatusView>("nexus_status");
/** HX-16: settings export/import (file only; no keys; import adds gateways without keys). */
/** A gateway that brings its own CA certificate; `sha256` are the certificates' fingerprints. */
export interface OwnCa { name: string; url: string; sha256: string[] }
export interface SettingsImportPick { bundle: string; preview: { add: string[]; already_saved: string[]; extensions_to_install: string[]; own_ca?: OwnCa[] } }
export const settingsExport = () => call<boolean>("settings_export");
export const settingsImportPreview = () => call<SettingsImportPick | null>("settings_import_preview");
export const settingsImportApply = (bundle: string) => call<number>("settings_import_apply", { bundle });
/** HX-16 part 2: share codes through the active gateway's settings-share relay (end-to-end encrypted). */
export interface SettingsShareMade { code: string; revoke_token: string; expires_at: number; max_uses: number }
export const settingsShareCreate = (days: number, maxUses: number) => call<SettingsShareMade>("settings_share_create", { days, maxUses });
export const settingsShareOpen = (code: string) => call<SettingsImportPick>("settings_share_open", { code });
export const settingsShareRevoke = (code: string, token: string) => call<boolean>("settings_share_revoke", { code, token });
/** I9 / G-12: the build's distribution profile (empty in the public build). Apply uses settingsImportApply. */
export interface ProfileView { name: string; links: { label: string; url: string }[]; pick: SettingsImportPick | null }
export const profileGet = () => call<ProfileView | null>("profile_get");
/** HX-19: local overview of the open folder and the draft "explain this folder" prompt (nothing is sent). */
export interface FolderExplain {
  overview: { name: string; files: number; truncated: boolean; languages: [string, number][]; folders: [string, number][]; secret_like: number };
  prompt: string;
}
export const folderExplain = () => call<FolderExplain>("folder_explain");
/** HX-13: the model's context window on the active gateway, or null when the gateway does not say. */
export const chatContextWindow = (model: string) => call<number | null>("chat_context_window", { model });
/** HX-13: NEXUS Runtime fit prediction (null unless the active gateway is a local NEXUS Engine with the fit route on). */
export interface ModelFit { verdict: "fits" | "tight" | "wont-fit"; ram_needed_bytes: number; ram_available_bytes: number; ctx: number; basis: string }
export const chatFit = (model: string, ctx: number | null) => call<ModelFit | null>("chat_fit", { model, ctx });
/** HX-13: about 4 characters per token plus 4 per message (same rule as core/src/context.rs `estimate`). */
export function estimateTokens(texts: string[]): number {
  return texts.reduce((acc, t) => acc + Math.ceil([...t].length / 4) + 4, 0);
}
/** HX-15: peer swarm view (read-only; no addresses). */
export interface NexusSwarmView {
  state: string;
  networking: string;
  kill_engaged: boolean;
  lan_listen: boolean;
  peers: number;
  swarms: number;
  node_id: string | null;
}
/** HX-14: network-training view (read-only; the IDE never switches it on). */
export type NexusTrainingView =
  | { kind: "shown"; loop_enabled: boolean; require_dp: boolean; models: { model: string; enabled: boolean; publish: boolean }[]; more: boolean }
  | { kind: "needs_desktop" }
  | { kind: "unavailable" };
export interface NexusNodeStatus {
  runtime_url: string;
  reachable: boolean;
  swarm: NexusSwarmView | null;
  training: NexusTrainingView;
}
/** Reads swarm + network-training status from the local NEXUS Runtime (GET only). */
export const nexusNodeStatus = () => call<NexusNodeStatus>("nexus_node_status");
/** HX-17: one MCP-NX tool as the local NEXUS Proxy lists it (names allow-listed and text cleaned in Rust). */
export interface McpTool { server: string; name: string; description: string; class: "readonly" | "write" | "destructive"; params: string[] }
/** HX-17: what the IDE can show about the proxy's MCP-NX tools. */
export type McpToolsView =
  | { kind: "shown"; tools: McpTool[]; total: number; truncated: boolean }
  | { kind: "off" }
  | { kind: "needs_desktop" }
  | { kind: "unavailable" };
/** HX-17: read-only MCP-NX tool listing from NEXUS Proxy on this computer. */
export const mcpToolsList = (cls?: McpTool["class"]) => call<McpToolsView>("mcp_tools_list", { class: cls ?? null });
/** Connects to a running local NEXUS Proxy or NEXUS Runtime instance (optional custom loopback port). */
export const nexusConnect = (role: NexusRole, port: number | null = null) =>
  call<GatewayCheck>("nexus_connect", { role, port });

/** The directories the public list is fetched from (phase I2b). */
export const directoriesList = () => call<string[]>("directories_list");
export const directoriesSet = (directories: string[]) => call<string[]>("directories_set", { directories });
/** Fetches, verifies (in Rust) and probes the public list. Sends no key. */
export const publicList = () => call<PublicList>("public_list");
/** Saves a gateway from the last list by its advert id; the core takes the address from the verified advert. */
export const gatewayAddPublic = (gatewayId: string, key: string | null) => call<string>("gateway_add_public", { gatewayId, key });

/**
 * Sends the conversation to the active gateway. `onText` gets each piece of the answer as it streams in.
 * SECURITY: answer text is untrusted; callers render it as text only (CWE-79).
 */
/**
 * A step of an agent turn: answer text, a tool that ran (name, path or query, ok), a run the assistant asks the person
 * to allow (phase I5b), or the full result of a run the person allowed.
 */
export type AgentEvent =
  | { kind: "delta"; text: string }
  /** The step's text so far was a tool call written as text: drop its last `chars` characters. */
  | { kind: "retract"; chars: number }
  | { kind: "tool"; name: string; target: string; ok: boolean }
  /** `detail` is everything that would run or be sent; `summary` is one line, marked when it was shortened. */
  | { kind: "approval"; id: string; summary: string; detail: string; risk?: RiskNote | null; runner: string }
  | { kind: "run"; id: string; result: RunResult };
export interface TurnEnd { steps: number; tool_calls: number; pending: number; finish_reason: string | null; out_of_steps?: boolean; licences?: LicenceReceipt[]; served_engines?: string[] }
/** A file the assistant wants to change, waiting for review. */
/** OMS-I3: one problem that a file checker found. `line` and `column` count from 1 (0: no place), columns in UTF-8 bytes. */
export interface FileProblem { line: number; column: number; message: string; help: string | null }
/** `problems`: what the file's checker says about the proposed text; null when no checker covers the file. */
export interface ChangeView { rel: string; created: boolean; added: number; removed: number; problems: FileProblem[] | null }
export interface ChangeText { rel: string; before: string; after: string; created: boolean }

/**
 * Runs one agent turn with the folder tools (phase I3). Proposed edits are not written: they wait for review.
 * SECURITY: answer text and tool targets are untrusted; callers render them as text only (CWE-79).
 */
export async function agentSend(model: string, messages: Msg[], onEvent: (e: AgentEvent) => void, runs = false, runner = "gateway", image = "python", nexusTools = false, board = false): Promise<TurnEnd> {
  const ch = new Channel<AgentEvent>();
  ch.onmessage = onEvent;
  // HX-17: nexusTools adds the local NEXUS Proxy's read-only MCP-NX tools; each call is approved on the card.
  return call<TurnEnd>("agent_send", { model, messages, runs, runner, image, nexusTools, board, onEvent: ch });
}
/** A runner the Run and test view can offer (phase I5c): `gateway`, `local-os` or `container`. */
export interface RunnerView { id: string; available: boolean; reason: string }
export const runnersList = () => call<RunnerView[]>("runners_list");
/** A hint about a command (core command_risk.rs). It never decides anything. */
export interface RiskNote { level: "low" | "medium" | "high"; reasons: string[] }
/** The person's answer to a run request on the approval card (phase I5b). Only the waiting request's id counts. */
export const agentDecide = (id: string, allow: boolean) => call<void>("agent_decide", { id, allow });

/** What to run (phase I5b, docs/features/run-and-test.md): tests with a framework, or one program as words. */
export interface RunInput { kind: "tests" | "command"; framework?: string; argv?: string[]; cwd?: string; timeout_s?: number }
export interface TestSummary { passed: number; failed: number; skipped: number; total: number; failures: string[] }
/** A run's result. SECURITY: all text is program output (untrusted); render as text only (CWE-79). */
export interface RunResult {
  runner: string; place: string; summary: string; exit_code: number | null; timed_out: boolean; duration_ms: number;
  stdout: string; stderr: string; truncated: boolean; tests: TestSummary | null; error: string;
  /** Files that were not in the copy the run used, in words; empty when none. */
  left_out?: string;
}
/** The test frameworks the sandbox knows (the same list as the gateway's run_tests). */
export const FRAMEWORKS = ["cargo", "go", "make", "npm", "pytest", "unittest"] as const;
/** One test of a run. A later update with the same id replaces its state. `name` is program output: untrusted text. */
export interface RailTest { id: number; name: string; state: "passed" | "failed" | "skipped" }
/** The test rail (SHP-8): tests that ended since the last update, and the counts so far; `more`: a limit was reached. */
export interface RailUpdate { tests: RailTest[]; passed: number; failed: number; skipped: number; more: boolean }
/**
 * Runs tests or a command for the person on `runner` (`gateway` in phase I5b). `onStage` gets `sending`, `copying`
 * and `running` as each stage starts; `onRail` the tests as they end (it informs only: the exit status is the verdict).
 */
export async function runStart(runner: string, input: RunInput, onStage: (s: string) => void, image = "python", onRail: (u: RailUpdate) => void = () => undefined): Promise<RunResult> {
  const ch = new Channel<string>();
  ch.onmessage = onStage;
  const rail = new Channel<RailUpdate>();
  rail.onmessage = onRail;
  return call<RunResult>("run_start", { runner, input, image, onStage: ch, onRail: rail });
}
/** A container image from the core's fixed, digest-pinned list (phase I5d); `get` says what Get image does. */
export interface ImageView { id: string; label: string; present: boolean; get: "pull" | "build" }
export const containerImages = () => call<ImageView[]>("container_images");
/** Downloads (pull) or builds one image when the person presses Get image; `onStage` gets `pulling` or `building`. */
export async function containerPrepare(id: string, onStage: (s: string) => void): Promise<void> {
  const ch = new Channel<string>();
  ch.onmessage = onStage;
  return call<void>("container_prepare", { id, onStage: ch });
}
/** The image a run uses on the container runner: a test framework picks its own, a command the chosen one. */
export function imageFor(kind: "tests" | "command", framework: string, chosen: string): string {
  if (kind === "command") return chosen;
  return ({ pytest: "python", unittest: "python", npm: "node", go: "go", make: "go", cargo: "rust" } as Record<string, string>)[framework] ?? "python";
}
/**
 * Splits a typed command line into words like the core's `runner::split_words`: spaces separate words and "..." keeps
 * spaces inside one. No other shell rules: `;`, `|`, `$` and `*` are plain text for the program.
 */
export function splitWords(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  let any = false;
  for (const c of line) {
    if (c === '"') { quoted = !quoted; any = true; }
    else if (/\s/.test(c) && !quoted) { if (any) { out.push(cur); cur = ""; any = false; } }
    else { cur += c; any = true; }
  }
  if (any) out.push(cur);
  return out;
}
export const changesList = () => call<ChangeView[]>("changes_list");
export const changeGet = (rel: string) => call<ChangeText>("change_get", { rel });
/** One separate part of a proposed change; `id` chooses it in `changeAccept`. */
export interface ChangePart { id: number; before_start: number; before_len: number; before_lines: string[]; after_lines: string[] }
export const changeParts = (rel: string) => call<ChangePart[]>("change_parts", { rel });
/** Writes one reviewed change with the version check, or only the chosen parts of it (the others are dropped, not kept for later). Returns the file's new version. */
export const changeAccept = (rel: string, parts: number[] | null = null) => call<string>("change_accept", { rel, parts });
/** The file whose newest accepted change can be taken back. */
export const changeUndoNext = () => call<string | null>("change_undo_next");
export const changeUndo = (rel: string) => call<void>("change_undo", { rel });
export const changeReject = (rel: string) => call<void>("change_reject", { rel });

export async function chatSend(model: string, messages: Msg[], onText: (t: string) => void): Promise<StreamEnd> {
  const onEvent = new Channel<ChatEvent>();
  onEvent.onmessage = (ev) => { if (ev.kind === "delta") onText(ev.text); };
  return call<StreamEnd>("chat_send", { model, messages, onEvent });
}
export const chatStop = () => call<void>("chat_stop");
export const chatsList = () => call<ChatSummary[]>("chats_list");
export const chatLoad = (id: string) => call<Chat>("chat_load", { id });
export const chatSave = (chat: Chat) => call<Chat>("chat_save", { chat });
export const chatDelete = (id: string) => call<void>("chat_delete", { id });
export const chatsSearch = (query: string) => call<ChatHit[]>("chats_search", { query });

// ---- Missions (phase I4, docs/features/missions.md). Every field is cleaned in Rust; still rendered as text only.

export interface Switches {
  autopilot_available: boolean; improve_available: boolean; disabled: boolean;
  autopilot: boolean; auto_improve: boolean; resource_scope: string;
}
export interface SyncView {
  state: string; version: number; delta_state: string; delta_version: number;
  delta_added: number; delta_modified: number; delta_deleted: number; delta_conflicts: string[];
  /** Why the last collection failed, in the core's fixed words, or "". */
  delta_error: string;
  /** The last collection stopped because it would change files that steer later runs; repeat it with the person's yes. */
  delta_asks_flow: boolean;
}
export interface ProjectState {
  gateway_name: string; project_id: string | null; project_name: string;
  switches: Switches | null; sync: SyncView | null; note: string;
  /** The gateway has no P2P-AI projects API (a plain model endpoint such as Ollama): it can chat but not host missions. */
  no_projects: boolean;
}
export interface ProjectView { id: string; name: string; role: string; version: number; file_count: number }
export interface Skipped { rel: string; reason: string }
/**
 * `asks_flow`: the gateway wants the person's yes, because files that steer later runs would change; nothing was committed.
 * `flow_files` names those that are known by name. `kept`: files only the project has. After a call without `remove`, a list here means that
 * nothing was sent yet.
 */
export interface PushReport { uploaded: number; deleted: number; unchanged: number; skipped: Skipped[]; version: number; copy: string; kept?: string[]; asks_flow?: boolean; flow_files?: string[] }
export interface PullReport { proposed: number; same: number; only_local: number; skipped: Skipped[] }
export interface TaskView { title: string; state: string }
export interface CheckView { id: string; passed: boolean; exit_code: number; error: string }
export interface MissionView {
  id: string; kind: string; project_id: string; model: string; goal: string; state: string; reason: string;
  cycle: number; max_cycles: number; tokens: number; run_id: string; waiting_approval: boolean;
  checks_passed: number; checks_total: number; tasks_done: number; tasks_total: number; proposals_created: number;
  updated_at: number; tasks: TaskView[]; checks: CheckView[];
}
export interface ApprovalView { id: string; tool: string; access: string; arguments: string; arguments_sha256: string; expires_at: number }
export interface ProposalView {
  id: string; title: string; kind: string; rationale: string; effort: string; steps: string[]; sources: string[]; state: string;
}
/** An acceptance check: a test framework, or a command split into words (no shell). */
export interface CheckInput { id: string; kind: "tests" | "command"; framework?: string; argv?: string[] }

export const missionProject = () => call<ProjectState>("mission_project");
export const projectsList = () => call<ProjectView[]>("projects_list");
export const projectCreate = (name: string) => call<ProjectView>("project_create", { name });
export const projectLink = (projectId: string | null, projectName: string) => call<void>("project_link", { projectId, projectName });
/** Sends the open folder (minus secrets) to the linked project and asks for a node copy. */
/** `remove`: the project's files the person agreed to remove; null asks first. */
export const projectPush = (remove: string[] | null, confirmFlow = false) => call<PushReport>("project_push", { remove, confirmFlow });
/** Collects the node copy's changes into the gateway project. `confirmFlow`: the person agreed to change steering files. */
export const projectCollect = (confirmFlow = false) => call<SyncView>("project_collect", { confirmFlow });
/** Brings changed files back into "Changes to review" (nothing is written). */
export const projectPull = () => call<PullReport>("project_pull");
/** What putting the accepted files of a mission back did, by file. */
export interface PutBackReport { restored: string[]; recreated: string[]; unchanged: string[]; conflicts: string[]; created_since: string[]; errors: string[] }
/** The files accepted from the last "Review changes" that can be put back. */
export const missionWritten = () => call<string[]>("mission_written");
export const missionPutBack = () => call<PutBackReport>("mission_put_back");
export const switchesSet = (autopilot: boolean, autoImprove: boolean) => call<Switches>("switches_set", { autopilot, autoImprove });
export const missionsList = () => call<MissionView[]>("missions_list");
export const missionGet = (id: string) => call<MissionView>("mission_get", { id });
/** `confirmPublicSandbox`: the person's per-mission yes for a public gateway's sandbox (I8c); never stored. */
export const missionStart = (kind: "autopilot" | "improve", goal: string, model: string, checks: CheckInput[], confirmPublicSandbox = false) =>
  call<MissionView>("mission_start", { kind, goal, model, checks, confirmPublicSandbox });

// ---- Tool lane (I8c) and long-run view (I8d), core/src/long_run.rs. Text fields are cleaned in Rust.
export interface ToolLane { exec: boolean; read: boolean; oses: string[] }
export interface ToolPlanView { plan: { lane: "ready" | "needs_ack" | "no_tools"; message: string }; lane: ToolLane | null }
export interface RunPlan {
  id: string; goal: string; state: string; cycle: number; max_cycles: number;
  steps: { title: string; state: string }[];
  last_test: { passed: number; total: number; tests_failed: number; first_failure: string; first_failure_exit: number } | null;
  next_action: "approve" | "wait" | "resume" | "review" | "start_new" | "none"; next_text: string; environment: string;
}
export interface EventPage { events: { seq: number; kind: string; text: string }[]; cursor: number; chain_ok: boolean }
export const missionToolPlan = (kind: "autopilot" | "improve") => call<ToolPlanView>("mission_tool_plan", { kind });
/** HX-9 / I8b: the linked project's accepted model licences (read-only). */
export interface ProjectLicence {
  active: boolean; required_flags: string[]; required_licences: string[]; accepted_licences: string[]; uses: string[];
  allow_unknown: boolean; redistribute: boolean; registry: { id: string; spdx: string; flags: string[] }[];
}
export const projectLicence = () => call<ProjectLicence>("project_licence");
/** ADR-056 P3: local workspace detection result (no file contents or paths leave Rust). */
export interface WorkspaceDetection {
  id: string; spdx: string | null; preset: string; summary: string; sources: string[]; conflict: boolean;
}
export const workspaceDetectLicence = () => call<WorkspaceDetection>("workspace_detect_licence");
export const workspaceProjectLicenceHeaderGet = () => call<string | null>("workspace_project_licence_header_get");
export const workspaceProjectLicenceHeaderSet = (spdx: string | null) =>
  call<string | null>("workspace_project_licence_header_set", { spdx });
export const missionPlan = (id: string) => call<RunPlan>("mission_plan", { id });
export const missionEvents = (id: string, fromStart: boolean) => call<EventPage>("mission_events", { id, fromStart });
export const missionControl = (id: string, action: "pause" | "resume" | "stop") => call<void>("mission_control", { id, action });
export const approvalsList = (runId: string) => call<ApprovalView[]>("approvals_list", { runId });
export const approvalDecide = (runId: string, approvalId: string, decision: "approve" | "reject", argumentsSha256: string) =>
  call<void>("approval_decide", { runId, approvalId, decision, argumentsSha256 });
export const proposalsList = () => call<ProposalView[]>("proposals_list");
export const proposalAct = (id: string, action: "accept" | "dismiss" | "snooze") => call<void>("proposal_act", { id, action });

// ---- Phase I5: source control (src-tauri/src/scm.rs, docs/features/source-control.md)

/** One changed file: git's status letters for the staged (`index`) and unstaged (`work`) side; "." = none. */
export interface ScmFile { rel: string; index: string; work: string; conflict: boolean; untracked: boolean; actionable: boolean }
export interface ScmStatus { branch: string; initial: boolean; ahead: number; behind: number; files: ScmFile[]; truncated: boolean }
/** `available` is false (with a fixed `reason`) when the folder is not a repository, git is missing or refused. */
export interface ScmState { available: boolean; reason: string; status: ScmStatus | null }
export interface ScmDiff { rel: string; before: string; after: string; deleted: boolean }
export interface ScmCommit { id: string; subject: string; author: string; time: number }

export const scmStatus = () => call<ScmState>("scm_status");
export const scmDiff = (rel: string) => call<ScmDiff>("scm_diff", { rel });
/** Stages one file, or every change with null. */
export const scmStage = (rel: string | null) => call<void>("scm_stage", { rel });
export const scmUnstage = (rel: string | null) => call<void>("scm_unstage", { rel });
/** A line that looks like a secret; `redacted_preview` is masked. */
export interface SecretFinding { path: string; line: number; kinds: string[]; redacted_preview: string }
/** `id` is null when likely secrets stopped the commit. */
export interface CommitResult { id: string | null; found: SecretFinding[]; truncated: boolean }
/** Commits what is staged (hooks off). `allowFound`: only after the person saw the findings and pressed "Commit anyway". */
export const scmCommit = (message: string, allowFound: boolean) => call<CommitResult>("scm_commit", { message, allowFound });
export interface ScmMended { rel: string; done: boolean; note: string }
export const scmMendLogs = () => call<ScmMended[]>("scm_mend_logs");
export const scmLog = () => call<ScmCommit[]>("scm_log");

// ---- Rewind and fork (SHP-9): src-tauri/src/rewind.rs, docs/features/rewind-and-fork.md

/** Whether a rewind can also put the files back, and in plain words why not. */
export interface RewindFiles { available: boolean; reason: string; label: string; created_ms: number }
/** What a rewind to one prompt would do. `confirm_words` is what the person types to put the files back. */
export interface RewindPreview { index: number; removed: number; prompt: string; files: RewindFiles; confirm_words: string }
/** What a rewind did: the cut chat, the removed prompt, and (when files were put back) the restore's report. */
export interface Rewound { chat: Chat; prompt: string; removed: number; restored: Restored | null }
/** A drafted fork excerpt: text only, capped at `max_bytes`; `header` is the fixed text put in front of it. */
export interface ForkExcerpt { text: string; left_out: number; max_bytes: number; header: string }
/** What a fork made: the worktree, and the chat saved in its history (null when that chat could not be saved). */
export interface Forked { worktree: AgentWorktree; chat_id: string | null }
/** The id of the checkpoint taken when the newest Agent turn started, or null when none was taken. */
export const chatTurnCheckpoint = () => call<string | null>("chat_turn_checkpoint");
export const chatRewindPreview = (chatId: string, index: number) => call<RewindPreview>("chat_rewind_preview", { chatId, index });
/** Cuts the chat to before the prompt at `index`; with `restoreFiles` the typed `confirm` words are checked in the core. */
export const chatRewind = (chatId: string, index: number, restoreFiles: boolean, confirm: string) =>
  call<Rewound>("chat_rewind", { chatId, index, restoreFiles, confirm });
/** Puts the messages of the newest rewind back, if the chat did not change since. */
export const chatRewindUndo = (chatId: string) => call<Chat>("chat_rewind_undo", { chatId });
export const chatForkPreview = (chatId: string, index: number) => call<ForkExcerpt>("chat_fork_preview", { chatId, index });
/** Makes a worktree for `agent` and a chat there that starts with the reviewed `excerpt`. Nothing is run or sent. */
export const chatFork = (chatId: string, index: number, agent: string, excerpt: string) =>
  call<Forked>("chat_fork", { chatId, index, agent, excerpt });

// ---- Turn checkpoints (SHP-2): src-tauri/src/checkpoints.rs, docs/features/turn-checkpoints.md

/** One checkpoint of the whole working tree, kept as a hidden Git ref. */
export interface Checkpoint { id: string; commit: string; head: string; branch: string; label: string; created_ms: number; skipped: Names; included: Names; skip_recorded: boolean; by?: "ide" | "nexus" }
/** A capped list of file names (untrusted text) and how many there really are. */
export interface Names { names: string[]; total: number }
/** What a restore did: the checkpoint of the state before it, and the files it left as they are. */
export interface Restored { saved: Checkpoint; kept: Names }
/** The current branch's checkpoints, newest first. */
export const checkpointList = () => call<Checkpoint[]>("checkpoint_list");
/** Untracked files that are likely secrets; a checkpoint leaves them out unless they are named. */
export const checkpointSecrets = () => call<Names>("checkpoint_secrets");
/** Takes a checkpoint of tracked and untracked, not-ignored files. `include`: likely secrets the person chose. */
export const checkpointCreate = (label: string, include: string[]) => call<Checkpoint>("checkpoint_create", { label, include });
/** Diff text from checkpoint a to b, or to the working tree when b is null. */
export const checkpointDiff = (a: string, b: string | null) => call<string>("checkpoint_diff", { a, b });
/** Restores a checkpoint; the current state is saved as a checkpoint first. */
export const checkpointRestore = (id: string) => call<Restored>("checkpoint_restore", { id });
/** Whether the open folder gets automatic checkpoints around agent turns (default off). */
export const checkpointAutoGet = () => call<boolean>("checkpoint_auto_get");
/** The person's switch for automatic checkpoints in the open folder; returns the new setting. */
export const checkpointAutoSet = (on: boolean) => call<boolean>("checkpoint_auto_set", { on });

// ---- Agent worktrees (SHP-3): src-tauri/src/worktrees.rs, docs/features/agent-worktrees.md

/** One worktree the app made for an agent. `missing`: its folder is gone; `damaged`: it is something else now. */
export interface AgentWorktree { id: string; agent: string; branch: string; created_ms: number; state: "ready" | "missing" | "damaged" | "leftover"; current: boolean }
/** What removing a worktree would lose (names and commit texts are untrusted: render as text). Lists are cut, totals are not. */
export interface WorktreeReport {
  id: string; branch: string; changed: string[]; changed_total: number; ignored: string[]; ignored_total: number;
  commits: ScmCommit[]; commits_total: number; loose_total: number; token: string;
}
export const agentWorktreesList = () => call<AgentWorktree[]>("agent_worktrees_list");
/** Makes a worktree on a new branch (`agent/<agent>` when branch is null). */
export const agentWorktreeCreate = (agent: string, branch: string | null) => call<AgentWorktree>("agent_worktree_create", { agent, branch });
/** Opens a worktree (null: the main folder) as the current folder. */
export const agentWorktreeOpen = (id: string | null) => call<WorkspaceInfo>("agent_worktree_open", { id });
export const agentWorktreeReport = (id: string) => call<WorktreeReport>("agent_worktree_report", { id });
/** Removes a worktree. The person's command only: call it from the second click, with the token of the report shown.
 * Resolves to whether the branch was deleted too. */
export const agentWorktreeRemove = (id: string, token: string, deleteBranch: boolean) => call<boolean>("agent_worktree_remove", { id, token, deleteBranch });

// ---- Overlap reports (SHP-4): src-tauri/src/overlap.rs, docs/features/overlap-reports.md
// Holder ids, folder names, paths and symbols are written by other agents (untrusted): render them as text only (CWE-79).

/** One announced plan ("" is the whole folder). */
export interface Plan { holder: string; tree: string; tree_name: string; path: string; symbol: string | null; announced_ms: number }
/** `mine`: this window's person (`person`) or chat agent; `clash`: how another's plan overlaps one of this window's. */
export interface PlanView extends Plan { mine: boolean; person: boolean; here: boolean; clash: "path" | "symbol" | null }
/** Another's plan that overlaps the staged file `path`. */
export interface OverlapHit { path: string; kind: "path" | "symbol"; other: Plan }
export const overlapList = () => call<PlanView[]>("overlap_list");
export const overlapAnnounce = (path: string, symbol: string | null) => call<void>("overlap_announce", { path, symbol });
export const overlapWithdraw = (path: string, symbol: string | null) => call<void>("overlap_withdraw", { path, symbol });
/** Drops every plan of one announcer: call it from the second click. */
export const overlapClear = (holder: string, tree: string) => call<void>("overlap_clear", { holder, tree });
export const overlapStaged = () => call<OverlapHit[]>("overlap_staged");

// ---- Agent path locks (SHP-1): src-tauri/src/locks.rs, docs/features/agent-path-locks.md
// Holder ids, paths and reasons are written by agents (untrusted): render them as text only (CWE-79).

/** One agent's lease on a path of the open folder ("" is the whole folder). */
export interface LockLease { holder: string; path: string; turn_scoped: boolean; reason: string; granted_ms: number; renewed_ms: number }
/** An agent waiting for paths held by others, in queue order. */
export interface LockWaiter { holder: string; paths: string[]; reason: string; since_ms: number }
/** The open folder's lock table; ages are computed against the shell's `now_ms`. */
export interface LocksView { leases: LockLease[]; waiters: LockWaiter[]; idle_ttl_ms: number; now_ms: number }

export const agentLocksList = () => call<LocksView>("agent_locks_list");
/** Breaks every lease conflicting with these paths. The person's command only: call it from the two-click button. */
export const agentLockForceUnlock = (paths: string[]) => call<LocksView>("agent_lock_force_unlock", { paths });

// ---- Repository notes (SHP-5): src-tauri/src/memory.rs, docs/features/repository-memory.md
// Notes of the open folder's repository, shared by all its worktrees. Note text is untrusted (the person, a model or
// another program wrote it): render it as text only.

export interface MemoryNote { name: string; title: string; bytes: number; version: string; index: boolean }
export interface MemoryNoteText { name: string; text: string; version: string }
export interface MemoryHit { name: string; title: string; snippet: string; score: number }
/** A note the assistant proposed; saved only when the person accepts it. */
export interface MemoryProposal { id: string; name: string; text: string; replaces: boolean }
/** `assistant`: the chat assistant gets the notes (off by default). The two budgets are counted apart. */
export interface MemorySettings { assistant: boolean; index_chars: number; recall_chars: number }
export interface MemoryView { notes: MemoryNote[]; proposals: MemoryProposal[]; settings: MemorySettings; max_notes: number; max_note_bytes: number; max_budget: number }
/** What one turn would send: the labelled block and how much of each budget it used. */
export interface MemoryTurnNotes { text: string; index_chars: number; index_cut: boolean; recalled: { name: string; chars: number; cut: boolean }[]; recall_chars: number; masked: number }
export const memoryList = () => call<MemoryView>("memory_list");
export const memoryRead = (name: string) => call<MemoryNoteText>("memory_read", { name });
/** `baseVersion` is the version that was loaded; null makes a new note. */
export const memorySave = (name: string, text: string, baseVersion: string | null) => call<MemoryNote>("memory_save", { name, text, baseVersion });
export const memoryDelete = (name: string, baseVersion: string) => call<void>("memory_delete", { name, baseVersion });
export const memorySearch = (query: string) => call<MemoryHit[]>("memory_search", { query });
export const memorySettingsSet = (s: MemorySettings) => call<MemorySettings>("memory_settings_set", { assistant: s.assistant, indexChars: s.index_chars, recallChars: s.recall_chars });
export const memoryPreview = (query: string) => call<MemoryTurnNotes | null>("memory_preview", { query });
export const memoryAccept = (id: string) => call<MemoryNote>("memory_accept", { id });
export const memoryReject = (id: string) => call<void>("memory_reject", { id });

// ---- Review notes (SHP-6): src-tauri/src/review.rs, docs/features/review-notes.md

export type NoteSide = "added" | "removed" | "unchanged" | "file";
/** One numbered note; text and quote are untrusted text (render as text only). */
export interface ReviewNote { n: number; path: string; line: number | null; side: NoteSide; quote: string; text: string; sent: boolean; dirty: boolean }
export interface ReviewView { notes: ReviewNote[]; send_label: string; pending: number[] }
/** now: put the prompt in the chat box; when_idle: held until the answer finishes; copy_only: offer Copy only. */
export type NoteDelivery = "now" | "when_idle" | "copy_only";
export interface ReviewSend { prompt: string; delivery: NoteDelivery; review: ReviewView }

export const reviewNotesList = () => call<ReviewView>("review_notes_list");
export const reviewNoteAdd = (path: string, line: number | null, side: NoteSide, quote: string, text: string) =>
  call<ReviewView>("review_note_add", { path, line, side, quote, text });
export const reviewNoteEdit = (n: number, text: string) => call<ReviewView>("review_note_edit", { n, text });
export const reviewNoteRemove = (n: number) => call<ReviewView>("review_note_remove", { n });
export const reviewNotesClearSent = () => call<ReviewView>("review_notes_clear_sent");
export const reviewNotesSend = () => call<ReviewSend>("review_notes_send");
export const reviewNotesDelivered = () => call<ReviewView>("review_notes_delivered");
export const reviewNotesWithdraw = () => call<ReviewView>("review_notes_withdraw");

/** Window event that puts a draft in the Agent chat's message box (the person still presses Send). */
export const CHAT_DRAFT_EVENT = "ide-chat-draft";
/** Puts `text` in the Agent chat's message box; nothing is sent. */
export const putChatDraft = (text: string) => window.dispatchEvent(new CustomEvent<string>(CHAT_DRAFT_EVENT, { detail: text }));

// ---- Task budget (SHP-14): src-tauri/src/budget.rs, docs/features/task-budgets.md

export interface BudgetLimits { turns: number | null; tokens: number | null; seconds: number | null }
export interface BudgetView {
  set: boolean; limits: BudgetLimits; spent: { turns: number; tokens: number; seconds: number }; left: BudgetLimits;
  paused: boolean; paused_by: "turns" | "tokens" | "seconds" | null;
}
export const budgetGet = () => call<BudgetView>("budget_get");
/** Starts a new budget (all null clears it). Person only. */
export const budgetSet = (l: BudgetLimits) => call<BudgetView>("budget_set", { ...l });
/** Adds to the limits. Person only; does not resume by itself. */
export const budgetExtend = (l: BudgetLimits) => call<BudgetView>("budget_extend", { ...l });
export const budgetResume = () => call<BudgetView>("budget_resume");
export const budgetPause = () => call<BudgetView>("budget_pause");

// ---- Agent commits: git_commit mode "local" (src-tauri/src/agent_commits.rs, docs/features/agent-commits.md)

/** An agent's checkpoint that waits for the person's commit in the open folder. */
export interface AgentCheckpoint { id: string; version: number; subject: string; message: string; created_at: number; local: string }
/** The checked diff (plain text, shown read-only), its SHA-256 and the files it changes. `truncated`: too large to be looked through for secrets completely. */
export interface AgentCommitDiff { diff: string; files: string[]; found?: SecretFinding[]; truncated: boolean; sha256: string }

export const agentCommitsPending = () => call<AgentCheckpoint[]>("agent_commits_pending");
export const agentCommitDiff = (cid: string) => call<AgentCommitDiff>("agent_commit_diff", { cid });
/**
 * Applies and commits it with the person's own git identity; resolves to the new commit id. Only from the Commit button.
 * `message` and `sha256` are what was on the screen; the core refuses a commit that is another one by now.
 * `allowFound`: only after the person saw the warning and pressed "Commit anyway".
 */
export const agentCommitApply = (cid: string, message: string, sha256: string, allowFound: boolean) => call<string>("agent_commit_apply", { cid, message, sha256, allowFound });
export const agentCommitReject = (cid: string) => call<void>("agent_commit_reject", { cid });

// ---- Phase I6a: extensions from Open VSX (src-tauri/src/ext.rs, docs/features/extensions.md)

/** One Open VSX search result. Plain text only: render as text, never HTML. */
export interface ExtSummary { namespace: string; name: string; version: string; display_name: string; description: string; downloads: number }
/** An installed extension. `kind` is what it needs to run: "declarative", "web" (worker host) or "node" (I6c Node host).
 * `network`: the person allowed this web extension to reach public https sites (phase I6b). */
export interface ExtInstalled {
  id: string; namespace: string; name: string; version: string; display_name: string; description: string;
  kind: "declarative" | "web" | "node"; enabled: boolean; installed_at: number; sha256: string; verified_publisher: boolean; folder: string;
  network?: boolean;
  /** HX-8: installed from a local .vsix file; no registry hash or signature was checked. */
  local?: boolean;
}

export const extSearch = (query: string, offset = 0) => call<ExtSummary[]>("ext_search", { query, offset });
/** Downloads, verifies (SHA-256 and Open VSX signature) and installs; only call on the person's click. */
export const extInstall = (namespace: string, name: string, version = "latest") => call<ExtInstalled>("ext_install", { namespace, name, version });
export const extList = () => call<ExtInstalled[]>("ext_list");
export const extSetEnabled = (id: string, enabled: boolean) => call<ExtInstalled>("ext_set_enabled", { id, enabled });
export const extUninstall = (id: string) => call<void>("ext_uninstall", { id });
export const extManifest = (id: string) => call<Record<string, unknown>>("ext_manifest", { id });
/** One file of an enabled extension, as bytes. */
export const extFile = (id: string, path: string) => call<ArrayBuffer>("ext_file", { id, path });
/** Allows or stops internet for a web extension; only call on the person's click (phase I6b). */
export const extSetNetwork = (id: string, allowed: boolean) => call<ExtInstalled>("ext_set_network", { id, allowed });
/** A web extension's https request, body as base64; the core checks it (public https only) and makes it. */
export interface ExtNetCall { method: string; url: string; headers: [string, string][]; body_b64: string }
export interface ExtNetAnswer { status: number; status_text: string; headers: [string, string][]; url: string; body_b64: string }
export const extFetch = (id: string, request: ExtNetCall) => call<ExtNetAnswer>("ext_fetch", { id, request });

/** Phase I6c: the Node extension host for the open folder (node_host_status). */
export interface NodeHostStatus {
  /** A server is pinned for this OS and CPU; otherwise Node extensions can't run on this computer yet. */
  pinned: boolean;
  /** The pinned server is already downloaded. */
  installed: boolean;
  /** The open folder is trusted for Node extensions (false with no folder open). */
  trusted: boolean;
  /** The port on 127.0.0.1 while the server runs. */
  port: number | null;
  /** The VS Code version the pinned server is built from ("" when nothing is pinned); see lib/vscodeVersion.ts. */
  vscode: string;
  /** Phase I6d: the optional Electron compatibility host (off by default). */
  electron: NodeHostElectron;
}
/** Phase I6d: the Electron compatibility host's state (node_host_status). */
export interface NodeHostElectron {
  /** Electron is pinned for this computer. */
  available: boolean;
  /** The pinned Electron is downloaded. */
  installed: boolean;
  /** The person turned compatibility on. */
  enabled: boolean;
  /** The running host uses Electron. */
  running: boolean;
  /** The pinned Electron version. */
  version: string;
  /** Enabled Node extensions with native modules built for one runtime (shown as text only). */
  needed_by: string[];
}
/** Where the editor connects to the running server. SECURITY: the token stays in memory only (CWE-522). */
export interface NodeHostConnection {
  port: number;
  token: string;
  folder: string;
  /** The server's VS Code commit; the editor announces it so the server accepts the connection. */
  commit: string;
  /** The VS Code version the server is built from; the editor connects only when its own matches. */
  vscode: string;
}
export const nodeHostStatus = () => call<NodeHostStatus>("node_host_status");
/** Trusts or stops trusting the open folder. Only from the person's click. */
export const nodeHostTrust = (trusted: boolean) => call<null>("node_host_trust", { trusted });
/** Starts (or reuses) the server; `allowDownload` only after the person agreed to the download. */
export const nodeHostStart = (allowDownload: boolean) => call<NodeHostConnection>("node_host_start", { allowDownload });
export const nodeHostStop = () => call<null>("node_host_stop");
/** Phase I6d: turns the Electron compatibility host on or off (stops a running host). Only from the person's click. */
export const nodeHostElectron = (enabled: boolean) => call<null>("node_host_electron", { enabled });

// ---- HX-3/HX-4/HX-6: Agent workspace board and extension detail (src-tauri/src/ade.rs, docs/features/ade-board.md)

export type AdeKind = "goal" | "plan" | "todo" | "note" | "spec";
export type AdeState = "queued" | "focus" | "review" | "done";
/** OMS-I4: the record of a spec-change card. `outcome` is empty while the card is open. */
export interface AdeSpec {
  proposal: string; delta: string; tasks: { text: string; done: boolean }[];
  decisions: { n: number; text: string; by: AdeAuthor; at: number }[];
  outcome: "" | "built" | "superseded"; superseded_by: string | null;
}
/** Who wrote a record. "imported": it came in a file, and that file does not say more. "" on checks made before ade/v2. */
export type AdeAuthor = "person" | "model" | "imported" | "";
/** FQK-42 (ade/v2): `origin` names the file a record came from; `held` keeps NEXUS's fields this board does not show. */
export interface AdeExchange { origin?: string; held?: { [field: string]: unknown } }
/** `files` (OMS-I3): structured files that must have no problems before the item can be done. */
export interface AdeItem extends AdeExchange { id: string; kind: AdeKind; state: AdeState; title: string; body: string; checks: string[]; files?: string[]; spec?: AdeSpec; by: AdeAuthor; at: number }
export interface AdeCheck extends AdeExchange { id: string; title: string; argv: string[]; workdir: string; approved: string; last: "" | "pass" | "fail"; last_digest: string }
export interface AdeNote extends AdeExchange { id: string; title: string; body: string; by: AdeAuthor; at: number }
export interface AdeBoard { schema: string; rev: number; instructions: string; items: AdeItem[]; checks: AdeCheck[]; notes: AdeNote[]; activity: { at: number; by: string; what: string }[]; credits?: AdeCredit[]; develop_project?: string }
export interface AdeCredit { id: string; what: string; source: string; licence: string; by: "person" | "model"; confirmed: boolean }
export interface AdeBlockResult { action: string; ok: boolean; message: string }

/** The open folder's board. */
export const adeGet = () => call<AdeBoard>("ade_get");
/** One action as the person. Only call from the person's own click in the Agent workspace view. */
export const adeAct = (action: string, payload: Record<string, unknown>) => call<unknown>("ade_act", { action, payload });
/** Applies the ```ade blocks of an assistant reply; always as the model (person-only actions are refused). */
export const adeApplyReply = (reply: string) => call<AdeBlockResult[]>("ade_apply_reply", { reply });

// ---- A2A-3: hand a board item to an allow-listed A2A 1.0 agent (src-tauri/src/a2a.rs, docs/features/a2a-dispatch.md)
// Opt-in: the shell refuses unless NEXUS_A2A_CLIENT=1 and NEXUS Offline Mode is off. Remote text is untrusted: render
// it as text only (CWE-79). Approve/reject only from the person's click on the question they can see.
export interface A2AAgent { name: string; card_url: string; key: string; token_env: string | null }
export interface A2AQuestion { approval_id: string; tool: string; access: string; arguments: string; arguments_sha256: string; expires_at: string }
export interface A2ATask { id: string; state: string; text: string; question: A2AQuestion | null; untrusted: true; agent: string; noted: boolean }
export const a2aStatus = () => call<{ enabled: boolean; switch: string }>("a2a_status");
export const a2aAgents = () => call<A2AAgent[]>("a2a_agents");
/** Fetches the card and checks its signature with `key` before saving. Only from the person's click. */
export const a2aAdd = (name: string, cardUrl: string, key: string, tokenEnv: string) =>
  call<{ agents: A2AAgent[]; card_name: string }>("a2a_add", { name, cardUrl, key, tokenEnv: tokenEnv || null });
export const a2aRemove = (name: string) => call<A2AAgent[]>("a2a_remove", { name });
/** A2A-4a: one member of a NEXUS hub's signed directory (name and address are untrusted text). */
export interface A2AMember { id: string; name: string; card_url: string; key: string }
/** Fetches the hub's signed member list; the shell verifies it with the hub's pinned key and the clock. */
export const a2aDirectory = (hub: string) => call<{ hub: string; members: A2AMember[]; untrusted: true }>("a2a_directory", { hub });
/** Adds one member under `name`; the shell re-reads the signed list and checks the member's card first. Person's click only. */
export const a2aAdopt = (hub: string, memberId: string, name: string, tokenEnv: string) =>
  call<{ agents: A2AAgent[]; card_name: string }>("a2a_adopt", { hub, memberId, name, tokenEnv: tokenEnv || null });
export const a2aDispatch = (agent: string, itemId: string) => call<A2ATask>("a2a_dispatch", { agent, itemId });
export const a2aTask = (agent: string, taskId: string) => call<A2ATask>("a2a_task", { agent, taskId });
export const a2aDecide = (agent: string, taskId: string, approvalId: string, argumentsSha256: string, approve: boolean) =>
  call<A2ATask>("a2a_decide", { agent, taskId, approvalId, argumentsSha256, approve });

/** Open VSX detail of one extension. Plain text: render as text; links open only on the person's click. */
export interface ExtDetail {
  namespace: string; name: string; version: string; display_name: string; description: string; publisher: string; verified: boolean;
  license: string; categories: string[]; tags: string[]; downloads: number; rating: number; review_count: number;
  repository: string; homepage: string; readme_url: string; changelog_url: string; dependencies: string[]; bundled: string[];
  engine: string; proposed_api: boolean;
}
export const extDetail = (namespace: string, name: string) => call<ExtDetail>("ext_detail", { namespace, name });

/** HX-3: the Agent workspace is opt-in (owner rule: unstable features off by default). Stored per app, not per folder. */
const ADE_KEY = "p2pide.agentWorkspace";
export const adeEnabled = () => { try { return localStorage.getItem(ADE_KEY) === "on"; } catch { return false; } };
export const setAdeEnabled = (on: boolean) => {
  try { if (on) localStorage.setItem(ADE_KEY, "on"); else localStorage.removeItem(ADE_KEY); } catch { /* private mode */ }
  window.dispatchEvent(new Event("ide-ade-changed"));
};
/** I8e: the board in NEXUS Develop's record shape for a Develop project id (`pj_` + 16 hex). Approvals never travel. */
export const adeExportDevelop = (projectId: string) => call<unknown>("ade_export_develop", { projectId });

// ---- OMS-I1 to I3: sheets, page previews and file checkers (src-tauri/src/sheets.rs, docs/features/sheets-and-checkers.md)
// Every text in these answers comes from files: show it as text only (CWE-79).
export interface SheetCell { text: string | null; kind: "input" | "calc" | "formula"; value: string | null; reads: string[] }
export interface SheetColumn { name: string; type: string | null; unit: string | null; formula: string | null; line: number | null; reads: string[] }
export interface SheetView { name: string; columns: SheetColumn[]; rows: { line: number; cells: SheetCell[] }[] }
export interface SheetBook {
  format: string;
  consts: { name: string; line: number; formula: string; value: string | null; reads: string[] }[];
  sheets: SheetView[];
  diagnostics: { line: number; col: number; message: string; help: string | null }[];
}
export type SheetEdit =
  | { op: "setCell"; sheet: string; row: number; column: string; text: string }
  | { op: "addRow" | "removeRow"; sheet: string; row: number };
export interface PagePreview { text: string | null; problems: (FileProblem & { file: string })[] }
/** The sheets of a text, calculated. Nothing is read from or written to disk. */
export const sheetBook = (text: string) => call<SheetBook>("sheet_book", { text });
/** The text with one grid edit. */
export const sheetEdit = (text: string, edit: SheetEdit) => call<string>("sheet_edit", { text, edit });
/** A Markdown page with its `{{ }}` places filled; `open` holds texts of open sheets by path. */
export const pagePreview = (rel: string, text: string, open: Record<string, string>) => call<PagePreview>("page_preview", { rel, text, open });
/** What the file's checker says; null when no checker covers it. */
export const fileCheck = (rel: string, text: string) => call<FileProblem[] | null>("file_check", { rel, text });
/** Problems of saved files, by path. */
export const filesCheck = (rels: string[]) => call<Record<string, FileProblem[] | null>>("files_check", { rels });

// ---- FQK-6/8/42: hand-off folders (src-tauri/src/exchange.rs, docs/features/project-handoff.md). All imported text is
// untrusted: render it as text only (CWE-79). Only call these from the person's click.
export interface Handoff { files: { path: string; text: string }[]; redactions: { [rule: string]: number } }
export interface AdeShown { id: string; what: "item" | "check" | "note"; title: string; text: string; held: string[] }
export interface AdeConflict { id: string; what: AdeShown["what"]; title: string; fields: { field: string; mine: string; theirs: string }[] }
export interface AdeImportReport {
  project: string; added: AdeShown[]; conflicts: AdeConflict[]; deletions: AdeShown[];
  same: number; took_theirs: number; kept_mine: number; deleted: number; stay_deleted: number; newer_here: number; to_review: number; approvals_cleared: number;
  /** Titles of the records in which something that looks like a password or key was masked. */
  masked: string[];
}
export interface AdeImportView { report: AdeImportReport; origin: string; not_imported: number }
/** The person's picks by record id. A record that is not named stays as it is. */
export interface AdeChoices { theirs: string[]; mine: string[]; delete: string[] }
/** The exact files of a hand-off for `projectId`, already masked. Writes nothing. */
export const adeHandoffPreview = (projectId: string) => call<Handoff>("ade_handoff_preview", { projectId });
/** Writes the files that were shown last into a folder the person picks; null when they close the picker. */
export const adeHandoffWrite = (name: string) => call<string | null>("ade_handoff_write", { name });
/** Opens a hand-off folder or an export file and says what an import would do; null when the picker is closed. */
export const adeImportOpen = (folder: boolean) => call<AdeImportView | null>("ade_import_open", { folder });
/** Imports what was shown last, all or nothing. */
export const adeImportApply = (choices: AdeChoices) => call<AdeImportView>("ade_import_apply", { choices });
/** HX-10: runs an approved check on `runner` and records pass or fail. Only call on the person's click. */
export const adeCheckRun = (id: string, runner: string, image: string) => call<RunResult>("ade_check_run", { id, runner, image });
/** HX-7: Open VSX browse (text and/or category, sort, page offset in steps of 20). */
export const EXT_CATEGORIES = ["Programming Languages", "Snippets", "Linters", "Themes", "Debuggers", "Formatters", "Keymaps", "SCM Providers", "Other", "Extension Packs", "Language Packs", "Data Science", "Machine Learning", "Visualization", "Notebooks", "Education", "Testing", "AI"] as const;
export const extBrowse = (query: string, category: string, sort: string, offset = 0) => call<ExtSummary[]>("ext_browse", { query, category, sort, offset });
/** HX-7: offline search suggestions from the open folder's file types. */
export const extRecommend = () => call<string[]>("ext_recommend");
/** HX-8: opens the OS file dialog and installs the picked .vsix; `allowCode` is the person's "I trust this file". */
export const extInstallLocal = (allowCode: boolean) => call<ExtInstalled | null>("ext_install_local", { allowCode });

// ---- M7 Dev-Orchestrator, M9/M10 Routing pages, M8/M12 Codex sandbox (src-tauri/src/devorch.rs)
// All three are opt-in and OFF by default. The webview sends only settings values; the core re-checks every one.

/** Settings of the Dev-Orchestrator sidecar (core: dev_orch::Settings). The admin key is never here. */
export interface DevOrchSettings {
  enabled: boolean;
  program_path: string;
  program_sha256: string;
  port: number;
  node_port: number;
  /** Lowered caps by advert key; empty = the gateway's defaults. */
  slots: Record<string, number>;
}
export interface DevOrchView {
  settings: DevOrchSettings;
  running: boolean;
  /** True where the sidecar launch is built (Unix and Windows). */
  supported: boolean;
  /** [advert key, default and largest cap] */
  pools: [string, number][];
}
export interface SlotNode {
  peer_id: string; name_claimed: string; state: string; pool: string; tools: string[]; claimed_pool: string;
  claimed_params_b: number; measured_params_b: number; since: string; last_work: string; swarm: boolean;
}
export interface SlotRefusal { at: string; peer_id: string; reason: string }
export interface SlotBoard {
  caps: Record<string, number>; used: Record<string, number>; open: Record<string, number>;
  nodes: SlotNode[]; recent: SlotRefusal[]; blocked_keys: number;
}
export interface SandboxRow { peer_id: string; name_claimed: string; os: string; state: string }
export interface DevOrchBoard { board: SlotBoard; sandboxes: SandboxRow[] }
export interface SetupStep { title: string; argv: string[]; note: string }
/** Unsigned ADR-039 Dev-Orchestrator advert listing draft (never grants trust; signed adverts go through discovery). */
export interface PublicAdvertListing {
  public_host: string;
  role: "dev-orchestrator";
  offers_public: false;
  region?: string;
  contact?: string;
  open_slots: Record<string, number>;
  sandbox_os?: string[];
  operator_verified: boolean;
  tls_pin_sha256?: string | null;
}

export const devorchGet = () => call<DevOrchView>("devorch_get");
/** Saves the settings (only from the person's click); turning it off stops the sidecar. */
export const devorchSet = (settings: DevOrchSettings) => call<DevOrchView>("devorch_set", { settings });
export const devorchStart = () => call<DevOrchView>("devorch_start");
export const devorchStop = () => call<DevOrchView>("devorch_stop");
export const devorchBoard = () => call<DevOrchBoard>("devorch_board");
export const devorchPeerAction = (action: "release" | "unblock", peerId: string) => call<null>("devorch_peer_action", { action, peerId });
export const devorchSetupSteps = (publicHost: string, slots: Record<string, number>) => call<SetupStep[]>("devorch_setup_steps", { publicHost, slots });
export const devorchAdvertValidate = (listing: PublicAdvertListing) => call<PublicAdvertListing>("devorch_advert_validate", { listing });
export const devorchAdvertPreview = (publicHost: string, region: string, contact: string, tlsPinSha256: string | null = null) =>
  call<PublicAdvertListing>("devorch_advert_preview", { publicHost, region, contact, tlsPinSha256 });

/** Routing setup (core: routing_pages::Setup). Validated locally and again by the core's closed shape. */
export interface RoutingCombo {
  name: string; description?: string; models: string[]; tiers?: string[];
  max_requests_per_minute?: number; max_tokens_per_hour?: number; rtk?: boolean; rtk_max_tool_chars?: number;
}
export interface RoutingPool { combos: RoutingCombo[]; pass_fields?: string[]; inject_relay?: boolean; allow_restart?: boolean }
export interface RoutingRule {
  has_tools?: boolean;
  min_prompt_tokens?: number;
  max_prompt_tokens?: number;
  combo: string;
}
export interface RoutingPicker {
  mode?: "rules" | "nexus-first" | "decision" | "";
  default?: string;
  nexus_combo?: string;
  rules?: RoutingRule[];
}
export interface RoutingDecider {
  url?: string;
  models: string[];
  confidence?: number;
  timeout_ms?: number;
}
export interface RoutingSetup {
  version: number;
  picker: RoutingPicker;
  ollama: RoutingPool;
  nexus: RoutingPool;
  decider?: RoutingDecider;
}
export interface SavedRouting {
  setup: RoutingSetup; sha256: string; budgets: { combo: string; requests_last_minute: number; tokens_this_hour: number }[];
  decider_active: string | null; decider_reachable: boolean | null;
}
export interface RoutingCheck { valid: boolean; problem: string }
export interface DryModel { model: string; planned: number; eligible: number; first_node: string; first_tier: string; first_engine_pool: string }
export interface DryCombo { combo: string; pool: string; tiers: string[]; rtk_saved_chars: number; budget_ok: boolean; models: DryModel[] }
export interface DryRun { chain: DryCombo[]; why: string[]; trust: string }

export const routingPagesPresets = () => call<string[]>("routing_pages_presets");
export const routingPagesPreset = (name: string) => call<RoutingSetup>("routing_pages_preset", { name });
export const routingPagesGet = () => call<SavedRouting | null>("routing_pages_get");
export const routingPagesCheck = (setup: RoutingSetup) => call<RoutingCheck>("routing_pages_check", { setup });
export const routingPagesSave = (setup: RoutingSetup) => call<null>("routing_pages_save", { setup });
export const routingPagesDryRun = (model: string, prompt: string, hasTools: boolean, trust: string) =>
  call<DryRun>("routing_pages_dry_run", { model, prompt, hasTools, trust });

export interface CodexboxSettings { enabled: boolean; helper_path: string; helper_sha256: string }
export interface CodexboxView {
  settings: CodexboxSettings;
  availability: { available: boolean; backend: "codex-linux" | "seatbelt" | "none"; reason: string };
  linux_backends: string[];
  windows_backends: string[];
}
export const codexboxGet = () => call<CodexboxView>("codexbox_get");
export const codexboxSet = (settings: CodexboxSettings) => call<CodexboxView>("codexbox_set", { settings });
export const codexboxBackendsBody = (linux: string[], windows: string[]) =>
  call<Record<string, string>>("codexbox_backends_body", { linux, windows });

/* Community sharing hub (CSH-23, docs/features/community-panel.md). The core checks every value and the signature. */
export interface HubItem {
  cid: string; kind: string; name: string; version: string; title: string; summary: string; licence: string; bytes: number;
  categories: string[]; tags: string[]; publisher: string; pq: boolean; verified_publisher: boolean; mature: boolean;
  contains_scripts: boolean; providers: number;
}
export interface CommunitySearch { text: string; kind: string; category: string; verified_only: boolean; mature: boolean; offset: number }
export interface ManifestFile { path: string; bytes: number; sha256: string }
export interface VerifiedManifest {
  cid: string; kind: string; name: string; version: string; title: string; summary: string; licence: string; publisher: string;
  hybrid: boolean; pq_checked: boolean; contains_scripts: boolean; mature: boolean; pointer_only: boolean; files: ManifestFile[];
  readme: string | null;
}
export interface InstallPlan { opens_in: "workspace" | "nexus"; target: string | null; warnings: string[]; needs_script_ok: boolean }
export interface CommunityItem { manifest: VerifiedManifest; plan: InstallPlan }
export interface Installed { target: string; files: string[]; skipped_binary: string[] }
/** Searches the hub on the active gateway. */
export const communitySearch = (args: CommunitySearch) => call<HubItem[]>("community_search", { args });
/** Fetches and verifies one item's signed manifest (CID + signature checked in Rust). */
export const communityItem = (cid: string) => call<CommunityItem>("community_item", { cid });
/** What is known about how good an item is (CSH-33). One source per kind; `state` says which, or why there is none. */
export interface ItemScores {
  state: "benchmarks" | "replays" | "votes" | "no_file" | "bad_file" | "none";
  benchmarks: null | {
    name: string; universal: number | null; universal_network: number | null; imported_milli: number;
    types: { title: string; score: number; provisional: boolean; versus_base: number | null }[];
    base: OtherModel | null; nearest: OtherModel[]; created_at: string;
  };
  replays: null | { percent: number; ok: number; fail: number; reporters: number; warning: boolean };
  votes: { with: string | null; works: number; broken: number }[];
}
export interface OtherModel { name: string; universal: number | null }
/** Scores of one item; the core fetches and verifies the manifest again and reads the person's scores file or the gateway. */
export const communityScores = (cid: string) => call<ItemScores>("community_scores", { cid });
/** Who taught a model or adapter and who measured it again (DST-11). Every value comes from a signed record. */
export interface Lineage {
  state: "found" | "none" | "no_board" | "not_one_file";
  lessons: {
    signer: string; by_publisher: boolean; created_at: string;
    plan: null | { teacher: string; student: string; axis: string; gain_micro: number; items: number; network: boolean; generation: number };
    loss_before_micro: number; loss_after_micro: number;
    answers: null | { n: number; before: number; after: number; verdict: "better" | "worse" | "no_clear_difference" | "counts_only" };
    agree: number; disagree: number;
    effects: { signer: string; axis: string; change: "better" | "worse" | "no_clear_difference"; items: number; taught: boolean }[];
  }[];
}
/** Lineage of one item; the core fetches and verifies the manifest again and checks the records on the active gateway. */
export const communityLineage = (cid: string) => call<Lineage>("community_lineage", { cid });
/** Installs a text package into the open folder from a folder picked in the OS dialog; null when cancelled. */
export const communityInstall = (cid: string, scriptsOk: boolean) => call<Installed | null>("community_install", { cid, scriptsOk });

/* Publishing from the workspace (CSH-23). Packing, cleaning and signing are done by nexus-share; Rust checks the result. */
export interface PublishForm {
  sources: string[]; kind: string; name: string; version: string; title: string; summary: string; licence: string;
  categories: string[]; mature: boolean; pq: boolean;
}
export interface PublishedPackage { cid: string; kind: string; name: string; version: string; title: string; folder: string }
export interface PublishStatus {
  tool: { path: string; origin: "setting" | "path" } | null; problem: string | null; chosen: boolean;
  gateway: { id: string; name: string } | null; published: PublishedPackage[];
}
/** One redaction finding: rule, file and line; the text itself never leaves Rust. */
export interface PublishFinding { rule: string; path: string; line: number | null; count: number; state: "removed" | "check" | "blocked" }
export interface PublishReview {
  id: string; manifest: VerifiedManifest; findings: PublishFinding[]; removed: number; left_out: string[]; blocked: boolean; pq_checked: boolean;
}
export const publishStatus = () => call<PublishStatus>("community_publish_status");
/** Choose nexus-share in the OS dialog, or (clear) look on PATH again. */
export const publishTool = (clear: boolean) => call<PublishStatus>("community_publish_tool", { clear });
/** Pick a folder or files of the open folder in the OS dialog; relative paths, empty when cancelled. */
export const publishPick = (files: boolean) => call<string[]>("community_publish_pick", { files });
/** Makes a signed draft in the app's data folder and returns what was cleaned. Publishes nothing. */
export const publishReview = (form: PublishForm) => call<PublishReview>("community_publish_review", { form });
export const publishConfirm = (id: string) => call<PublishedPackage>("community_publish_confirm", { id });
export const publishDiscard = (id: string) => call<void>("community_publish_discard", { id });
/** Outward-facing: sends the signed manifest to the hub of the gateway shown on the button. */
export const publishList = (cid: string, gateway: string) => call<void>("community_publish_list", { cid, gateway });

/* Benchmark scores and minimum scores (NBS-51, docs/features/benchmark-scores.md). What the webview shows is a hint:
   the core checks every minimum again before anything is sent (CWE-602). */
export type BenchRole = "chat" | "agent" | "autopilot" | "improve";
/** A benchmark's own value (0.6 = 60 %), or a 0 to 1000 score for a model type. */
export type BenchFloor = { benchmark: string; min: number } | { type: string; min: number; view: "all" | "network" };
export interface BenchFile { path: string | null; state: "off" | "ok" | "error"; message: string; models: number; created_at: string | null }
/** Something a minimum can be set on; `unit` is `milli` for a type score, else the benchmark's own unit. */
export interface BenchMeasure { kind: "type" | "benchmark"; id: string; title: string; unit: string }
export interface BenchStatus {
  scores: BenchFile; hardware: BenchFile; hardware_class: string | null; classes: string[]; admitted_only: boolean;
  measures: BenchMeasure[]; floors: Partial<Record<BenchRole, BenchFloor[]>>;
}
export interface BenchModel {
  /** `off` = no scores file is chosen, `error` = it can't be used, `shared` = two entries have this name. */
  model: string; matched: "picked" | "name" | "shared" | "none" | "off" | "error"; entry: string | null; name: string | null;
  types: { signature: string; title: string; score: number; provisional: boolean }[];
  universal: number | null;
  /** Share of the evidence that was published elsewhere, thousandths. */
  imported_milli: number;
  /** Measured on this computer's class; empty when the active gateway runs its models elsewhere. */
  measured: { benchmark: string; title: string; shown: string; hosts: number; items: number; newest: string }[];
  /** Kind of work -> why this model may not do it. */
  refused: Partial<Record<BenchRole, string[]>>;
  /** Kind of work -> minimums only the gateway can check. */
  gateway: Partial<Record<BenchRole, string[]>>;
}
export interface BenchHit { entry: string; name: string; text_score: number | null; imported: boolean }
/** Sent on `window` after a benchmark setting changed, so open model lists read the scores again. */
export const BENCH_CHANGED_EVENT = "ide-bench-changed";
export const benchStatus = () => call<BenchStatus>("bench_status");
export const benchModels = (models: string[]) => call<BenchModel[]>("bench_models", { models });
/** Chooses a file in the OS dialog; null when the person cancelled. */
export const benchPickFile = (kind: "scores" | "hardware") => call<BenchStatus | null>("bench_pick_file", { kind });
export const benchClearFile = (kind: "scores" | "hardware") => call<BenchStatus>("bench_clear_file", { kind });
export const benchSetClass = (name: string) => call<BenchStatus>("bench_set_class", { class: name });
export const benchSetFloors = (role: BenchRole, floors: BenchFloor[]) => call<BenchStatus>("bench_set_floors", { role, floors });
/** Picks a model's entry by hand; null matches it by name again. */
export const benchSetPick = (model: string, entry: string | null) => call<BenchStatus>("bench_set_pick", { model, entry });
export const benchSearch = (text: string) => call<BenchHit[]>("bench_search", { text });
/** Forgets every benchmark setting, also when the saved ones are damaged. */
export const benchReset = () => call<BenchStatus>("bench_reset");

// ---- NXH-W7-02: Live WaitDAG, read-only Repo Wizard & DualLedger (src-tauri/src/wait_dag.rs)
// Manual-only (zero polling, CCR-5); owner scope stays in Rust (CWE-639); missing/cross-tenant returns "Not found".
export const waitDagListSessions = () => call<unknown>("wait_dag_list_sessions");
export const waitDagGetSnapshot = (sessionId: string) =>
  call<unknown>("wait_dag_get_snapshot", { sessionId });
export const waitDagWakeEvent = (sessionId: string, event: string) =>
  call<unknown>("wait_dag_wake_event", { sessionId, event });
export const waitDagSelectNext = (sessionId: string) =>
  call<unknown>("wait_dag_select_next", { sessionId });
export const waitDagDecideApproval = (
  sessionId: string,
  nonce: string,
  actionSha256: string,
  decision: "approve" | "reject",
) => call<unknown>("wait_dag_decide_approval", { sessionId, nonce, actionSha256, decision });
export const waitDagExportSession = (sessionId: string) =>
  call<string>("wait_dag_export_session", { sessionId });
export const waitDagExportCheckpointFile = (sessionId: string) =>
  call<boolean>("wait_dag_export_checkpoint_file", { sessionId });
export const waitDagRestoreCheckpointFile = () =>
  call<unknown>("wait_dag_restore_checkpoint_file");
export const waitDagImportFromRuntime = (sessionId: string) =>
  call<unknown>("wait_dag_import_from_runtime", { sessionId });
export const waitDagRepoWizard = () => call<unknown>("wait_dag_repo_wizard");

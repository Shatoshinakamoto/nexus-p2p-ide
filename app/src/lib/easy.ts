/**
 * lib/easy.ts -- choices, views and goals behind the easy-to-use parts of the window (UIX-31, no React in here).
 *
 * Purpose: what the fields of components/pickers.tsx offer, which views the activity bar lists, what people come to do,
 * and the search over views and goals (components/QuickGo.tsx, StartPage.tsx).
 * Inputs: text a person typed; names from the open folder, a gateway or a node. Output: plain data that React renders as text.
 * Security: lists are cut to MAX_CHOICES (CWE-400); matching is plain text, never a pattern (CWE-1333); a stored setting is
 * read against an allow-list (CWE-20). A choice only fills a field in; every value is checked again in the Rust core.
 * Origin: the list functions come from P2P-AI-Desktop/app/src/easy.ts (nexus-p2p-network, same owner, Apache-2.0).
 * Dependencies: none.
 */

/** One suggestion of a field: the text it fills in, and what the list says about it. */
export interface Choice { value: string; label?: string; note?: string }
/** Most entries a list keeps, whatever a gateway or a folder holds (CWE-400). */
export const MAX_CHOICES = 300;

/** Plain numbers as choices, with an optional label for each. */
export const numbers = (...n: (number | [number, string])[]): Choice[] =>
  n.map((x) => (Array.isArray(x) ? { value: String(x[0]), label: x[1] } : { value: String(x) }));
/** Plain words as choices, with an optional note for each. */
export const words = (...w: (string | [string, string])[]): Choice[] =>
  w.map((x) => (Array.isArray(x) ? { value: x[0], note: x[1] } : { value: x }));

/** Choices that contain the typed text; everything when nothing is typed. Each value is kept once. */
export function filterChoices(list: readonly Choice[], typed: string): Choice[] {
  const q = typed.trim().toLowerCase();
  const seen = new Set<string>();
  const out: Choice[] = [];
  for (const c of list) {
    if (out.length >= MAX_CHOICES) break;
    if (seen.has(c.value) || (q && !`${c.value} ${c.label ?? ""} ${c.note ?? ""}`.toLowerCase().includes(q))) continue;
    seen.add(c.value);
    out.push(c);
  }
  return out;
}

/** The part of a comma-separated field being typed (after the last comma). */
export function lastItem(text: string): string { return text.slice(text.lastIndexOf(",") + 1).trim(); }

/** Puts a picked value into a comma-separated field: finished entries stay, the one being typed is replaced. */
export function pickInto(text: string, picked: string, typing: boolean): string {
  const items = text.split(",").map((s) => s.trim()).filter(Boolean);
  if (typing && lastItem(text) !== "") items.pop();
  if (picked && !items.includes(picked)) items.push(picked);
  return items.join(", ");
}

/** One step up or down from what the field holds, inside its limits. A blank or unreadable field starts at the lowest value. */
export function stepNumber(text: string, dir: 1 | -1, o: { min?: number; max?: number; step?: number }): string {
  const step = o.step && o.step > 0 ? o.step : 1;
  const now = Number(text);
  let n = text.trim() === "" || !Number.isFinite(now) ? (o.min ?? 0) : now + dir * step;
  if (o.min !== undefined) n = Math.max(o.min, n);
  if (o.max !== undefined) n = Math.min(o.max, n);
  return String(n);
}

/**
 * A number field's text as a number inside its limits, or null while it is not one yet (so a field can be emptied and typed
 * anew without jumping to a value nobody chose).
 */
export function wholeIn(text: string, min: number, max: number): number | null {
  if (!/^[0-9]{1,9}$/.test(text)) return null;
  const n = Number(text);
  return n >= min && n <= max ? n : null;
}

/** The folder whose entries a half-typed path needs: "src/li" gives "src", "src/" gives "src", "li" gives "" (the root). */
export function folderOf(path: string): string {
  const i = path.lastIndexOf("/");
  return i < 0 ? "" : path.slice(0, i);
}

// ------------------------------------------------------------------ choices of single fields

/** Commands people check a project with. Each is a program and its arguments; there is no shell. */
export const CHECK_COMMANDS = words(
  ["python3 -m pytest -q", "Python tests"], ["ruff check .", "Python style"], ["mypy .", "Python types"],
  ["cargo test", "Rust tests"], ["cargo clippy --all-targets -- -D warnings", "Rust lint"], ["cargo fmt -- --check", "Rust format"],
  ["go test ./...", "Go tests"], ["go vet ./...", "Go checks"],
  ["npm test", "JavaScript tests"], ["npm run build", "JavaScript build"], ["npx tsc --noEmit", "TypeScript types"],
  ["make test", "Makefile target"],
);
export const CHECK_TITLES = words("Unit tests", "Lint", "Types", "Build", "Format");
export const CHECK_IDS = words("tests", "lint", "types", "build", "format");
/** SPDX ids seen most often. "NOASSERTION" is SPDX's word for "the source does not say". */
export const LICENCES = words(
  "MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "MPL-2.0", ["CC-BY-4.0", "texts, pictures, data"], ["CC0-1.0", "public domain"],
  ["LGPL-3.0-only", "copyleft for the library"], ["GPL-3.0-only", "copyleft"], ["AGPL-3.0-only", "copyleft, also over a network"], ["NOASSERTION", "the source does not say"],
);
export const AGENT_NAMES = words(["builder", "writes code"], ["tester", "writes and runs tests"], ["docs", "writes documentation"], ["reviewer", "reads and comments"], ["fixer", "one bug"]);
export const RUN_SECONDS = numbers([60, "1 minute"], [120, "2 minutes"], [300, "5 minutes, the most"]);
export const TURNS = numbers([5, "5, a small change"], [20, "20, a feature"], [50, "50, a long task"]);
export const TOKENS = numbers([50_000, "50 thousand"], [200_000, "200 thousand"], [1_000_000, "1 million"]);
export const SECONDS = numbers([600, "10 minutes"], [1800, "30 minutes"], [7200, "2 hours"]);
export const NOTE_CHARS = numbers([0, "0, none"], [1000, "1,000, short"], [2000, "2,000"], [4000, "4,000"], [8000, "8,000, long"]);
export const NOTE_NAMES = words(["build-steps.md", "how to build and test"], ["decisions.md", "what was decided and why"], ["conventions.md", "style and naming"], ["pitfalls.md", "what went wrong before"]);
export const HUB_CATEGORIES = words("skills/code-review", "skills/testing", "skills/writing", "skills/research", "skills/data");
export const VERSIONS = words(["0.1.0", "a first version"], ["1.0.0", "ready for others"]);

// ------------------------------------------------------------------ views, goals and search

export type ViewId = "explorer" | "search" | "scm" | "run" | "chat" | "missions" | "network" | "extensions" | "ade" | "devorch" | "routing" | "codexbox" | "community" | "waitdag";
/** The views that are off until a person turns them on. They leave the bar, never the search. */
export const OPT_IN: readonly ViewId[] = ["ade", "devorch", "routing", "codexbox"];
export type BarLevel = "simple" | "all";
export const BAR_KEY = "p2p-ide.bar";

/** Reads the stored choice. Security: allow-list only (CWE-20); anything else is the short bar. */
export function readBar(raw: string | null): BarLevel { return raw === "all" ? "all" : "simple"; }

/**
 * Whether the activity bar lists a view.
 * @param current the open view: always listed, so a view opened from the search has a marked entry
 * @param used opt-in views that are turned on: a person who uses one keeps its entry
 */
export function inBar(id: ViewId, level: BarLevel, current: ViewId, used: readonly ViewId[] = []): boolean {
  return level === "all" || id === current || !OPT_IN.includes(id) || used.includes(id);
}

export interface Goal { title: string; text: string; view: ViewId; /** Works without an open folder. */ anywhere?: boolean }
/** What people come to do, in their words, and the view that does it. The first ones are on the start page. */
export const GOALS: readonly Goal[] = [
  { title: "Connect to an AI", text: "Add the gateway on this computer, NEXUS Engine, or a public one.", view: "network", anywhere: true },
  { title: "Ask about the code, or have it changed", text: "Every change is shown to you before it is written.", view: "chat" },
  { title: "Check that the project works", text: "Run the tests in a sandbox. Your files stay as they are.", view: "run" },
  { title: "Hand over a whole task", text: "Autopilot works until your checks pass. Auto Improve suggests what to do next.", view: "missions" },
  { title: "Save my work as a commit", text: "See what changed, pick files, write a message.", view: "scm" },
  { title: "Add a language or a theme", text: "Extensions from Open VSX.", view: "extensions", anywhere: true },
  { title: "Get skills that others share", text: "Signed packages, checked before they are installed.", view: "community", anywhere: true },
  { title: "Let several agents work side by side", text: "Goals, checks and notes that you and the agents share, and a copy of the project for each.", view: "ade" },
  { title: "Pick the engine and order of tiers for a gateway", text: "Routing on the gateway's card.", view: "network", anywhere: true },
  { title: "Choose which models answer which work", text: "Combos of models and a dry run.", view: "routing", anywhere: true },
  { title: "Lend helpers to other people's work", text: "Runs a gateway program on this computer for helper slots.", view: "devorch", anywhere: true },
  { title: "Run commands in a stricter sandbox", text: "The Codex-style sandbox for Run and test.", view: "codexbox", anywhere: true },
];
/** How many goals the start page shows. */
export const START_GOALS = 6;

export interface Found { key: string; title: string; text: string; view: ViewId }
/**
 * What the search box finds: views and goals that contain every typed word. A title that starts with the text comes first.
 * Views that the bar leaves out are found too.
 */
export function findPlaces(views: readonly { id: ViewId; label: string }[], query: string): Found[] {
  const typed = query.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const all: Found[] = [
    ...views.map((v) => ({ key: `view:${v.id}`, title: v.label, text: "", view: v.id })),
    ...GOALS.map((g) => ({ key: `goal:${g.title}`, title: g.title, text: g.text, view: g.view })),
  ];
  const hit = all.filter((f) => { const t = `${f.title} ${f.text}`.toLowerCase(); return typed.every((w) => t.includes(w)); });
  if (typed.length === 0) return hit;
  const rank = (f: Found) => { const t = f.title.toLowerCase(); return t.startsWith(typed[0]!) ? 0 : typed.every((w) => t.includes(w)) ? 1 : 2; };
  return hit.map((f, i) => ({ f, i })).sort((a, b) => rank(a.f) - rank(b.f) || a.i - b.i).map((x) => x.f);
}

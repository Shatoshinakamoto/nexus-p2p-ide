/**
 * benchScores.ts -- the words and numbers of benchmark scores in the window (NBS-51).
 *
 * Purpose: pure helpers for ModelScores.tsx and BenchScoresPanel.tsx: turn what the person types into a minimum score,
 * and scores and minimums into short sentences. Tested in tests/benchScores.test.ts.
 * Security: hints only. The core reads the files, checks every value again and decides what is sent (CWE-20, CWE-602).
 * Everything returned is plain text for React text nodes (CWE-79).
 */
import type { BenchFloor, BenchMeasure, BenchModel, BenchRole } from "../ipc.ts";

/** The kinds of work, in the order they are listed. */
export const BENCH_ROLES: [BenchRole, string][] = [
  ["chat", "Chat (Tools off)"],
  ["agent", "Agent work (Tools on)"],
  ["autopilot", "Autopilot missions"],
  ["improve", "Auto Improve missions"],
];

/** Missions run on the gateway's computers, which check no benchmark for them. */
export const isMission = (role: BenchRole) => role === "autopilot" || role === "improve";

const isShare = (m: BenchMeasure) => m.unit.startsWith("fraction");

/** What the number box means for a measure, and its largest value. */
export function unitOf(m: BenchMeasure): { label: string; max: number | undefined } {
  if (m.kind === "type") return { label: "of 1000", max: 1000 };
  return isShare(m) ? { label: "%", max: 100 } : { label: m.unit, max: undefined };
}

/**
 * The minimum the person typed.
 * @param text the number box; `strict` = published results don't count (types only).
 * @returns the minimum, or a sentence that says what is wrong with the number.
 */
export function floorFrom(m: BenchMeasure, text: string, strict: boolean): BenchFloor | string {
  const v = text.trim() === "" ? NaN : Number(text);
  if (m.kind === "type") {
    if (!Number.isInteger(v) || v < 0 || v > 1000) return "a type score is a whole number from 0 to 1000";
    return { type: m.id, min: v, view: strict ? "network" : "all" };
  }
  if (!Number.isFinite(v) || v < 0) return "the minimum is a number of 0 or more";
  if (!isShare(m)) return { benchmark: m.id, min: v };
  if (v > 100) return "a share is at most 100 %";
  // Whole millionths, so 58.2 % is 0.582 and not 0.5820000000000001.
  return { benchmark: m.id, min: Math.round(v * 10_000) / 1_000_000 };
}

/** Two minimums on the same benchmark or type: the newer one replaces the older one. */
export function withFloor(floors: BenchFloor[], f: BenchFloor): BenchFloor[] {
  const id = (x: BenchFloor) => ("benchmark" in x ? `b:${x.benchmark}` : `t:${x.type}`);
  return [...floors.filter((x) => id(x) !== id(f)), f];
}

/** `HumanEval+ at least 60 %`, `text to text score at least 600 of 1000`. */
export function floorText(f: BenchFloor, measures: BenchMeasure[]): string {
  if ("benchmark" in f) {
    const m = measures.find((x) => x.kind === "benchmark" && x.id === f.benchmark);
    if (!m) return `${f.benchmark} at least ${f.min}`;
    return `${m.title} at least ${isShare(m) ? `${Math.round(f.min * 1_000_000) / 10_000} %` : `${f.min} ${m.unit}`}`;
  }
  const m = measures.find((x) => x.kind === "type" && x.id === f.type);
  const title = f.type === "universal" ? "Universal Score" : `${m?.title ?? f.type} score`;
  return `${title} at least ${f.min} of 1000${f.view === "network" ? ", published results don't count" : ""}`;
}

/** Most benchmarks named in the line under a model list. */
export const SHOWN = 3;

/** The scores of one model in one line; "" when nothing is known. */
export function scoreText(v: BenchModel): string {
  const parts = v.types.slice(0, 2).map((t) => `${t.title} ${t.score} of 1000${t.provisional ? " (few benchmarks)" : ""}`);
  // A result published elsewhere is a claim about the original model, so it is always said (never rounded to 0 or 100).
  if (v.imported_milli >= 1000) parts.push("published by others, not measured");
  else if (v.imported_milli > 0) parts.push(`${v.imported_milli < 10 ? "less than 1" : Math.floor(v.imported_milli / 10)} % published by others`);
  if (v.measured.length) {
    const rest = v.measured.length - SHOWN;
    parts.push(`on this kind of computer: ${v.measured.slice(0, SHOWN).map((r) => `${r.title} ${r.shown}`).join(", ")}${rest > 0 ? ` and ${rest} more` : ""}`);
  }
  return parts.join(" · ");
}

/** A model's name in a list, with a word when it is below a minimum for this kind of work. */
export const optionText = (model: string, v: BenchModel | undefined, role: BenchRole) => (v?.refused[role] ? `${model} (below your minimum)` : model);

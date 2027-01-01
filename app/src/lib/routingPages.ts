/**
 * lib/routingPages.ts -- pure helpers for the Routing pages (roadmap M9/M10, core/src/routing_pages.rs).
 *
 * Purpose: small, testable edits on a routing setup (add or remove a combo, set the default) and the same name and
 * model rules the gateway uses, so the page can flag a mistake early. The core and the gateway validate again
 * (closed JSON shape, 64 KiB cap); nothing here is trusted by them (CWE-20). No I/O; output is rendered as text.
 */
import type { RoutingCombo, RoutingSetup } from "../ipc.ts";

export const MAX_COMBOS = 32;
export const MAX_MODELS = 8;
export const TIERS = ["own", "slot", "standby"] as const;
export const TRUSTS = ["private", "trusted", "public"] as const;

/** `^[a-z0-9][a-z0-9-]{0,31}$` */
export const nameOk = (n: string): boolean => /^[a-z0-9][a-z0-9-]{0,31}$/.test(n);

/** `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`, no `..` */
export const modelOk = (m: string): boolean => /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(m) && !m.includes("..");

/** Splits a comma or space separated list of models and drops empty and repeated words. */
export function splitModels(text: string): string[] {
  const out: string[] = [];
  for (const w of text.split(/[\s,]+/)) if (w && !out.includes(w)) out.push(w);
  return out;
}

/** A problem sentence for a combo being typed ("" when fine). */
export function comboProblem(c: RoutingCombo, existing: string[]): string {
  if (!nameOk(c.name) || c.name === "auto") return "a combo name is lower-case letters, digits and dashes, up to 32 characters, and is not auto";
  if (existing.includes(c.name)) return "that combo name is already used";
  if (c.models.length < 1 || c.models.length > MAX_MODELS) return `a combo has 1 to ${MAX_MODELS} models`;
  if (!c.models.every((m) => modelOk(m) && !m.startsWith("combo:"))) return "a model name is not valid (combos cannot name combos)";
  if ((c.tiers ?? []).some((t) => !(TIERS as readonly string[]).includes(t))) return "a tier is own, slot or standby";
  return "";
}

/** A copy of the setup with one combo added to a pool. Returns the same object when a limit stops it. */
export function addCombo(s: RoutingSetup, pool: "ollama" | "nexus", c: RoutingCombo): RoutingSetup {
  const all = [...s.ollama.combos, ...s.nexus.combos];
  if (all.length >= MAX_COMBOS) return s;
  return { ...s, [pool]: { ...s[pool], combos: [...s[pool].combos, c] } };
}

/** A copy without the combo; a picker default that named it is cleared so the setup never points at nothing. */
export function removeCombo(s: RoutingSetup, name: string): RoutingSetup {
  const strip = (p: RoutingSetup["ollama"]) => ({ ...p, combos: p.combos.filter((c) => c.name !== name) });
  const picker = { ...s.picker };
  if (picker.default === name) picker.default = "";
  if (picker.nexus_combo === name) delete picker.nexus_combo;
  return { ...s, picker, ollama: strip(s.ollama), nexus: strip(s.nexus) };
}

/** Every combo name in the setup, in order. */
export const comboNames = (s: RoutingSetup): string[] => [...s.ollama.combos, ...s.nexus.combos].map((c) => c.name);

/** A short summary line for the page's header. */
export function summary(s: RoutingSetup): string {
  const n = comboNames(s).length;
  return `${n} combo${n === 1 ? "" : "s"}, default ${s.picker.default || "none"}`;
}

/** "combo:auto" or "combo:<name>" as the dry run wants it. */
export const dryModel = (name: string): string => (name === "" ? "combo:auto" : `combo:${name}`);

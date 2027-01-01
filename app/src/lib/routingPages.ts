/**
 * lib/routingPages.ts -- pure helpers for the Routing pages (roadmap M9/M10, core/src/routing_pages.rs).
 *
 * Purpose: small, testable edits on a routing setup (combos with descriptions/tiers/RTK/budgets, picker mode and
 * rules, loopback decision model) and validation rules with full parity with `core/src/routing_pages.rs`
 * `Setup::validate`, so the page can flag mistakes early and lead with pickers before text boxes (CCR-3).
 * The core and the gateway validate again (closed JSON shape, 64 KiB cap); nothing here is trusted by them (CWE-20).
 * No I/O; output is rendered as text.
 */
import type { RoutingCombo, RoutingDecider, RoutingPicker, RoutingRule, RoutingSetup } from "../ipc.ts";

export const VERSION = 1;
export const MAX_BYTES = 64 * 1024;
export const MAX_COMBOS = 32;
export const MAX_MODELS = 8;
export const MAX_RULES = 16;
export const MAX_DECIDERS = 4;
export const MAX_DESC = 200;
export const MAX_REQ_PER_MIN = 100_000;
export const MAX_TOK_PER_HOUR = 2 ** 40;
export const RTK_MIN = 1000;
export const RTK_MAX = 200_000;
export const RTK_DEFAULT = 8000;
export const MAX_PROMPT_BYTES = 8192;
export const DECIDER_DEFAULT_URL = "http://127.0.0.1:11434";
export const DECIDER_DEFAULT_CONFIDENCE = 0.9;
export const DECIDER_MIN_CONFIDENCE = 0.5;
export const DECIDER_MAX_CONFIDENCE = 1.0;
export const DECIDER_DEFAULT_TIMEOUT_MS = 3000;
export const DECIDER_MIN_TIMEOUT_MS = 100;
export const DECIDER_MAX_TIMEOUT_MS = 30_000;

export const TIERS = ["own", "slot", "standby"] as const;
export const PICKER_MODES = ["rules", "nexus-first", "decision"] as const;
export const TRUSTS = ["private", "trusted", "public"] as const;

/** Picker-first option catalogs (CCR-3). Manual custom entry remains available alongside each picker. */
export const RPM_PRESETS = [0, 10, 30, 60, 120, 300, 600] as const;
export const TPH_PRESETS = [0, 100_000, 500_000, 1_000_000, 5_000_000, 10_000_000] as const;
export const RTK_PRESETS = [0, 4000, 8000, 16000, 32000, 64000] as const;
export const DECIDER_URL_PRESETS = [
  "http://127.0.0.1:11434",
  "http://localhost:11434",
  "http://[::1]:11434",
] as const;
export const DECIDER_MODEL_PRESETS = ["pjev-2b", "qwen2.5:1.5b", "llama3.2:1b", "llama3.2:3b"] as const;
export const DECIDER_CONFIDENCE_PRESETS = [0.6, 0.75, 0.85, 0.9, 0.95] as const;
export const DECIDER_TIMEOUT_PRESETS = [1000, 2000, 3000, 5000, 10000] as const;
export const TOKEN_RANGE_PRESETS = [
  { id: "any", label: "any size", min: 0, max: 0 },
  { id: "short", label: "short (up to 2k)", min: 0, max: 2000 },
  { id: "medium", label: "medium (2k-8k)", min: 2000, max: 8000 },
  { id: "long", label: "long (8k+)", min: 8000, max: 0 },
] as const;

const utf8Encoder = new TextEncoder();
const utf8Len = (s: string): number => utf8Encoder.encode(s).length;

/** `^[a-z0-9][a-z0-9-]{0,31}$` */
export const nameOk = (n: string): boolean => /^[a-z0-9][a-z0-9-]{0,31}$/.test(n);

/** `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`, no `..` */
export const modelOk = (m: string): boolean => /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(m) && !m.includes("..");

/** Strict decimal IPv4 loopback check matching Rust `Ipv4Addr::from_str` + `is_loopback` (rejects hex/octal/short). */
function isLoopbackIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(p)) return false;
    const n = Number(p);
    if (n > 255) return false;
    nums.push(n);
  }
  return nums[0] === 127;
}

/**
 * True for an http(s) URL on a literal loopback host (`127.x.y.z`, `::1`, or `localhost`), with no credentials,
 * query, fragment or path. Mirrors `core/src/routing_pages.rs` `loopback_url` (CWE-200, CWE-918).
 */
export function loopbackUrl(raw: string): boolean {
  const sep = raw.indexOf("://");
  if (sep < 0) return false;
  const scheme = raw.slice(0, sep);
  if (scheme !== "http" && scheme !== "https") return false;
  let rest = raw.slice(sep + 3);
  if (rest.endsWith("/")) rest = rest.slice(0, -1);
  // eslint-disable-next-line no-control-regex
  if (!rest || /[/?#@\\ \u0000-\u001f\u007f]/.test(rest)) return false;
  let host = "";
  let port: string | undefined;
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close < 0) return false;
    host = rest.slice(1, close);
    const tail = rest.slice(close + 1);
    if (tail !== "") {
      if (!tail.startsWith(":")) return false;
      port = tail.slice(1);
    }
  } else {
    const colon = rest.lastIndexOf(":");
    if (colon >= 0) {
      host = rest.slice(0, colon);
      port = rest.slice(colon + 1);
    } else {
      host = rest;
    }
  }
  if (port !== undefined) {
    if (!/^[0-9]+$/.test(port)) return false;
    const n = Number(port);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return false;
  }
  return host === "localhost" || host === "::1" || isLoopbackIpv4(host);
}

/** Splits a comma or space separated list of models and drops empty and repeated words. */
export function splitModels(text: string): string[] {
  const out: string[] = [];
  for (const w of text.split(/[\s,]+/)) if (w && !out.includes(w)) out.push(w);
  return out;
}

/** A problem sentence for a combo being typed or edited ("" when fine). Mirrors `core/src/routing_pages.rs`. */
export function comboProblem(c: RoutingCombo, existing: string[]): string {
  if (!nameOk(c.name) || c.name === "auto") return "a combo name is lower-case letters, digits and dashes, up to 32 characters, and is not auto";
  if (existing.includes(c.name)) return "that combo name is already used";
  if (c.description !== undefined) {
    // eslint-disable-next-line no-control-regex
    if (utf8Len(c.description) > MAX_DESC || /[\u0000-\u001f\u007f]/.test(c.description)) return "a description is at most 200 characters on one line";
  }
  if (c.models.length < 1 || c.models.length > MAX_MODELS) return `a combo has 1 to ${MAX_MODELS} models`;
  if (!c.models.every((m) => modelOk(m) && !m.startsWith("combo:"))) return "a model name is not valid (combos cannot name combos)";
  const tiers = c.tiers ?? [];
  if (tiers.some((t) => !(TIERS as readonly string[]).includes(t)) || new Set(tiers).size !== tiers.length) {
    return "tiers are own, slot and standby, each at most once";
  }
  if (c.max_requests_per_minute !== undefined && (!Number.isInteger(c.max_requests_per_minute) || c.max_requests_per_minute < 0 || c.max_requests_per_minute > MAX_REQ_PER_MIN)) {
    return "max_requests_per_minute is 0 to 100000";
  }
  if (c.max_tokens_per_hour !== undefined && (!Number.isInteger(c.max_tokens_per_hour) || c.max_tokens_per_hour < 0 || c.max_tokens_per_hour > MAX_TOK_PER_HOUR)) {
    return "max_tokens_per_hour is out of range";
  }
  if (c.rtk_max_tool_chars !== undefined && (!Number.isInteger(c.rtk_max_tool_chars) || (c.rtk_max_tool_chars !== 0 && (c.rtk_max_tool_chars < RTK_MIN || c.rtk_max_tool_chars > RTK_MAX)))) {
    return "rtk_max_tool_chars is 1000 to 200000";
  }
  return "";
}

/** A problem sentence for one picker rule ("" when fine). Mirrors `core/src/routing_pages.rs`. */
export function ruleProblem(r: RoutingRule, allCombos: string[]): string {
  if (!allCombos.includes(r.combo)) return "a picker rule names no combo";
  if (r.has_tools !== undefined && typeof r.has_tools !== "boolean") return "a picker rule has an invalid tools setting";
  const min = r.min_prompt_tokens ?? 0;
  const max = r.max_prompt_tokens ?? 0;
  if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max < 0 || (max > 0 && max < min)) {
    return "a picker rule has a bad token range";
  }
  return "";
}

/** A problem sentence for the picker section ("" when fine). Mirrors `core/src/routing_pages.rs`. */
export function pickerProblem(p: RoutingPicker, ollamaCombos: string[], nexusCombos: string[]): string {
  const mode = p.mode || "rules";
  if (!(PICKER_MODES as readonly string[]).includes(mode)) {
    return "picker mode must be rules, nexus-first or decision";
  }
  const all = [...ollamaCombos, ...nexusCombos];
  const def = p.default ?? "";
  if (all.length > 0) {
    if (!all.includes(def)) return "the picker's default must name a combo of either setup";
  } else if (def !== "") {
    return "the picker's default names a combo but no combos exist";
  }
  const nexusCombo = p.nexus_combo ?? "";
  if (mode === "nexus-first") {
    if (!nexusCombos.includes(nexusCombo)) return "nexus-first needs nexus_combo to name a combo of the nexus setup";
  } else if (nexusCombo !== "") {
    return "nexus_combo is only used with mode nexus-first";
  }
  const rules = p.rules ?? [];
  if (rules.length > MAX_RULES) return "at most 16 picker rules";
  for (const r of rules) {
    const err = ruleProblem(r, all);
    if (err) return err;
  }
  return "";
}

/** A problem sentence for the loopback decision model block ("" when fine). Mirrors `core/src/routing_pages.rs`. */
export function deciderProblem(d: RoutingDecider): string {
  const url = d.url || DECIDER_DEFAULT_URL;
  if (!loopbackUrl(url)) {
    return "the decider url must be http(s) on a loopback address (127.0.0.1, ::1 or localhost), no path";
  }
  if (!Array.isArray(d.models) || d.models.length < 1 || d.models.length > MAX_DECIDERS || !d.models.every(modelOk)) {
    return "the decider has 1 to 4 valid model names";
  }
  const confidence = d.confidence === undefined || d.confidence === 0 ? DECIDER_DEFAULT_CONFIDENCE : d.confidence;
  if (!Number.isFinite(confidence) || confidence < DECIDER_MIN_CONFIDENCE || confidence > DECIDER_MAX_CONFIDENCE) {
    return "decider confidence is 0.5 to 1";
  }
  const timeoutMs = d.timeout_ms === undefined || d.timeout_ms === 0 ? DECIDER_DEFAULT_TIMEOUT_MS : d.timeout_ms;
  if (!Number.isInteger(timeoutMs) || timeoutMs < DECIDER_MIN_TIMEOUT_MS || timeoutMs > DECIDER_MAX_TIMEOUT_MS) {
    return "decider timeout_ms is 100 to 30000";
  }
  return "";
}

/** Full client-side validation parity with `core/src/routing_pages.rs` `Setup::validate` ("" when fine). */
export function setupProblem(s: RoutingSetup): string {
  if (s.version !== VERSION) return "version must be 1";
  const seen: string[] = [];
  for (const [pool, isNexus] of [[s.ollama, false], [s.nexus, true]] as const) {
    if (pool.combos.length > MAX_COMBOS) return "at most 32 combos in a setup";
    for (const c of pool.combos) {
      const err = comboProblem(c, seen);
      if (err) return err;
      seen.push(c.name);
    }
    const passFields = pool.pass_fields ?? [];
    if (!isNexus && (passFields.length > 0 || pool.inject_relay || pool.allow_restart)) {
      return "pass_fields, inject_relay and allow_restart belong to the nexus setup only";
    }
    const fieldSet = new Set<string>();
    for (const f of passFields) {
      if (f !== "nexus_inject" || fieldSet.has(f)) {
        return "pass_fields may only list nexus_inject, once";
      }
      fieldSet.add(f);
    }
  }
  if (s.nexus.inject_relay && !(s.nexus.pass_fields ?? []).includes("nexus_inject")) {
    return "inject_relay needs nexus_inject in pass_fields";
  }
  const pErr = pickerProblem(
    s.picker,
    s.ollama.combos.map((c) => c.name),
    s.nexus.combos.map((c) => c.name),
  );
  if (pErr) return pErr;
  const mode = s.picker.mode || "rules";
  if (mode === "decision" && !s.decider) return "mode decision needs a decider block";
  if (s.decider) {
    const dErr = deciderProblem(s.decider);
    if (dErr) return dErr;
  }
  if (utf8Len(JSON.stringify(s)) > MAX_BYTES) return "the setup is larger than 64 KiB";
  return "";
}

/** A problem sentence for a dry-run prompt ("" when fine). Mirrors `core/src/routing_pages.rs` `dry_run_body`. */
export function dryRunPromptProblem(prompt: string): string {
  // eslint-disable-next-line no-control-regex
  if (prompt.length === 0 || utf8Len(prompt) > MAX_PROMPT_BYTES || /[\u0000-\u0008\u000b-\u001f\u007f]/.test(prompt)) {
    return "the test prompt is 1 to 8192 characters";
  }
  return "";
}

/** A copy of the setup with one combo added to a pool. Returns the same object when a limit stops it. */
export function addCombo(s: RoutingSetup, pool: "ollama" | "nexus", c: RoutingCombo): RoutingSetup {
  if (s[pool].combos.length >= MAX_COMBOS) return s;
  return { ...s, [pool]: { ...s[pool], combos: [...s[pool].combos, c] } };
}

/** Updates one combo in place (budgets, description, models, tiers, RTK) without changing order. */
export function updateCombo(
  s: RoutingSetup,
  pool: "ollama" | "nexus",
  name: string,
  patch: Partial<Omit<RoutingCombo, "name">>,
): RoutingSetup {
  return {
    ...s,
    [pool]: {
      ...s[pool],
      combos: s[pool].combos.map((c) => (c.name === name ? { ...c, ...patch } : c)),
    },
  };
}

/** A copy without the combo; picker default, nexus_combo and rules naming it are cleaned so nothing dangles. */
export function removeCombo(s: RoutingSetup, name: string): RoutingSetup {
  const strip = (p: RoutingSetup["ollama"]) => ({ ...p, combos: p.combos.filter((c) => c.name !== name) });
  const picker: RoutingPicker = { ...s.picker };
  if (picker.default === name) picker.default = "";
  if (picker.nexus_combo === name) delete picker.nexus_combo;
  if (picker.rules) picker.rules = picker.rules.filter((r) => r.combo !== name);
  return { ...s, picker, ollama: strip(s.ollama), nexus: strip(s.nexus) };
}

/** Switches picker mode cleanly, clearing stale `nexus_combo` and seeding a loopback decider when entering `decision`. */
export function setPickerMode(s: RoutingSetup, mode: "rules" | "nexus-first" | "decision"): RoutingSetup {
  const picker: RoutingPicker = { ...s.picker, mode };
  if (mode !== "nexus-first") {
    delete picker.nexus_combo;
  } else if (!picker.nexus_combo && s.nexus.combos.length > 0) {
    picker.nexus_combo = s.nexus.combos[0].name;
  }
  const decider: RoutingDecider | undefined =
    mode === "decision" && !s.decider ? defaultDecider() : s.decider;
  return decider ? { ...s, picker, decider } : { ...s, picker };
}

/** Default loopback-only decision model configuration. */
export function defaultDecider(): RoutingDecider {
  return {
    url: DECIDER_DEFAULT_URL,
    models: ["pjev-2b"],
    confidence: DECIDER_DEFAULT_CONFIDENCE,
    timeout_ms: DECIDER_DEFAULT_TIMEOUT_MS,
  };
}

/** Adds one picker rule (up to `MAX_RULES`). Returns the same object at the cap. */
export function addRule(s: RoutingSetup, rule: RoutingRule): RoutingSetup {
  const rules = s.picker.rules ?? [];
  if (rules.length >= MAX_RULES) return s;
  return { ...s, picker: { ...s.picker, rules: [...rules, rule] } };
}

/** Updates one picker rule by index. */
export function updateRule(s: RoutingSetup, index: number, patch: Partial<RoutingRule>): RoutingSetup {
  const rules = s.picker.rules ?? [];
  if (index < 0 || index >= rules.length) return s;
  const next = rules.map((r, i) => {
    if (i !== index) return r;
    const updated: RoutingRule = { ...r, ...patch };
    if ("has_tools" in patch && patch.has_tools === undefined) delete updated.has_tools;
    return updated;
  });
  return { ...s, picker: { ...s.picker, rules: next } };
}

/** Removes one picker rule by index. */
export function removeRule(s: RoutingSetup, index: number): RoutingSetup {
  const rules = s.picker.rules ?? [];
  if (index < 0 || index >= rules.length) return s;
  return { ...s, picker: { ...s.picker, rules: rules.filter((_, i) => i !== index) } };
}

/** Sets or clears the decision model block cleanly. */
export function setDecider(s: RoutingSetup, decider: RoutingDecider | undefined): RoutingSetup {
  if (decider === undefined) {
    const { decider: _dropped, ...rest } = s;
    void _dropped;
    return rest;
  }
  return { ...s, decider };
}

/** Every combo name in the setup, in order. */
export const comboNames = (s: RoutingSetup): string[] => [...s.ollama.combos, ...s.nexus.combos].map((c) => c.name);

/** Distinct model names currently configured across all combos (feeds picker suggestions, CCR-3). */
export function knownComboModels(s: RoutingSetup): string[] {
  const out: string[] = [];
  for (const c of [...s.ollama.combos, ...s.nexus.combos]) {
    for (const m of c.models) if (!out.includes(m)) out.push(m);
  }
  return out;
}

/** A short summary line for the page's header. */
export function summary(s: RoutingSetup): string {
  const n = comboNames(s).length;
  return `${n} combo${n === 1 ? "" : "s"}, default ${s.picker.default || "none"}`;
}

/** "combo:auto" or "combo:<name>" as the dry run wants it. */
export const dryModel = (name: string): string => (name === "" ? "combo:auto" : `combo:${name}`);

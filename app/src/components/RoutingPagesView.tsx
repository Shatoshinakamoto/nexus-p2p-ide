/**
 * RoutingPagesView.tsx -- the Routing pages (roadmap M9/M10, docs/features/ide-routing-pages.md).
 *
 * Purpose: edit the routing setup of the local Dev-Orchestrator (combos with descriptions/tiers/RTK/per-combo budgets,
 * NEXUS pool flags, `combo:auto` picker mode and rules, loopback decision model), start from a preset, ask the
 * gateway to CHECK it, SAVE it, and DRY-RUN a test prompt to see where it would go.
 *
 * OPT-IN: needs the Dev-Orchestrator turned on and running (DevOrchView); otherwise the page says so and sends nothing.
 * CCR-3: pickers (`<select>`, checkboxes, quick model chips) come before custom text/number inputs everywhere.
 * Trust boundary: the setup is validated here for a quick message, then again by the Rust core (closed JSON shape,
 * 64 KiB) and by the gateway. Answers (node names, reasons) are untrusted text rendered by React only (CWE-79).
 * The test prompt goes to the loopback sidecar only and is not kept (CWE-359, CWE-918).
 * Dependencies: React.
 */
import { useCallback, useEffect, useState } from "react";
import {
  gatewayCheck, gatewaysList,
  routingPagesCheck, routingPagesDryRun, routingPagesGet, routingPagesPreset, routingPagesPresets, routingPagesSave,
  type DryRun, type RoutingCombo, type RoutingDecider, type RoutingSetup, type SavedRouting,
} from "../ipc.ts";
import type { Choice } from "../lib/easy.ts";
import { ComboInput } from "./pickers.tsx";
import {
  addCombo, addRule, comboNames, comboProblem, DECIDER_CONFIDENCE_PRESETS, DECIDER_DEFAULT_CONFIDENCE,
  DECIDER_DEFAULT_TIMEOUT_MS, DECIDER_DEFAULT_URL, DECIDER_MODEL_PRESETS, DECIDER_TIMEOUT_PRESETS,
  DECIDER_URL_PRESETS, deciderProblem, defaultDecider, dryModel, dryRunPromptProblem, knownComboModels,
  MAX_COMBOS, MAX_DECIDERS, MAX_DESC, MAX_REQ_PER_MIN, MAX_RULES, MAX_TOK_PER_HOUR, PICKER_MODES, removeCombo,
  removeRule, RPM_PRESETS, RTK_MAX, RTK_MIN, RTK_PRESETS, setDecider, setPickerMode, setupProblem, splitModels,
  summary, TIERS, TOKEN_RANGE_PRESETS, TPH_PRESETS, TRUSTS, updateCombo, updateRule,
} from "../lib/routingPages.ts";

const input = "w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright placeholder:text-ide-dim";
const btn = "rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50";
const chip = "rounded border border-ide-line px-1.5 py-0.5 text-ide-dim hover:text-ide-bright";

interface Props { onNotice: (m: string) => void }

function formatTokens(n: number): string {
  if (n === 0) return "unlimited (0)";
  if (n >= 1_000_000 && n % 1_000_000 === 0) return `${n / 1_000_000}M`;
  if (n >= 1_000 && n % 1_000 === 0) return `${n / 1_000}k`;
  return String(n);
}

function toggleListItem(list: string[], item: string, max: number): string[] {
  if (list.includes(item)) return list.filter((x) => x !== item);
  if (list.length >= max) return list;
  return [...list, item];
}

function parseIntOrZero(raw: string): number {
  if (raw.trim() === "") return 0;
  const n = Number(raw);
  return Number.isFinite(n) ? Math.trunc(n) : -1;
}

/** A list of models typed as text: keeps what is being typed (a trailing comma too) and passes on the names. */
function ModelsBox({ models, onChange, ...rest }: { models: string[]; onChange: (m: string[]) => void; choices: Choice[]; onOpen: () => void; "aria-label": string }) {
  const [draft, setDraft] = useState(models.join(", "));
  // The setup can change under the box (a preset, a reload): show that, but never while it only differs in spacing.
  const shown = splitModels(draft).join() === models.join() ? draft : models.join(", ");
  return <ComboInput multi {...rest} value={shown} onChange={(v) => { setDraft(v); onChange(splitModels(v)); }} />;
}

export function RoutingPagesView({ onNotice }: Props) {
  const [setup, setSetup] = useState<RoutingSetup | null>(null);
  const [saved, setSaved] = useState<SavedRouting | null>(null);
  const [presets, setPresets] = useState<string[]>([]);
  const [offline, setOffline] = useState("");
  const [editingCombo, setEditingCombo] = useState<string | null>(null);
  const [customFields, setCustomFields] = useState<Record<string, boolean>>({});
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [models, setModels] = useState("");
  const [pool, setPool] = useState<"ollama" | "nexus">("ollama");
  const [checkMsg, setCheckMsg] = useState("");
  const [dryCombo, setDryCombo] = useState("");
  const [prompt, setPrompt] = useState("");
  const [tools, setTools] = useState(false);
  const [trust, setTrust] = useState<(typeof TRUSTS)[number]>("private");
  const [dry, setDry] = useState<DryRun | null>(null);

  const fail = useCallback((e: unknown) => onNotice((e as Error).message), [onNotice]);
  const load = useCallback(() => {
    routingPagesPresets().then(setPresets).catch(fail);
    routingPagesGet()
      .then((s) => { setOffline(""); setSaved(s); if (s) setSetup(s.setup); })
      .catch((e) => setOffline((e as Error).message));
  }, [fail]);
  useEffect(load, [load]);

  // The models of the gateway in use, asked for only when the list is opened; typed names always work.
  const [known, setKnown] = useState<Choice[]>([]);
  const loadModels = () => {
    if (known.length) return;
    gatewaysList().then((l) => (l.active ? gatewayCheck(l.active) : null)).then((c) => setKnown((c?.models ?? []).map((m) => ({ value: m })))).catch(() => undefined);
  };

  const setCustom = (key: string, on: boolean) => setCustomFields((prev) => ({ ...prev, [key]: on }));
  const pick = (n: string) => {
    if (!n) return;
    routingPagesPreset(n).then((s) => { setSetup(s); setCheckMsg(""); setEditingCombo(null); setCustomFields({}); }).catch(fail);
  };

  const combo: RoutingCombo = {
    name,
    ...(description ? { description } : {}),
    models: splitModels(models),
    tiers: [],
  };
  const atLimit = setup ? setup[pool].combos.length >= MAX_COMBOS : false;
  const problem = setup && name ? comboProblem(combo, comboNames(setup)) : "";
  const setupErr = setup ? setupProblem(setup) : "";
  const promptProblem = prompt ? dryRunPromptProblem(prompt) : "";
  const allNames = setup ? comboNames(setup) : [];
  const modelSuggestions = setup ? knownComboModels(setup) : [];
  const deciderSuggestions = Array.from(new Set([...DECIDER_MODEL_PRESETS, ...modelSuggestions]));

  const patchDecider = (patch: Partial<RoutingDecider>) => {
    if (!setup) return;
    setSetup(setDecider(setup, { ...(setup.decider ?? defaultDecider()), ...patch }));
  };

  const renderNumberPicker = (
    key: string,
    ariaLabel: string,
    value: number,
    options: readonly number[],
    fmt: (n: number) => string,
    min: number,
    max: number,
    onChange: (n: number) => void,
    step = 1,
  ) => {
    const inPresets = (options as readonly number[]).includes(value);
    const showCustom = Boolean(customFields[key]) || !inPresets;
    return (
      <div className="flex flex-col gap-1">
        <select
          aria-label={ariaLabel}
          className={input}
          value={showCustom ? "__custom__" : String(value)}
          onChange={(e) => {
            if (e.target.value === "__custom__") {
              setCustom(key, true);
            } else {
              setCustom(key, false);
              onChange(Number(e.target.value));
            }
          }}
        >
          {options.map((o) => <option key={o} value={String(o)}>{fmt(o)}</option>)}
          <option value="__custom__">custom...</option>
        </select>
        {showCustom && (
          <input
            aria-label={`${ariaLabel} (custom)`}
            type="number"
            className={input}
            min={min}
            max={max}
            step={step}
            value={value}
            onChange={(e) => onChange(step === 1 ? parseIntOrZero(e.target.value) : Number(e.target.value))}
          />
        )}
      </div>
    );
  };

  const renderComboEditor = (p: "ollama" | "nexus", c: RoutingCombo) => {
    if (!setup) return null;
    const otherNames = comboNames(setup).filter((n) => n !== c.name);
    const editErr = comboProblem(c, otherNames);
    const tiers = c.tiers ?? [];
    const patch = (next: Partial<Omit<RoutingCombo, "name">>) => setSetup(updateCombo(setup, p, c.name, next));
    return (
      <div aria-label={`Edit combo ${c.name}`} className="mt-1 flex flex-col gap-1 rounded border border-ide-line p-2">
        <label className="text-ide-dim">Description (one line, max {MAX_DESC} bytes)
          <input
            aria-label={`Description for ${c.name}`}
            className={input}
            maxLength={MAX_DESC}
            value={c.description ?? ""}
            placeholder="optional short description"
            onChange={(e) => patch({ description: e.target.value })}
          />
        </label>
        <label className="text-ide-dim">Models (1 to 8, comma-separated)
          <ModelsBox aria-label={`Models for ${c.name}`} choices={known} onOpen={loadModels} models={c.models} onChange={(m) => patch({ models: m })} />
        </label>
        <div className="flex flex-wrap gap-2 text-ide-dim">
          <span>Tiers:</span>
          {TIERS.map((t) => (
            <label key={t} className="flex items-center gap-1">
              <input
                type="checkbox"
                aria-label={`Tier ${t} for ${c.name}`}
                checked={tiers.includes(t)}
                onChange={() => patch({ tiers: toggleListItem(tiers, t, TIERS.length) })}
              />
              {t}
            </label>
          ))}
        </div>
        <div className="grid grid-cols-2 gap-1">
          <label className="text-ide-dim">Max req/min
            {renderNumberPicker(
              `rpm:${c.name}`,
              `Max requests per minute for ${c.name}`,
              c.max_requests_per_minute ?? 0,
              RPM_PRESETS,
              (n) => (n === 0 ? "unlimited (0)" : `${n}/min`),
              0,
              MAX_REQ_PER_MIN,
              (n) => patch({ max_requests_per_minute: n }),
            )}
          </label>
          <label className="text-ide-dim">Max tokens/hour
            {renderNumberPicker(
              `tph:${c.name}`,
              `Max tokens per hour for ${c.name}`,
              c.max_tokens_per_hour ?? 0,
              TPH_PRESETS,
              formatTokens,
              0,
              MAX_TOK_PER_HOUR,
              (n) => patch({ max_tokens_per_hour: n }),
            )}
          </label>
        </div>
        <label className="flex items-center gap-1 text-ide-dim">
          <input
            type="checkbox"
            aria-label={`Enable RTK for ${c.name}`}
            checked={Boolean(c.rtk)}
            onChange={(e) => patch({ rtk: e.target.checked })}
          />
          RTK tool-output trimming
        </label>
        <label className="text-ide-dim">RTK max tool chars
          {renderNumberPicker(
            `rtk:${c.name}`,
            `RTK max tool chars for ${c.name}`,
            c.rtk_max_tool_chars ?? 0,
            RTK_PRESETS,
            (n) => (n === 0 ? "default (8000)" : `${n} chars`),
            0,
            RTK_MAX,
            (n) => patch({ rtk_max_tool_chars: n }),
          )}
        </label>
        <p className="text-ide-dim">RTK range when non-zero: {RTK_MIN} to {RTK_MAX}.</p>
        {editErr && <p role="alert" className="text-red-400">{editErr}</p>}
      </div>
    );
  };

  return (
    <div className="flex flex-col gap-2 px-3 text-xs">
      <p className="text-ide-dim">
        Optional. Edits the routing of your local Dev-Orchestrator. Needs it turned on and started in the Dev-Orchestrator view.
      </p>
      {offline && <p role="status" className="text-ide-dim">{offline}</p>}
      <label className="text-ide-dim">Start from
        <select aria-label="Start from a preset" className={input} value="" onChange={(e) => pick(e.target.value)}>
          <option value="">choose a preset</option>
          {presets.map((p) => <option key={p} value={p}>{p}</option>)}
        </select>
      </label>

      {setup && (
        <>
          <p className="text-ide-bright">{summary(setup)} · mode {setup.picker.mode || "rules"}</p>
          {saved && (
            <p className="text-ide-dim">
              Saved digest {saved.sha256.slice(0, 12)}. Budgets: {saved.budgets.map((b) => `${b.combo} ${b.requests_last_minute}/min`).join(", ") || "none"}
              {saved.decider_active ? ` · decider ${saved.decider_active}${saved.decider_reachable === false ? " (unreachable)" : ""}` : ""}
            </p>
          )}
          {(["ollama", "nexus"] as const).map((p) => (
            <section key={p} aria-label={`${p} combos`} className="flex flex-col gap-1">
              <h3 className="font-semibold text-ide-bright">{p === "ollama" ? "Ollama pool" : "NEXUS pool"}</h3>
              <ul>
                {setup[p].combos.map((c) => (
                  <li key={c.name} className="border-t border-ide-line py-1">
                    <div className="flex items-center justify-between gap-2">
                      <span>
                        <span className="text-ide-bright">{c.name}</span>{" "}
                        <span className="text-ide-dim">{c.models.join(" > ")}</span>
                      </span>
                      <span className="flex gap-2">
                        <button
                          type="button"
                          aria-label={`Edit combo ${c.name}`}
                          className="text-ide-dim hover:text-ide-bright"
                          onClick={() => setEditingCombo(editingCombo === c.name ? null : c.name)}
                        >
                          {editingCombo === c.name ? "Done" : "Edit"}
                        </button>
                        <button
                          type="button"
                          aria-label={`Remove combo ${c.name}`}
                          className="text-ide-dim hover:text-ide-bright"
                          onClick={() => {
                            if (editingCombo === c.name) setEditingCombo(null);
                            setSetup(removeCombo(setup, c.name));
                          }}
                        >
                          Remove
                        </button>
                      </span>
                    </div>
                    {c.description && <p className="text-ide-dim">{c.description}</p>}
                    <p className="text-ide-dim">
                      tiers: {(c.tiers && c.tiers.length > 0 ? c.tiers : TIERS).join(", ")}
                      {c.max_requests_per_minute ? ` · ${c.max_requests_per_minute}/min` : ""}
                      {c.max_tokens_per_hour ? ` · ${formatTokens(c.max_tokens_per_hour)} tok/h` : ""}
                      {c.rtk ? ` · RTK ${c.rtk_max_tool_chars || 8000}` : ""}
                    </p>
                    {editingCombo === c.name && renderComboEditor(p, c)}
                  </li>
                ))}
              </ul>
              {p === "nexus" && (
                <div className="flex flex-wrap gap-2 text-ide-dim">
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      aria-label="Pass nexus_inject field"
                      checked={(setup.nexus.pass_fields ?? []).includes("nexus_inject")}
                      onChange={(e) => {
                        const on = e.target.checked;
                        setSetup({
                          ...setup,
                          nexus: {
                            ...setup.nexus,
                            pass_fields: on ? ["nexus_inject"] : [],
                            inject_relay: on ? Boolean(setup.nexus.inject_relay) : false,
                          },
                        });
                      }}
                    />
                    pass nexus_inject
                  </label>
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      aria-label="NEXUS inject relay"
                      disabled={!(setup.nexus.pass_fields ?? []).includes("nexus_inject")}
                      checked={Boolean(setup.nexus.inject_relay)}
                      onChange={(e) => setSetup({ ...setup, nexus: { ...setup.nexus, inject_relay: e.target.checked } })}
                    />
                    inject relay
                  </label>
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      aria-label="NEXUS allow restart"
                      checked={Boolean(setup.nexus.allow_restart)}
                      onChange={(e) => setSetup({ ...setup, nexus: { ...setup.nexus, allow_restart: e.target.checked } })}
                    />
                    allow restart
                  </label>
                </div>
              )}
            </section>
          ))}

          <section aria-label="Picker" className="flex flex-col gap-1 border-t border-ide-line pt-2">
            <h3 className="font-semibold text-ide-bright">Picker (combo:auto)</h3>
            <div className="grid grid-cols-2 gap-1">
              <label className="text-ide-dim">Mode
                <select
                  aria-label="Picker mode"
                  className={input}
                  value={setup.picker.mode || "rules"}
                  onChange={(e) => setSetup(setPickerMode(setup, e.target.value as (typeof PICKER_MODES)[number]))}
                >
                  {PICKER_MODES.map((m) => <option key={m} value={m}>{m}</option>)}
                </select>
              </label>
              <label className="text-ide-dim">Default combo
                <select
                  aria-label="Default combo"
                  className={input}
                  value={setup.picker.default ?? ""}
                  onChange={(e) => setSetup({ ...setup, picker: { ...setup.picker, default: e.target.value } })}
                >
                  <option value="">none</option>
                  {allNames.map((n) => <option key={n} value={n}>{n}</option>)}
                </select>
              </label>
            </div>
            {(setup.picker.mode || "rules") === "nexus-first" && (
              <label className="text-ide-dim">NEXUS combo
                <select
                  aria-label="NEXUS combo"
                  className={input}
                  value={setup.picker.nexus_combo ?? ""}
                  onChange={(e) => setSetup({ ...setup, picker: { ...setup.picker, nexus_combo: e.target.value } })}
                >
                  <option value="">choose a NEXUS combo</option>
                  {setup.nexus.combos.map((c) => <option key={c.name} value={c.name}>{c.name}</option>)}
                </select>
              </label>
            )}
            <div className="flex items-center justify-between pt-1">
              <span className="text-ide-dim">Rules ({(setup.picker.rules ?? []).length}/{MAX_RULES})</span>
              <button
                type="button"
                className={chip}
                disabled={allNames.length === 0 || (setup.picker.rules ?? []).length >= MAX_RULES}
                onClick={() => setSetup(addRule(setup, { combo: setup.picker.default || allNames[0] }))}
              >
                Add rule
              </button>
            </div>
            {(setup.picker.rules ?? []).map((r, i) => {
              const rMin = r.min_prompt_tokens ?? 0;
              const rMax = r.max_prompt_tokens ?? 0;
              const matchedPreset = TOKEN_RANGE_PRESETS.find((tp) => tp.min === rMin && tp.max === rMax);
              const rangeKey = `rule:${i}:tokens`;
              const showCustomRange = Boolean(customFields[rangeKey]) || !matchedPreset;
              return (
                <div key={i} className="flex flex-col gap-1 rounded border border-ide-line p-1.5">
                  <div className="grid grid-cols-2 gap-1">
                    <label className="text-ide-dim">Target combo
                      <select
                        aria-label={`Rule ${i + 1} combo`}
                        className={input}
                        value={r.combo}
                        onChange={(e) => setSetup(updateRule(setup, i, { combo: e.target.value }))}
                      >
                        <option value="">choose a combo</option>
                        {allNames.map((n) => <option key={n} value={n}>{n}</option>)}
                      </select>
                    </label>
                    <label className="text-ide-dim">Tools
                      <select
                        aria-label={`Rule ${i + 1} tools`}
                        className={input}
                        value={r.has_tools === undefined ? "any" : r.has_tools ? "yes" : "no"}
                        onChange={(e) => {
                          const v = e.target.value;
                          setSetup(updateRule(setup, i, { has_tools: v === "any" ? undefined : v === "yes" }));
                        }}
                      >
                        <option value="any">any</option>
                        <option value="yes">with tools</option>
                        <option value="no">without tools</option>
                      </select>
                    </label>
                  </div>
                  <div className="flex items-end gap-1">
                    <label className="flex-1 text-ide-dim">Prompt tokens
                      <select
                        aria-label={`Rule ${i + 1} token range`}
                        className={input}
                        value={showCustomRange ? "__custom__" : matchedPreset!.id}
                        onChange={(e) => {
                          if (e.target.value === "__custom__") {
                            setCustom(rangeKey, true);
                          } else {
                            const tp = TOKEN_RANGE_PRESETS.find((x) => x.id === e.target.value);
                            if (tp) {
                              setCustom(rangeKey, false);
                              setSetup(updateRule(setup, i, { min_prompt_tokens: tp.min, max_prompt_tokens: tp.max }));
                            }
                          }
                        }}
                      >
                        {TOKEN_RANGE_PRESETS.map((tp) => <option key={tp.id} value={tp.id}>{tp.label}</option>)}
                        <option value="__custom__">custom...</option>
                      </select>
                    </label>
                    <button
                      type="button"
                      aria-label={`Remove rule ${i + 1}`}
                      className={chip}
                      onClick={() => setSetup(removeRule(setup, i))}
                    >
                      Remove
                    </button>
                  </div>
                  {showCustomRange && (
                    <div className="grid grid-cols-2 gap-1">
                      <label className="text-ide-dim">Min tokens
                        <input
                          aria-label={`Rule ${i + 1} min prompt tokens`}
                          type="number"
                          className={input}
                          min={0}
                          value={rMin}
                          onChange={(e) => setSetup(updateRule(setup, i, { min_prompt_tokens: parseIntOrZero(e.target.value) }))}
                        />
                      </label>
                      <label className="text-ide-dim">Max tokens (0=none)
                        <input
                          aria-label={`Rule ${i + 1} max prompt tokens`}
                          type="number"
                          className={input}
                          min={0}
                          value={rMax}
                          onChange={(e) => setSetup(updateRule(setup, i, { max_prompt_tokens: parseIntOrZero(e.target.value) }))}
                        />
                      </label>
                    </div>
                  )}
                </div>
              );
            })}
          </section>

          <section aria-label="Decision model" className="flex flex-col gap-1 border-t border-ide-line pt-2">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-ide-bright">Decision model (loopback only)</h3>
              {(setup.picker.mode || "rules") !== "decision" && (
                <button
                  type="button"
                  className={chip}
                  onClick={() => setSetup(setDecider(setup, setup.decider ? undefined : defaultDecider()))}
                >
                  {setup.decider ? "Remove decider" : "Configure decider"}
                </button>
              )}
            </div>
            {setup.decider ? (() => {
              const d = setup.decider;
              const dUrl = d.url ?? "";
              const effectiveUrl = dUrl || DECIDER_DEFAULT_URL;
              const urlInPresets = (DECIDER_URL_PRESETS as readonly string[]).includes(effectiveUrl);
              const showCustomUrl = Boolean(customFields["decider:url"]) || !urlInPresets;
              const dErr = deciderProblem(d);
              return (
                <div className="flex flex-col gap-1">
                  <label className="text-ide-dim">Local URL
                    <select
                      aria-label="Decider URL preset"
                      className={input}
                      value={showCustomUrl ? "__custom__" : effectiveUrl}
                      onChange={(e) => {
                        if (e.target.value === "__custom__") {
                          setCustom("decider:url", true);
                        } else {
                          setCustom("decider:url", false);
                          patchDecider({ url: e.target.value });
                        }
                      }}
                    >
                      {DECIDER_URL_PRESETS.map((u) => <option key={u} value={u}>{u}</option>)}
                      <option value="__custom__">custom loopback...</option>
                    </select>
                  </label>
                  {showCustomUrl && (
                    <input
                      aria-label="Decider URL"
                      className={input}
                      value={dUrl}
                      placeholder={DECIDER_DEFAULT_URL}
                      onChange={(e) => patchDecider({ url: e.target.value.trim() })}
                    />
                  )}
                  <span className="text-ide-dim">Pick decider models (1 to {MAX_DECIDERS}):</span>
                  <div className="flex flex-wrap gap-1">
                    {deciderSuggestions.map((m) => {
                      const active = d.models.includes(m);
                      return (
                        <button
                          key={m}
                          type="button"
                          aria-pressed={active}
                          className={`rounded border px-1.5 py-0.5 ${active ? "border-ide-accent text-ide-bright" : "border-ide-line text-ide-dim"}`}
                          onClick={() => patchDecider({ models: toggleListItem(d.models, m, MAX_DECIDERS) })}
                        >
                          {m}
                        </button>
                      );
                    })}
                  </div>
                  <label className="text-ide-dim">Or type models (comma-separated)
                    <ModelsBox aria-label="Decider models" choices={known} onOpen={loadModels} models={d.models} onChange={(m) => patchDecider({ models: m })} />
                  </label>
                  <div className="grid grid-cols-2 gap-1">
                    <label className="text-ide-dim">Confidence
                      {renderNumberPicker(
                        "decider:confidence",
                        "Decider confidence",
                        d.confidence === undefined || d.confidence === 0 ? DECIDER_DEFAULT_CONFIDENCE : d.confidence,
                        DECIDER_CONFIDENCE_PRESETS,
                        (n) => (n === DECIDER_DEFAULT_CONFIDENCE ? `${n} (default)` : String(n)),
                        0.5,
                        1,
                        (n) => patchDecider({ confidence: n }),
                        0.05,
                      )}
                    </label>
                    <label className="text-ide-dim">Timeout (ms)
                      {renderNumberPicker(
                        "decider:timeout",
                        "Decider timeout ms",
                        d.timeout_ms === undefined || d.timeout_ms === 0 ? DECIDER_DEFAULT_TIMEOUT_MS : d.timeout_ms,
                        DECIDER_TIMEOUT_PRESETS,
                        (n) => (n === DECIDER_DEFAULT_TIMEOUT_MS ? `${n} ms (default)` : `${n} ms`),
                        100,
                        30000,
                        (n) => patchDecider({ timeout_ms: n }),
                      )}
                    </label>
                  </div>
                  {dErr && <p role="alert" className="text-red-400">{dErr}</p>}
                </div>
              );
            })() : (
              <p className="text-ide-dim">No decider configured. Prompts stay on this computer when enabled.</p>
            )}
          </section>
        </>
      )}

      <section aria-label="Add a combo" className="flex flex-col gap-1 border-t border-ide-line pt-2">
        <h3 className="font-semibold text-ide-bright">Add a combo</h3>
        <input aria-label="Combo name" className={input} value={name} maxLength={32} placeholder="name (a-z, 0-9, dash)" onChange={(e) => setName(e.target.value)} />
        <input aria-label="Combo description" className={input} value={description} maxLength={MAX_DESC} placeholder="optional description (one line)" onChange={(e) => setDescription(e.target.value)} />
        {modelSuggestions.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {modelSuggestions.map((m) => (
              <button
                key={m}
                type="button"
                className={chip}
                onClick={() => {
                  const cur = splitModels(models);
                  if (!cur.includes(m)) setModels([...cur, m].join(", "));
                }}
              >
                + {m}
              </button>
            ))}
          </div>
        )}
        <ComboInput multi onOpen={loadModels} choices={known} aria-label="Combo models" value={models} placeholder="models in order, separated by commas" onChange={setModels} />
        <select aria-label="Pool" className={input} value={pool} onChange={(e) => setPool(e.target.value as "ollama" | "nexus")}><option value="ollama">Ollama pool</option><option value="nexus">NEXUS pool</option></select>
        {atLimit && <p role="alert" className="text-red-400">at most {MAX_COMBOS} combos in a setup</p>}
        {problem && <p role="alert" className="text-red-400">{problem}</p>}
        <button
          type="button"
          className={`${btn} self-start`}
          disabled={!setup || atLimit || !name || problem !== ""}
          onClick={() => {
            if (setup && !atLimit) {
              setSetup(addCombo(setup, pool, combo));
              setName("");
              setDescription("");
              setModels("");
            }
          }}
        >
          Add combo
        </button>
      </section>

      {setup && setupErr && <p role="alert" className="text-red-400">{setupErr}</p>}
      {setup && (
        <div className="flex gap-2">
          <button type="button" className={btn} disabled={setupErr !== ""} onClick={() => routingPagesCheck(setup).then((r) => setCheckMsg(r.valid ? "The gateway accepts this setup." : `The gateway refuses it: ${r.problem}`)).catch(fail)}>Check</button>
          <button type="button" className={btn} disabled={setupErr !== ""} onClick={() => routingPagesSave(setup).then(() => { onNotice("Routing setup saved"); load(); }).catch(fail)}>Save</button>
        </div>
      )}
      {checkMsg && <p role="status" className="text-ide-bright">{checkMsg}</p>}

      <section aria-label="Dry run" className="flex flex-col gap-1 border-t border-ide-line pt-2">
        <h3 className="font-semibold text-ide-bright">Dry run</h3>
        <p className="text-ide-dim">Shows where a test request would go. The prompt is sent to your local sidecar only and is not kept.</p>
        <select aria-label="Dry-run combo" className={input} value={dryCombo} onChange={(e) => setDryCombo(e.target.value)}>
          <option value="">combo:auto</option>
          {setup && allNames.map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
        <textarea aria-label="Test prompt" className={input} rows={3} maxLength={8192} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1"><input type="checkbox" checked={tools} onChange={(e) => setTools(e.target.checked)} />with tools</label>
          <select aria-label="Trust" className={input} value={trust} onChange={(e) => setTrust(e.target.value as (typeof TRUSTS)[number])}>{TRUSTS.map((t) => <option key={t} value={t}>{t}</option>)}</select>
        </div>
        {promptProblem && <p role="alert" className="text-red-400">{promptProblem}</p>}
        <button type="button" className={`${btn} self-start`} disabled={prompt === "" || promptProblem !== ""} onClick={() => routingPagesDryRun(dryModel(dryCombo), prompt, tools, trust).then(setDry).catch(fail)}>Run dry run</button>
        {dry && (
          <div>
            <ol className="list-decimal pl-4">
              {dry.chain.map((c) => (
                <li key={c.combo}>{c.combo} ({c.pool}) {c.budget_ok ? "" : "over budget"}
                  <ul className="pl-2 text-ide-dim">{c.models.map((m) => <li key={m.model}>{m.model}: {m.eligible} eligible{m.first_node ? `, first ${m.first_node} (claimed) ${m.first_tier}` : ""}</li>)}</ul>
                </li>
              ))}
            </ol>
            <ul className="text-ide-dim">{dry.why.map((w, i) => <li key={i}>{w}</li>)}</ul>
          </div>
        )}
      </section>
    </div>
  );
}

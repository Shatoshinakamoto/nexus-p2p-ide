/**
 * RoutingPagesView.tsx -- the Routing pages (roadmap M9/M10, docs/features/ide-routing-pages.md).
 *
 * Purpose: edit the routing setup of the local Dev-Orchestrator (combos of models per pool, the default combo),
 * start from a preset, ask the gateway to CHECK it, SAVE it, and DRY-RUN a test prompt to see where it would go.
 *
 * OPT-IN: needs the Dev-Orchestrator turned on and running (DevOrchView); otherwise the page says so and sends nothing.
 * Trust boundary: the setup is validated here for a quick message, then again by the Rust core (closed JSON shape,
 * 64 KiB) and by the gateway. Answers (node names, reasons) are untrusted text rendered by React only (CWE-79).
 * The test prompt goes to the loopback sidecar only and is not kept (CWE-359, CWE-918).
 * Dependencies: React.
 */
import { useCallback, useEffect, useState } from "react";
import {
  gatewayCheck, gatewaysList, routingPagesCheck, routingPagesDryRun, routingPagesGet, routingPagesPreset, routingPagesPresets, routingPagesSave,
  type DryRun, type RoutingSetup, type SavedRouting,
} from "../ipc.ts";
import type { Choice } from "../lib/easy.ts";
import { ComboInput } from "./pickers.tsx";
import { addCombo, comboNames, comboProblem, dryModel, removeCombo, splitModels, summary, TRUSTS } from "../lib/routingPages.ts";

const input = "w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright placeholder:text-ide-dim";
const btn = "rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50";

interface Props { onNotice: (m: string) => void }

export function RoutingPagesView({ onNotice }: Props) {
  const [setup, setSetup] = useState<RoutingSetup | null>(null);
  const [saved, setSaved] = useState<SavedRouting | null>(null);
  const [presets, setPresets] = useState<string[]>([]);
  const [offline, setOffline] = useState("");
  const [name, setName] = useState("");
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

  const pick = (n: string) => { if (n) routingPagesPreset(n).then((s) => { setSetup(s); setCheckMsg(""); }).catch(fail); };
  const combo = { name, models: splitModels(models), tiers: [] as string[] };
  const problem = setup && name ? comboProblem(combo, comboNames(setup)) : "";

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
          <p className="text-ide-bright">{summary(setup)}</p>
          {saved && <p className="text-ide-dim">Saved digest {saved.sha256.slice(0, 12)}. Budgets: {saved.budgets.map((b) => `${b.combo} ${b.requests_last_minute}/min`).join(", ") || "none"}</p>}
          {(["ollama", "nexus"] as const).map((p) => (
            <section key={p} aria-label={`${p} combos`}>
              <h3 className="font-semibold text-ide-bright">{p === "ollama" ? "Ollama pool" : "NEXUS pool"}</h3>
              <ul>
                {setup[p].combos.map((c) => (
                  <li key={c.name} className="flex items-center justify-between border-t border-ide-line py-1">
                    <span><span className="text-ide-bright">{c.name}</span> <span className="text-ide-dim">{c.models.join(" > ")}</span></span>
                    <button type="button" aria-label={`Remove combo ${c.name}`} className="text-ide-dim" onClick={() => setSetup(removeCombo(setup, c.name))}>Remove</button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
          <label className="text-ide-dim">Default combo
            <select aria-label="Default combo" className={input} value={setup.picker.default ?? ""} onChange={(e) => setSetup({ ...setup, picker: { ...setup.picker, default: e.target.value } })}>
              <option value="">none</option>
              {comboNames(setup).map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
        </>
      )}

      <section aria-label="Add a combo" className="flex flex-col gap-1">
        <h3 className="font-semibold text-ide-bright">Add a combo</h3>
        <input aria-label="Combo name" className={input} value={name} maxLength={32} placeholder="name (a-z, 0-9, dash)" onChange={(e) => setName(e.target.value)} />
        <ComboInput multi onOpen={loadModels} choices={known} aria-label="Combo models" value={models} placeholder="models in order, separated by commas" onChange={setModels} />
        <select aria-label="Pool" className={input} value={pool} onChange={(e) => setPool(e.target.value as "ollama" | "nexus")}><option value="ollama">Ollama pool</option><option value="nexus">NEXUS pool</option></select>
        {problem && <p role="alert" className="text-red-400">{problem}</p>}
        <button type="button" className={`${btn} self-start`} disabled={!setup || !name || problem !== ""} onClick={() => { if (setup) { setSetup(addCombo(setup, pool, combo)); setName(""); setModels(""); } }}>Add combo</button>
      </section>

      {setup && (
        <div className="flex gap-2">
          <button type="button" className={btn} onClick={() => routingPagesCheck(setup).then((r) => setCheckMsg(r.valid ? "The gateway accepts this setup." : `The gateway refuses it: ${r.problem}`)).catch(fail)}>Check</button>
          <button type="button" className={btn} onClick={() => routingPagesSave(setup).then(() => { onNotice("Routing setup saved"); load(); }).catch(fail)}>Save</button>
        </div>
      )}
      {checkMsg && <p role="status" className="text-ide-bright">{checkMsg}</p>}

      <section aria-label="Dry run" className="flex flex-col gap-1">
        <h3 className="font-semibold text-ide-bright">Dry run</h3>
        <p className="text-ide-dim">Shows where a test request would go. The prompt is sent to your local sidecar only and is not kept.</p>
        <select aria-label="Dry-run combo" className={input} value={dryCombo} onChange={(e) => setDryCombo(e.target.value)}>
          <option value="">combo:auto</option>
          {setup && comboNames(setup).map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
        <textarea aria-label="Test prompt" className={input} rows={3} maxLength={8192} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1"><input type="checkbox" checked={tools} onChange={(e) => setTools(e.target.checked)} />with tools</label>
          <select aria-label="Trust" className={input} value={trust} onChange={(e) => setTrust(e.target.value as (typeof TRUSTS)[number])}>{TRUSTS.map((t) => <option key={t} value={t}>{t}</option>)}</select>
        </div>
        <button type="button" className={`${btn} self-start`} disabled={prompt === ""} onClick={() => routingPagesDryRun(dryModel(dryCombo), prompt, tools, trust).then(setDry).catch(fail)}>Run dry run</button>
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

/**
 * ModelScores.tsx -- benchmark scores beside a model list, and why a model is below a minimum (NBS-51,
 * docs/features/benchmark-scores.md).
 *
 * Purpose: `useBenchModels` asks the core what it knows about the models of a list; `ModelScores` shows it for the
 * chosen one. Used by the chat and the missions view.
 * Trust boundary: all data comes from the core, which read local files the person chose. Names are shown as React text
 * (CWE-79). This is a hint: the core checks the minimum again before anything is sent (CWE-602).
 */
import { useEffect, useState } from "react";
import { BENCH_CHANGED_EVENT, benchModels, type BenchModel, type BenchRole } from "../ipc.ts";
import { scoreText } from "../lib/benchScores.ts";

export interface BenchViews { models: Record<string, BenchModel>; error: string }

/**
 * What is known about each model of a list. Read again when the list or a benchmark setting changes, and when the person
 * comes back to the window (a file may have been written again meanwhile; the core reads an unchanged file only once).
 */
export function useBenchModels(models: string[]): BenchViews {
  const [views, setViews] = useState<BenchViews>({ models: {}, error: "" });
  useEffect(() => {
    let live = true;
    const read = () => {
      if (models.length === 0) { setViews({ models: {}, error: "" }); return; }
      benchModels(models)
        .then((l) => { if (live) setViews({ models: Object.fromEntries(l.map((v) => [v.model, v])), error: "" }); })
        .catch((e) => { if (live) setViews({ models: {}, error: (e as Error).message }); });
    };
    read();
    for (const e of [BENCH_CHANGED_EVENT, "focus"]) window.addEventListener(e, read);
    return () => {
      live = false;
      for (const e of [BENCH_CHANGED_EVENT, "focus"]) window.removeEventListener(e, read);
    };
  }, [models]);
  return views;
}

/** Why a model has no scores; nothing when it has some or no scores file is in use. */
const GAPS: Partial<Record<BenchModel["matched"], string>> = {
  none: "No benchmark entry for this model; pick one in Gateways, Benchmark scores",
  shared: "Two benchmark entries have this name; pick one in Gateways, Benchmark scores",
  error: "The scores file can't be used; see Gateways, Benchmark scores",
};

/** The chosen model's scores and minimums. Nothing is shown while no benchmark file is in use. */
export function ModelScores({ views, model, role }: { views: BenchViews; model: string; role: BenchRole }) {
  const v = Object.hasOwn(views.models, model) ? views.models[model] : undefined;
  const why = v?.refused[role] ?? [];
  const asks = v?.gateway[role] ?? [];
  const known = v ? scoreText(v) : "";
  const gap = v ? GAPS[v.matched] : undefined;
  if (!views.error && !known && !gap && why.length === 0 && asks.length === 0) return null;
  return (
    <div role="status" aria-label="Benchmark scores" className="flex flex-col gap-0.5 text-[11px] text-ide-dim">
      {views.error ? <span className="text-[#f48771]">{views.error}</span> : null}
      {known ? <span title="From your nexus-bench files (Gateways, Benchmark scores)">{known}</span> : null}
      {gap ? <span>{gap}</span> : null}
      {asks.length ? <span>The gateway checks: {asks.join("; ")}</span> : null}
      {why.length ? (
        <div className="text-[#cca700]">Below your minimum, so nothing would be sent:
          <ul className="list-disc pl-4">{why.map((w) => <li key={w}>{w}</li>)}</ul>
        </div>
      ) : null}
    </div>
  );
}

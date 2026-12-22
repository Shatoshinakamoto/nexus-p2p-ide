/**
 * BenchScoresPanel.tsx -- "Benchmark scores" in the Gateways view: the two nexus-bench files, this computer's class,
 * minimum scores per kind of work, and entries picked by hand (NBS-51, docs/features/benchmark-scores.md).
 *
 * Trust boundary / security:
 *  - files are chosen in the OS dialog by Rust; the page never sends a path (CWE-73);
 *  - every value is checked again in the core before it is saved and before a model is used (CWE-20, CWE-602);
 *  - a damaged settings file stops every send until the person presses Reset here (CWE-636);
 *  - names and paths are rendered as React text (CWE-79).
 */
import { useEffect, useState } from "react";
import {
  BENCH_CHANGED_EVENT, benchClearFile, benchPickFile, benchReset, benchSearch, benchSetClass, benchSetFloors, benchSetPick,
  benchStatus, gatewayCheck, type BenchFile, type BenchHit, type BenchRole, type BenchStatus,
} from "../ipc.ts";
import { BENCH_ROLES, floorFrom, floorText, isMission, unitOf, withFloor } from "../lib/benchScores.ts";
import { ModelScores, useBenchModels } from "./ModelScores.tsx";

const btn = "rounded border border-ide-line px-2 py-0.5 text-[11px] hover:bg-ide-hover disabled:opacity-50";
const field = "min-w-0 rounded border border-ide-line bg-ide-bg px-1 py-0.5 text-ide-bright";
const head = "mt-2 font-semibold text-ide-bright";
/** One empty list, so "no models" is the same value every time (the scores are read again when the list changes). */
const NO_MODELS: string[] = [];

export function BenchScoresPanel({ active, onNotice }: { active: string | null; onNotice: (t: string) => void }) {
  const [st, setSt] = useState<BenchStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [cls, setCls] = useState("");
  const [role, setRole] = useState<BenchRole>("agent");
  const [measure, setMeasure] = useState("");
  const [value, setValue] = useState("");
  const [strict, setStrict] = useState(false);
  const [models, setModels] = useState(NO_MODELS);
  const [model, setModel] = useState("");
  const [words, setWords] = useState("");
  const [hits, setHits] = useState<BenchHit[] | null>(null);
  const views = useBenchModels(models);

  const show = (s: BenchStatus) => { setSt(s); setError(""); setCls(s.hardware_class ?? ""); };
  useEffect(() => { benchStatus().then(show, (e) => setError((e as Error).message)); }, []);
  // Another gateway offers other models.
  useEffect(() => { setModels(NO_MODELS); setModel(""); setHits(null); }, [active]);

  /** Runs a change, shows the new state and tells the open model lists. */
  const change = async (f: () => Promise<BenchStatus | null>, done = "") => {
    setBusy(true);
    try {
      const s = await f();
      if (!s) return; // the person closed the file dialog
      show(s);
      window.dispatchEvent(new Event(BENCH_CHANGED_EVENT));
      if (done) onNotice(done);
    } catch (e) {
      onNotice((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const file = (kind: "scores" | "hardware", label: string, f: BenchFile) => (
    <div role="group" aria-label={label} className="mt-1">
      <div>{label}: {f.state === "ok" ? <span className="text-ide-bright">{f.models} {f.models === 1 ? "model" : "models"}, made {f.created_at?.slice(0, 10)}</span> : f.state === "off" ? "none chosen" : <span className="text-[#f48771]">{f.message}</span>}</div>
      {f.path ? <div className="truncate text-[11px] text-ide-dim" title={f.path}>{f.path}</div> : null}
      <div className="mt-0.5 flex gap-1.5">
        <button type="button" className={btn} disabled={busy} aria-label={`Choose file: ${label}`} onClick={() => void change(() => benchPickFile(kind))}>Choose file...</button>
        {f.state !== "off" ? <button type="button" className={btn} disabled={busy} aria-label={`Remove file: ${label}`} onClick={() => void change(() => benchClearFile(kind))}>Remove</button> : null}
      </div>
    </div>
  );

  // Missions can only have type minimums, because the gateway checks no benchmark for them.
  const offered = st?.measures.filter((m) => !(isMission(role) && m.kind === "benchmark")) ?? [];
  const chosen = offered.find((m) => `${m.kind}:${m.id}` === measure) ?? offered[0];
  const add = () => {
    if (!st || !chosen) return;
    const f = floorFrom(chosen, value, strict);
    if (typeof f === "string") { onNotice(f); return; }
    setValue("");
    void change(() => benchSetFloors(role, withFloor(st.floors[role] ?? [], f)), "Minimum score saved");
  };
  const listModels = async () => {
    if (!active) { onNotice("add a gateway first"); return; }
    try {
      const r = await gatewayCheck(active);
      setModels(r.models);
      setModel(r.models[0] ?? "");
    } catch (e) {
      onNotice((e as Error).message);
    }
  };
  const pick = (entry: string | null) => { setHits(null); void change(() => benchSetPick(model, entry), entry ? "Entry picked" : "Matched by name again"); };

  return (
    <section aria-label="Benchmark scores" className="mt-2 rounded border border-ide-line p-2 text-xs">
      <div className="font-semibold text-ide-bright">Benchmark scores</div>
      <p className="mt-0.5 text-[11px] text-ide-dim">Shows scores from NEXUS Engine's nexus-bench files in the model lists. With a minimum score, a model that is not good enough gets nothing from you.</p>
      {error ? (
        <div role="alert" className="mt-1 text-[#f48771]">{error}
          <div><button type="button" className={`${btn} mt-1 text-ide-bright`} disabled={busy} onClick={() => void change(benchReset, "Benchmark settings reset: no files, no minimum scores")}>Reset benchmark settings</button></div>
        </div>
      ) : null}
      {st ? (
        <>
          {file("scores", "Scores", st.scores)}
          {file("hardware", "Results per kind of computer", st.hardware)}
          <form className="mt-1 flex items-center gap-1.5" onSubmit={(e) => { e.preventDefault(); void change(() => benchSetClass(cls), "Saved this computer's class"); }}>
            <label className="flex min-w-0 flex-1 items-center gap-1.5">This computer is
              <input list="bench-classes" value={cls} maxLength={48} onChange={(e) => setCls(e.target.value)} placeholder="gpu-24g" className={`${field} flex-1`} />
            </label>
            <datalist id="bench-classes">{st.classes.map((c) => <option key={c} value={c} />)}</datalist>
            <button type="submit" className={btn} disabled={busy || cls.trim() === (st.hardware_class ?? "")}>Save class</button>
          </form>
          {st.hardware.state === "ok" && st.scores.state !== "ok" ? <p className="mt-0.5 text-[#cca700]">Choose the scores file too: only it knows the models' names.</p> : null}
          {st.hardware.state === "ok" && !st.admitted_only ? <p className="mt-0.5 text-[11px] text-ide-dim">These results come from any computer that signed one, not only from admitted ones.</p> : null}

          <div className={head}>Minimum scores</div>
          {BENCH_ROLES.every(([r]) => !st.floors[r]?.length) ? <p className="text-ide-dim">None. Every model may do every kind of work.</p> : null}
          <ul aria-label="Minimum scores">
            {BENCH_ROLES.flatMap(([r, title]) => (st.floors[r] ?? []).map((f, i, all) => {
              const text = floorText(f, st.measures);
              return (
                <li key={`${r}${text}`} className="flex items-center gap-1">
                  <span className="min-w-0 flex-1"><span className="text-ide-bright">{title}:</span> {text}</span>
                  <button type="button" className={btn} disabled={busy} aria-label={`Remove minimum for ${title}: ${text}`} onClick={() => void change(() => benchSetFloors(r, all.filter((_, j) => j !== i)), "Minimum score removed")}>Remove</button>
                </li>
              );
            }))}
          </ul>
          {st.measures.length === 0 ? <p className="text-ide-dim">Choose a file first; it says what a minimum can be set on.</p> : (
            <form className="mt-1 flex flex-wrap items-center gap-1.5" aria-label="Add a minimum score" onSubmit={(e) => { e.preventDefault(); add(); }}>
              <select aria-label="Kind of work" value={role} onChange={(e) => setRole(e.target.value as BenchRole)} className={field}>
                {BENCH_ROLES.map(([r, title]) => <option key={r} value={r}>{title}</option>)}
              </select>
              <select aria-label="Benchmark or type" value={chosen ? `${chosen.kind}:${chosen.id}` : ""} onChange={(e) => setMeasure(e.target.value)} className={field}>
                {offered.length === 0 ? <option value="">needs the Scores file</option> : null}
                {offered.map((m) => <option key={`${m.kind}:${m.id}`} value={`${m.kind}:${m.id}`}>{m.kind === "type" ? `score: ${m.title}` : m.title}</option>)}
              </select>
              <label className="flex items-center gap-1">at least
                <input aria-label="Minimum" type="number" min={0} max={chosen ? unitOf(chosen).max : undefined} step="any" value={value} onChange={(e) => setValue(e.target.value)} className={`${field} w-20`} />
                {chosen ? unitOf(chosen).label : ""}
              </label>
              {chosen?.kind === "type" ? <label className="flex items-center gap-1"><input type="checkbox" checked={strict} onChange={(e) => setStrict(e.target.checked)} />published results don't count</label> : null}
              <button type="submit" className={btn} disabled={busy || !chosen || value === ""}>Add minimum</button>
            </form>
          )}
          {isMission(role) ? <p className="mt-0.5 text-[11px] text-ide-dim">Missions run on the gateway's computers, which check no benchmark for them, so only a type score can be a minimum.</p> : null}

          <div className={head}>Which entry belongs to a model</div>
          {models.length === 0 ? <button type="button" className={btn} disabled={!active} onClick={() => void listModels()}>List this gateway's models</button> : (
            <div className="flex flex-col gap-1">
              <select aria-label="Model to match" value={model} onChange={(e) => { setModel(e.target.value); setHits(null); }} className={field}>
                {models.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
              <ModelScores views={views} model={model} role="chat" />
              {views.models[model]?.matched === "picked" ? <button type="button" className={`${btn} self-start`} disabled={busy} onClick={() => pick(null)}>Match by name again</button> : null}
              <form className="flex gap-1.5" onSubmit={(e) => { e.preventDefault(); benchSearch(words).then(setHits, (er) => onNotice((er as Error).message)); }}>
                <input aria-label="Search benchmark entries" value={words} maxLength={200} onChange={(e) => setWords(e.target.value)} placeholder="words of the model's name" className={`${field} flex-1`} />
                <button type="submit" className={btn} disabled={!words.trim()}>Search entries</button>
              </form>
              {hits?.length === 0 ? <p className="text-ide-dim">No entry has all of these words.</p> : null}
              {hits?.length ? (
                <ul aria-label="Benchmark entries found">
                  {hits.map((h) => (
                    <li key={h.entry} className="flex items-center gap-1">
                      <span className="min-w-0 flex-1 truncate" title={h.entry}>{h.name}{h.text_score === null ? "" : `, ${h.text_score} of 1000`}{h.imported ? ", published by others" : ""}</span>
                      <button type="button" className={btn} disabled={busy} aria-label={`Use the entry ${h.name}`} onClick={() => pick(h.entry)}>Use</button>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          )}
        </>
      ) : null}
    </section>
  );
}

/**
 * RunView.tsx -- the Run and test view (phase I5b, docs/features/run-and-test.md): run the project's tests with one
 * framework, or one program with its arguments, in a sandbox, and read the result (exit code, test counts, failing
 * tests, output).
 *
 * Runners: the active gateway's sandbox (I5b; the folder is sent to the linked project first, as in Missions) and
 * the local OS sandbox on this computer (I5c; a copy of the folder, no network, Landlock and seccomp on Linux, an
 * AppContainer on Windows), and a local Docker or Podman container (I5d; images from a fixed, digest-pinned list,
 * downloaded only when the person presses Get image). The runner and the command image are shared with the chat.
 *
 * Trust boundary: everything a run prints is untrusted program output. It is rendered by React as text in <pre>
 * blocks, never as HTML or links (CWE-79). Tests that end while the run goes on are shown in the test rail beside the editor
 * (SHP-8, TestRail.tsx); the verdict comes from the exit status alone. The command is split into words here and checked again in the Rust core;
 * there is no shell, so `;`, `|` or `$()` are just text for the program (CWE-78).
 * Dependencies: React, lucide-react icons.
 */
import { useEffect, useState, type SetStateAction } from "react";
import { Play } from "lucide-react";
import { containerImages, containerPrepare, FRAMEWORKS, imageFor, runnersList, runStart, splitWords, type ImageView, type RunnerView, type RunResult } from "../ipc.ts";
import { ComboInput, NumberInput, PathCombo } from "./pickers.tsx";
import { CHECK_COMMANDS, RUN_SECONDS, wholeIn } from "../lib/easy.ts";
import { railAdd, railStart, verdictOf, type RailRun } from "../lib/testRail.ts";

interface Props {
  /** The runner in use (shared with the chat's runs). */
  runner: string;
  onRunner: (r: string) => void;
  /** The image for commands on the container runner (shared with the chat's runs). */
  image: string;
  onImage: (i: string) => void;
  onNotice: (m: string) => void;
  /** Opens the Missions view, where the folder is linked to a gateway project. */
  onOpenMissions: () => void;
  /** True while the view is on screen. The view stays mounted when hidden, so the runner list is read again
   *  each time it is shown (a gateway added or a folder linked meanwhile must not leave a stale reason). */
  visible: boolean;
  /** The active gateway's id (or null): a change re-reads the runner list. */
  gatewayId: string | null;
  /** The test rail's state (SHP-8); null hides it. */
  onRail: (r: SetStateAction<RailRun | null>) => void;
}

/** Numbers runs, also across a change of folder. */
let runKey = 0;

/** Words for the stages a gateway run goes through. */
const STAGES: Record<string, string> = {
  copying_local: "Copying the folder into the sandbox…",
  sending: "Sending changed files to the project…",
  copying: "Waiting for the node's copy to be up to date…",
  running: "Running in the sandbox…",
  pulling: "Downloading the image…",
  building: "Building the image (this downloads packages and can take minutes)…",
};

/** Labels for the runners. */
const LABELS: Record<string, string> = {
  gateway: "Gateway sandbox (no network, changes not kept)",
  "local-os": "Local sandbox on this computer (no network, changes not kept)",
  container: "Local container, Docker or Podman",
  "codex-local": "Codex-style sandbox on this computer (opt-in, no network, changes not kept)",
};

export function RunView({ runner, onRunner: setRunner, image, onImage: setImage, onNotice, onOpenMissions, visible, gatewayId, onRail }: Props) {
  const [runners, setRunners] = useState<RunnerView[]>([]);
  // Which runners work now (the gateway needs a linked folder; the local sandbox needs Landlock and namespaces).
  const refresh = () => { runnersList().then(setRunners).catch((e) => onNotice((e as Error).message)); };
  // Read again when the view is shown or the active gateway changes, not only at mount (click-through 2026-11-23:
  // the gateway option kept "add a gateway in the Gateways view first" after a gateway was saved).
  useEffect(() => { if (visible) refresh(); }, [onNotice, visible, gatewayId]);
  const [kind, setKind] = useState<"tests" | "command">("tests");
  const [framework, setFramework] = useState<string>("pytest");
  const [line, setLine] = useState("");
  const [cwd, setCwd] = useState("");
  const [seconds, setSeconds] = useState("120");
  // Outside 10 to 300 the run cannot start; nothing is replaced silently by a value the person did not type.
  const timeout = wholeIn(seconds, 10, 300);
  const [stage, setStage] = useState("");
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState("");

  // Container images (phase I5d): which are on this computer, so a missing one offers Get image instead of a run.
  const [images, setImages] = useState<ImageView[]>([]);
  const loadImages = () => { containerImages().then(setImages).catch((e) => onNotice((e as Error).message)); };
  useEffect(() => { if (runner === "container") loadImages(); }, [runner]);
  const needed = imageFor(kind, framework, image);
  const neededView = images.find((i) => i.id === needed);
  const missing = runner === "container" && neededView !== undefined && !neededView.present;

  const argv = splitWords(line);
  const ready = stage === "" && !missing && timeout !== null && (kind === "tests" || argv.length > 0);

  const getImage = async () => {
    setError("");
    setStage("starting");
    try {
      await containerPrepare(needed, setStage);
      onNotice(`${neededView?.label ?? needed} is ready`);
    } catch (e) {
      const m = (e as Error).message;
      setError(m);
      onNotice(m);
    } finally {
      setStage("");
      loadImages();
    }
  };

  const start = async () => {
    if (timeout === null) return;
    setResult(null);
    setError("");
    setStage("starting");
    const key = ++runKey;
    // Late updates of a run that is no longer in the rail (closed, another folder, a newer run) change nothing.
    const update = (f: (r: RailRun) => RailRun) => onRail((r) => (r?.key === key ? f(r) : r));
    onRail(railStart(key, kind === "tests" ? framework : argv.join(" "), kind === "tests", runner !== "gateway"));
    try {
      const input = kind === "tests"
        ? { kind, framework, cwd, timeout_s: timeout }
        : { kind, argv, cwd, timeout_s: timeout };
      const r = await runStart(runner, input, (st) => setStage(runner !== "gateway" && st === "copying" ? "copying_local" : st), image, (u) => update((x) => railAdd(x, u)));
      setResult(r);
      update((x) => ({ ...x, verdict: verdictOf(r) }));
    } catch (e) {
      const m = (e as Error).message;
      setError(m);
      onNotice(m);
      update((x) => ({ ...x, verdict: { ok: false, text: `Could not run: ${m}` } }));
    } finally {
      setStage("");
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-auto px-3 pb-4">
      <label htmlFor="run-runner" className="text-xs text-ide-dim">Where to run</label>
      <select id="run-runner" value={runner} onFocus={refresh} onChange={(e) => setRunner(e.target.value)} className="rounded border border-ide-line bg-ide-bg px-1 py-1 text-ide-bright">
        {(runners.length ? runners : [{ id: "gateway", available: true, reason: "" }]).map((r) => (
          <option key={r.id} value={r.id} disabled={!r.available && r.id !== runner}>
            {LABELS[r.id] ?? r.id}{r.available ? "" : ` (${r.reason})`}
          </option>
        ))}
      </select>
      {runner === "container" ? (
        <p className="text-xs text-ide-dim">
          Runs on a copy of the folder in a throw-away container: no network, no capabilities, not root, a read-only image, and its changes are not kept. Secrets such as .env and keys are not copied. Images are Red Hat UBI 9, pinned by digest.
        </p>
      ) : runner === "local-os" ? (
        <p className="text-xs text-ide-dim">
          Runs on a copy of the folder on this computer: no network, your home folder hidden except toolchains (read only), and its changes are not kept. Secrets such as .env and keys are not copied.
        </p>
      ) : runner === "codex-local" ? (
        <p className="text-xs text-ide-dim">
          Runs in the Codex sandbox on this computer, on a copy of the folder: no network, and its changes are not kept. You switch it on in the view "Codex sandbox (opt-in)".
        </p>
      ) : (
        <p className="text-xs text-ide-dim">
          The gateway sandbox runs on a node of the linked project, on the files as they are on disk. Secrets such as .env and keys are never sent.{" "}
          <button type="button" onClick={onOpenMissions} className="underline">Link the folder in Missions</button>
        </p>
      )}

      <fieldset className="flex gap-3" aria-label="What to run">
        <label className="flex items-center gap-1"><input type="radio" name="run-kind" checked={kind === "tests"} onChange={() => setKind("tests")} />Tests</label>
        <label className="flex items-center gap-1"><input type="radio" name="run-kind" checked={kind === "command"} onChange={() => setKind("command")} />Command</label>
      </fieldset>
      {kind === "tests" ? (
        <>
          <label htmlFor="run-fw" className="text-xs text-ide-dim">Test framework</label>
          <select id="run-fw" value={framework} onChange={(e) => setFramework(e.target.value)} className="rounded border border-ide-line bg-ide-bg px-1 py-1 text-ide-bright">
            {FRAMEWORKS.map((f) => <option key={f} value={f}>{f}</option>)}
          </select>
        </>
      ) : (
        <>
          <label htmlFor="run-cmd" className="text-xs text-ide-dim">Program and arguments (no shell; "quotes" keep spaces)</label>
          <ComboInput id="run-cmd" value={line} maxLength={8000} onChange={setLine} choices={CHECK_COMMANDS} placeholder="python3 -m pytest -q" className="font-mono" />
          {runner === "container" ? (
            <>
              <label htmlFor="run-image" className="text-xs text-ide-dim">Image</label>
              <select id="run-image" value={image} onChange={(e) => setImage(e.target.value)} className="rounded border border-ide-line bg-ide-bg px-1 py-1 text-ide-bright">
                {(images.length ? images : [{ id: "python", label: "Python 3.12 (UBI 9)", present: true, get: "pull" as const }]).map((i) => (
                  <option key={i.id} value={i.id}>{i.label}{i.present ? "" : " (not on this computer yet)"}</option>
                ))}
              </select>
            </>
          ) : null}
        </>
      )}
      {missing && neededView ? (
        <div className="flex flex-col gap-1 rounded border border-ide-line p-2 text-xs">
          <p>{neededView.label} is not on this computer yet. {neededView.get === "build" ? "Building it downloads the UBI 9 base and Rust packages." : "Getting it downloads the pinned image."}</p>
          <button type="button" disabled={stage !== ""} onClick={() => void getImage()} className="self-start rounded border border-ide-line px-2 py-1 text-ide-bright disabled:opacity-50">
            Get image
          </button>
        </div>
      ) : null}
      <div className="flex gap-2">
        <label className="flex min-w-0 flex-1 flex-col text-xs text-ide-dim">Folder (from the root)
          <PathCombo aria-label="Folder to run in" folders root value={cwd} maxLength={1000} onChange={setCwd} placeholder="(root)" className="text-sm" />
        </label>
        <label className="flex w-28 flex-col text-xs text-ide-dim">Time limit (s)
          <NumberInput aria-label="Time limit in seconds" min={10} max={300} step={30} choices={RUN_SECONDS} value={seconds} onChange={setSeconds} aria-invalid={timeout === null} className="text-sm" />
        </label>
      </div>
      {timeout === null ? <p role="alert" className="text-xs text-[#f48771]">The time limit is a number from 10 to 300.</p> : null}
      <button type="button" disabled={!ready} onClick={() => void start()} className="flex items-center justify-center gap-1 rounded bg-ide-accent px-3 py-1 text-white disabled:opacity-50">
        <Play size={14} aria-hidden />{kind === "tests" ? `Run ${framework} tests` : "Run command"}
      </button>
      {stage ? <p role="status" className="text-xs text-ide-dim">{STAGES[stage] ?? "Starting…"}</p> : null}
      {error ? <p role="alert" className="text-xs text-[#f48771]">{error}</p> : null}

      {result ? (
        <section aria-label="Run result" className="flex flex-col gap-1">
          <p role="status" className={verdictOf(result).ok ? "text-[#89d185]" : "text-[#f48771]"}>{verdictOf(result).text}</p>
          <p className="text-xs text-ide-dim">{result.summary}{result.place ? ` · on ${result.place}` : ""} · {(result.duration_ms / 1000).toFixed(1)} s</p>
          {result.tests ? (
            <p className="text-xs text-ide-bright">{result.summary.startsWith("run_tests go") ? "Packages" : "Tests"}: {result.tests.passed} passed, {result.tests.failed} failed, {result.tests.skipped} skipped</p>
          ) : null}
          {result.tests?.failures.length ? (
            <ul aria-label="Failing tests" className="text-xs text-[#f48771]">
              {result.tests.failures.map((f) => <li key={f} className="truncate font-mono" title={f}>{f}</li>)}
            </ul>
          ) : null}
          {result.left_out ? <p className="break-words text-xs text-[#cca700]">{result.left_out}</p> : null}
          {result.truncated ? <p className="text-xs text-ide-dim">The output was cut to its limit.</p> : null}
          <div className="text-xs text-ide-dim">Output</div>
          <pre aria-label="Standard output" className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded bg-ide-bg p-2 font-mono text-xs">{result.stdout || "(nothing)"}</pre>
          {result.stderr ? (
            <>
              <div className="text-xs text-ide-dim">Errors</div>
              <pre aria-label="Error output" className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-ide-bg p-2 font-mono text-xs">{result.stderr}</pre>
            </>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}

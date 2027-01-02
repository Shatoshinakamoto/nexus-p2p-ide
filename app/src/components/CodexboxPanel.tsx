/**
 * CodexboxPanel.tsx -- the Codex-style local sandbox page (roadmap M8 macOS sandbox and M12 Codex runner,
 * docs/features/codex-local-sandbox.md).
 *
 * Purpose: turns the "Codex sandbox on this computer" runner on or off and pins its Linux helper (absolute path and
 * SHA-256). On a Mac it uses Apple's sandbox-exec and needs no helper. Once on, "codex-local" appears in
 * Run and test under "Where to run". Also builds the flow-settings text for the Codex backends nodes may use.
 *
 * OPT-IN: OFF by default. The core re-checks the pin (link, owner rights, not inside the folder, hash) on every run.
 * Trust boundary: all values go through ipc.ts to the Rust core; answers are fixed sentences shown as text (CWE-209, CWE-79).
 * Dependencies: React.
 */
import { useEffect, useState } from "react";
import { codexboxBackendsBody, codexboxGet, codexboxSet, type CodexboxSettings, type CodexboxView } from "../ipc.ts";
import { codexProblem } from "../lib/devorch.ts";
import { ProgramInput } from "./pickers.tsx";

const input = "w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright placeholder:text-ide-dim";
const btn = "rounded bg-ide-accent px-2 py-1 text-white disabled:opacity-50";

interface Props { onNotice: (m: string) => void }

export function CodexboxPanel({ onNotice }: Props) {
  const [view, setView] = useState<CodexboxView | null>(null);
  const [draft, setDraft] = useState<CodexboxSettings | null>(null);
  const [linux, setLinux] = useState<string[]>([]);
  const [windows, setWindows] = useState<string[]>([]);
  const [body, setBody] = useState("");
  const fail = (e: unknown) => onNotice((e as Error).message);
  const take = (v: CodexboxView) => { setView(v); setDraft(v.settings); };
  useEffect(() => { codexboxGet().then(take).catch((e) => onNotice((e as Error).message)); }, [onNotice]);

  if (!view || !draft) return <p className="px-3 text-ide-dim">Loading.</p>;
  const problem = codexProblem(draft);
  const toggle = (list: string[], set: (l: string[]) => void, name: string) =>
    set(list.includes(name) ? list.filter((n) => n !== name) : [...list, name]);
  const macOnly = view.availability.backend === "seatbelt";

  return (
    <div className="flex flex-col gap-2 px-3 text-xs">
      <p className="text-ide-dim">
        Optional. Runs tests and commands in a Codex-style sandbox on this computer (no network, a copy of the folder).
        Off until you turn it on.
      </p>
      <label className="flex items-center gap-2 text-ide-bright">
        <input type="checkbox" aria-label="Turn the Codex sandbox on" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
        Turn the Codex sandbox on
      </label>
      {macOnly ? (
        <p className="text-ide-dim">This Mac uses Apple's sandbox-exec; no helper file is needed.</p>
      ) : (
        <fieldset className="flex flex-col gap-1" disabled={!draft.enabled}>
          <legend className="text-ide-dim">Linux helper (pinned)</legend>
          <ProgramInput name="Helper" path={draft.helper_path} sha256={draft.helper_sha256} placeholder="/absolute/path/to/p2p-codexbox-linux" className={input} onChange={(p) => setDraft({ ...draft, helper_path: p.path, helper_sha256: p.sha256 })} onProblem={onNotice} />
        </fieldset>
      )}
      {problem && <p role="alert" className="text-red-400">{problem}</p>}
      <button type="button" className={`${btn} self-start`} disabled={problem !== ""} onClick={() => codexboxSet(draft).then((v) => { take(v); onNotice("Codex sandbox settings saved"); }).catch(fail)}>Save</button>
      <p role="status" className={view.availability.available ? "text-ide-bright" : "text-ide-dim"}>
        {view.availability.available ? "Ready: choose codex-local in Run and test." : `Not available: ${view.availability.reason}`}
      </p>

      <section aria-label="Backends on nodes" className="flex flex-col gap-1">
        <h3 className="font-semibold text-ide-bright">Codex backends on nodes</h3>
        <p className="text-ide-dim">Narrowing only: the gateway still applies its own list. Leave empty for the gateway's default.</p>
        <div className="text-ide-dim">Linux nodes</div>
        {view.linux_backends.map((b) => <label key={b} className="flex items-center gap-2"><input type="checkbox" checked={linux.includes(b)} onChange={() => toggle(linux, setLinux, b)} />{b}</label>)}
        <div className="text-ide-dim">Windows nodes</div>
        {view.windows_backends.map((b) => <label key={b} className="flex items-center gap-2"><input type="checkbox" checked={windows.includes(b)} onChange={() => toggle(windows, setWindows, b)} />{b}</label>)}
        <button type="button" className={`${btn} self-start`} onClick={() => codexboxBackendsBody(linux, windows).then((b) => setBody(JSON.stringify(b, null, 2))).catch(fail)}>Show flow settings</button>
        {body && <pre className="whitespace-pre-wrap break-all rounded bg-ide-bg p-1 text-ide-bright">{body}</pre>}
      </section>
    </div>
  );
}

/**
 * McpToolsPanel.tsx -- read-only "MCP tools in NEXUS Proxy" panel under the NEXUS Proxy card (HX-17).
 *
 * Purpose: lists the MCP tools the local NEXUS Proxy's MCP-NX layer knows (server, name, purpose, side-effect class,
 * parameter names), grouped by server and filterable by class. First step toward MCP-NX as an optional agent tool
 * source; this panel only reads. Docs: docs/features/mcp-nx-tools.md; plan docs/roadmap/HYBRID-IDE-ADE-PLAN.md.
 *
 * Security:
 *   - Read-only: there is no Run button and no tool call is built from this list (OWASP LLM06, NIST AC-6).
 *   - Loaded only when the person presses "Show" (no background polling of the proxy).
 *   - All values are React text, never HTML (CWE-79); Rust already allow-listed names and capped every field.
 *   - Destructive tools are labelled so the person sees which ones could change or delete things.
 */
import { useState } from "react";
import { mcpToolsList, type McpTool, type McpToolsView } from "../ipc.ts";

const btn = "rounded border border-ide-line px-2 py-0.5 text-[11px] hover:bg-ide-hover disabled:opacity-50";
const classWords: Record<McpTool["class"], string> = { readonly: "reads only", write: "can change things", destructive: "can delete things" };

export function McpToolsPanel() {
  const [view, setView] = useState<McpToolsView | null>(null);
  const [cls, setCls] = useState<"" | McpTool["class"]>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = async (c: "" | McpTool["class"]) => {
    setBusy(true);
    setError("");
    try {
      setView(await mcpToolsList(c === "" ? undefined : c));
    } catch (e) {
      setError((e as Error).message ?? String(e));
    } finally {
      setBusy(false);
    }
  };

  // Group by server, keeping the proxy's order.
  const groups = new Map<string, McpTool[]>();
  if (view?.kind === "shown") for (const t of view.tools) groups.set(t.server, [...(groups.get(t.server) ?? []), t]);

  return (
    <section aria-label="MCP tools in NEXUS Proxy" className="mt-2 rounded border border-ide-line/60 px-2 py-1.5 text-[11px]" data-testid="mcp-tools">
      <div className="flex items-center gap-1.5">
        <span className="font-medium text-ide-bright">MCP tools in NEXUS Proxy</span>
        <select
          aria-label="Tool class"
          className="ml-auto rounded border border-ide-line bg-ide-bg px-1 text-[11px]"
          value={cls}
          disabled={busy}
          onChange={(e) => {
            const c = e.target.value as "" | McpTool["class"];
            setCls(c);
            if (view) void load(c);
          }}
        >
          <option value="">All</option>
          <option value="readonly">Read only</option>
          <option value="write">Write</option>
          <option value="destructive">Destructive</option>
        </select>
        <button type="button" className={btn} disabled={busy} onClick={() => void load(cls)}>
          {busy ? "Reading..." : view ? "Refresh" : "Show"}
        </button>
      </div>
      <p className="mt-0.5 text-ide-dim">This panel only lists the tools. The assistant can use the read-only ones when NEXUS tools is on in the chat, and each use asks you first.</p>
      {view?.kind === "off" ? <p className="mt-1">MCP-NX is off. Start NEXUS Proxy with NEXUS_MCP_NX=1 to list its tools.</p> : null}
      {view?.kind === "needs_desktop" ? <p className="mt-1">This proxy keeps its tool list private. Open NEXUS Desktop to see it.</p> : null}
      {view?.kind === "unavailable" ? <p className="mt-1 text-ide-dim">Not available: NEXUS Proxy is not running or is older than this list (needs nexus-engine e79c9bb3).</p> : null}
      {view?.kind === "shown" ? (
        <div className="mt-1 space-y-1">
          <p>
            {view.total === 0 ? "No tools registered." : `${view.total} ${view.total === 1 ? "tool" : "tools"}`}
            {view.truncated ? ` · showing the first ${view.tools.length}` : ""}
          </p>
          {[...groups].map(([server, tools]) => (
            <div key={server}>
              <p className="text-ide-bright">{server}</p>
              <ul className="ml-3 list-disc">
                {tools.map((t) => (
                  <li key={`${server}/${t.name}`} data-class={t.class}>
                    <span className="text-ide-bright">{t.name}</span>
                    <span className={t.class === "destructive" ? " text-[#f48771]" : " text-ide-dim"}> ({classWords[t.class]})</span>
                    {t.description ? ` · ${t.description}` : ""}
                    {t.params.length ? <span className="text-ide-dim"> · takes {t.params.join(", ")}</span> : null}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      ) : null}
      {error ? <p role="alert" className="mt-1 text-[#f48771]">{error}</p> : null}
    </section>
  );
}

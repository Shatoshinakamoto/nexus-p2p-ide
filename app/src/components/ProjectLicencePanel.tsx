/**
 * ProjectLicencePanel.tsx -- read-only "Allowed model licences" for the linked gateway project (HX-9 / I8b).
 *
 * Purpose: show which model licences, required properties and uses the project accepts, before a chat or mission is
 * refused with licence_denied / licence_unknown. Data: P2P-AI `GET /v1/projects/{id}/licence` (the same effective set
 * routing applies). Docs: docs/features/licence-awareness.md.
 *
 * Security: display only (no switches; the gateway enforces and the project's flow file is where it changes, NIST
 * AC-6). Loaded when the person presses Show. Values passed Rust allow-lists (core/src/licence.rs) and render as React
 * text (CWE-79). The IDE makes no legal claim; it repeats what the gateway reports.
 */
import { useState } from "react";
import {
  projectLicence,
  workspaceDetectLicence,
  workspaceProjectLicenceHeaderSet,
  type ProjectLicence,
  type WorkspaceDetection,
} from "../ipc.ts";
import { detectionHeadline, detectionSourcesLine } from "../lib/projectLicence.ts";

const btn = "rounded border border-ide-line px-2 py-0.5 text-[11px] hover:bg-ide-hover disabled:opacity-50";

/** "apache-2.0 (Apache-2.0: permissive, attribution)" when the registry names it. */
function label(id: string, p: ProjectLicence): string {
  const r = p.registry.find((e) => e.id === id);
  return r ? `${id} (${r.spdx}${r.flags.length ? `: ${r.flags.join(", ")}` : ""})` : id;
}

export function ProjectLicencePanel() {
  const [p, setP] = useState<ProjectLicence | null>(null);
  const [det, setDet] = useState<WorkspaceDetection | null>(null);
  const [sendSpdx, setSendSpdx] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const load = async () => {
    setBusy(true);
    setError("");
    try { setP(await projectLicence()); } catch (e) { setError((e as Error).message ?? String(e)); } finally { setBusy(false); }
  };
  const detect = async () => {
    setBusy(true);
    setError("");
    try { setDet(await workspaceDetectLicence()); } catch (e) { setError((e as Error).message ?? String(e)); } finally { setBusy(false); }
  };
  const toggleSpdx = async (checked: boolean) => {
    setError("");
    try {
      const next = await workspaceProjectLicenceHeaderSet(checked && det?.spdx ? det.spdx : null);
      setSendSpdx(next);
    } catch (e) {
      setError((e as Error).message ?? String(e));
    }
  };
  const list = (xs: string[], none: string) => (xs.length ? xs.map((x) => label(x, p!)).join(", ") : none);
  return (
    <div className="flex flex-col gap-2 text-xs">
      <section aria-label="Allowed model licences" className="flex flex-col gap-1 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-ide-bright">Allowed model licences</span>
          <button type="button" className={`ml-auto ${btn}`} disabled={busy} onClick={() => void load()}>{busy ? "Reading…" : p ? "Refresh" : "Show"}</button>
        </div>
        {p ? (
          p.active ? (
            <div className="space-y-0.5">
              <p>Accepted: {list(p.accepted_licences, "none listed")}</p>
              {p.required_licences.length ? <p>Required licences: {list(p.required_licences, "")}</p> : null}
              <p>Must allow: {p.required_flags.length ? p.required_flags.join(", ") : "nothing extra"}</p>
              <p>Uses: {p.uses.length ? p.uses.join(", ") : "none listed"}{p.redistribute ? " · redistribution needed" : ""}</p>
              <p>Unknown licences: {p.allow_unknown ? "allowed" : "refused"}</p>
            </div>
          ) : (
            <p className="text-ide-dim">This project has no licence settings. The gateway's built-in rules still apply: unknown licences are refused, and models whose licence forbids it are not served on shared networks.</p>
          )
        ) : null}
        <p className="text-ide-dim">Read only. Change it in the project's flow file; the gateway enforces it.</p>
      </section>
      <section aria-label="Workspace project licence" className="flex flex-col gap-1 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-semibold text-ide-bright">Workspace licence (checked on this computer)</span>
          <button type="button" className={`ml-auto ${btn}`} disabled={busy} onClick={() => void detect()}>Detect folder</button>
        </div>
        {det ? (
          <div className="space-y-0.5 rounded border border-ide-line p-1.5">
            <p className="text-ide-bright">{detectionHeadline(det)}</p>
            <p className="text-ide-dim">{det.summary}</p>
            <p className="text-ide-dim">{detectionSourcesLine(det)}</p>
            <label className="flex items-center gap-1.5 pt-0.5">
              <input
                type="checkbox"
                aria-label="Send only SPDX id with chat"
                disabled={!det.spdx}
                checked={Boolean(det.spdx && sendSpdx === det.spdx)}
                onChange={(e) => void toggleSpdx(e.target.checked)}
              />
              <span>Send only SPDX id (X-P2P-Project-License) with chat</span>
            </label>
          </div>
        ) : null}
      </section>
      {error ? <p role="alert" className="text-[#f48771]">{error}</p> : null}
    </div>
  );
}

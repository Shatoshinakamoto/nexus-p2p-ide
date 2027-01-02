/**
 * CommunityPanel.tsx -- the Community view: search the community sharing hub, read an item, install it (CSH-23).
 *
 * Purpose: lists hub items on the active gateway (search, kind, category, verified-only, mature switch), shows one
 * item's checked manifest (summary, licence, publisher, files, README as plain text) and its install plan, and installs
 * workspace kinds (skill, prompt, workflow, quorum, router, mcp) as text files into .nexus/community/ of the open
 * folder. Other kinds (LoRA, models, packs) say "open in NEXUS". The Publish tab is PublishPanel.tsx. Docs: docs/features/community-panel.md.
 *
 * Security:
 *   - Every value is React text, never HTML; the README is shown as plain preformatted text (CWE-79). No remote
 *     images or links are loaded (CSH-D10).
 *   - The signature and CID are checked in Rust before anything is shown as an item (CWE-345); the install command
 *     fetches and checks the manifest again itself, so this view only passes the CID.
 *   - Install only on a click; scripts need an explicit tick; nothing is run (OWASP LLM06, NIST AC-6).
 *   - Mature items stay hidden unless the person turns the switch on (owner rule D10).
 */
import { useState } from "react";
import { CommunityLineage } from "./CommunityLineage.tsx";
import { CommunityScores } from "./CommunityScores.tsx";
import { PublishPanel } from "./PublishPanel.tsx";
import { communityInstall, communityItem, communitySearch, type CommunityItem, type HubItem } from "../ipc.ts";
import { ComboInput } from "./pickers.tsx";
import { HUB_CATEGORIES } from "../lib/easy.ts";

const btn = "rounded border border-ide-line px-2 py-0.5 text-[11px] hover:bg-ide-hover disabled:opacity-50";
const KINDS = ["", "quorum", "lora", "skill", "router", "settings", "mcp", "prompt", "runtime", "embodied-pack", "nxdb-pack", "model", "workflow", "dataset", "collection"];

/** Human size, for display only. */
function size(n: number): string {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} GB`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

export function CommunityPanel({ hasFolder, onNotice }: { hasFolder: boolean; onNotice: (m: string) => void }) {
  const [tab, setTab] = useState<"browse" | "publish">("browse");
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  const [category, setCategory] = useState("");
  const [verifiedOnly, setVerifiedOnly] = useState(false);
  const [mature, setMature] = useState(false);
  const [items, setItems] = useState<HubItem[] | null>(null);
  const [open, setOpen] = useState<CommunityItem | null>(null);
  const [scriptsOk, setScriptsOk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try { await f(); } catch (e) { setError((e as Error).message ?? String(e)); } finally { setBusy(false); }
  };
  const search = () => run(async () => {
    setOpen(null);
    setItems(await communitySearch({ text: text.trim(), kind, category: category.trim().toLowerCase(), verified_only: verifiedOnly, mature, offset: 0 }));
  });
  const show = (cid: string) => run(async () => { setScriptsOk(false); setOpen(await communityItem(cid)); });
  const install = () => run(async () => {
    if (!open) return;
    const r = await communityInstall(open.manifest.cid, scriptsOk);
    if (r) onNotice(`Installed ${r.files.length} file(s) to ${r.target}${r.skipped_binary.length ? `, ${r.skipped_binary.length} binary file(s) left out` : ""}`);
  });

  const tabs = (
    <div role="group" aria-label="Community sections" className="flex gap-1">
      <button type="button" aria-pressed={tab === "browse"} className={`${btn} ${tab === "browse" ? "bg-ide-hover" : ""}`} onClick={() => setTab("browse")}>Browse</button>
      <button type="button" aria-pressed={tab === "publish"} className={`${btn} ${tab === "publish" ? "bg-ide-hover" : ""}`} onClick={() => setTab("publish")}>Publish</button>
    </div>
  );
  if (tab === "publish") {
    return (
      <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3 pb-3 text-[12px]">
        {tabs}
        <PublishPanel hasFolder={hasFolder} onNotice={onNotice} />
      </div>
    );
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3 pb-3 text-[12px]">
      {tabs}
      <p className="text-ide-dim">Community items shared on the active gateway's hub. The list is shown as the gateway sends it. When you open an item, its signature is checked first.</p>
      <form className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void search(); }}>
        <input aria-label="Search text" value={text} maxLength={200} onChange={(e) => setText(e.target.value)} placeholder="Search skills, quorums, LoRAs…" className="rounded border border-ide-line bg-ide-bg px-2 py-1" />
        <div className="flex gap-1">
          <select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)} className="flex-1 rounded border border-ide-line bg-ide-bg px-1">
            {KINDS.map((k) => <option key={k} value={k}>{k === "" ? "All kinds" : k}</option>)}
          </select>
          <ComboInput choices={HUB_CATEGORIES} aria-label="Category" value={category} maxLength={64} onChange={setCategory} placeholder="category" className="max-w-40" />
        </div>
        <label className="flex items-center gap-1"><input type="checkbox" checked={verifiedOnly} onChange={(e) => setVerifiedOnly(e.target.checked)} />Verified publishers only</label>
        <label className="flex items-center gap-1"><input type="checkbox" checked={mature} onChange={(e) => setMature(e.target.checked)} />Show mature (18+) items</label>
        <button type="submit" disabled={busy} className={btn}>Search</button>
      </form>
      {error && <p role="alert" className="text-red-400">{error}</p>}
      {open ? (
        <section aria-label="Item" className="flex flex-col gap-1">
          <button type="button" className={`${btn} self-start`} onClick={() => setOpen(null)}>Back to results</button>
          <h3 className="font-semibold text-ide-bright">{open.manifest.title || open.manifest.name} <span className="text-ide-dim">{open.manifest.version}</span></h3>
          <p>{open.manifest.summary}</p>
          <p className="text-ide-dim">{open.manifest.kind} · {open.manifest.licence} · publisher {open.manifest.publisher.slice(0, 16)}… · {open.manifest.hybrid ? "hybrid signature (post-quantum half checked by NEXUS)" : "Ed25519 signature"} checked</p>
          <CommunityScores cid={open.manifest.cid} kind={open.manifest.kind} />
          {(open.manifest.kind === "lora" || open.manifest.kind === "model") && <CommunityLineage cid={open.manifest.cid} />}
          {open.plan.warnings.map((w) => <p key={w} className="text-amber-400">{w}</p>)}
          {open.plan.opens_in === "workspace" ? (
            <>
              <p>Installs to <code>{open.plan.target}</code> in the open folder. Pick the package folder NEXUS fetched; every file's hash is checked first.</p>
              {open.plan.needs_script_ok && <label className="flex items-center gap-1"><input type="checkbox" checked={scriptsOk} onChange={(e) => setScriptsOk(e.target.checked)} />I understand it contains scripts (they are copied, never run)</label>}
              <button type="button" className={`${btn} self-start`} disabled={busy || !hasFolder || (open.plan.needs_script_ok && !scriptsOk)} onClick={() => void install()}>{hasFolder ? "Install…" : "Open a folder to install"}</button>
            </>
          ) : <p>This kind opens in NEXUS (Swarm page, Community share): fetch it there.</p>}
          <h4 className="mt-1 font-semibold">Files</h4>
          <ul>{open.manifest.files.map((f) => <li key={f.path}><code>{f.path}</code> <span className="text-ide-dim">{size(f.bytes)}</span></li>)}</ul>
          {open.manifest.readme && <><h4 className="mt-1 font-semibold">README (file in the package)</h4><pre className="whitespace-pre-wrap break-words rounded bg-ide-bg p-2">{open.manifest.readme}</pre></>}
        </section>
      ) : items && (
        <ul aria-label="Results" className="flex flex-col gap-1">
          {items.length === 0 && <li className="text-ide-dim">Nothing found.</li>}
          {items.map((i) => (
            <li key={i.cid}>
              <button type="button" onClick={() => void show(i.cid)} className="w-full rounded border border-ide-line p-2 text-left hover:bg-ide-hover">
                <span className="font-semibold text-ide-bright">{i.title || i.name}</span> <span className="text-ide-dim">{i.kind} {i.version}{i.verified_publisher ? " · verified" : ""}{i.providers ? ` · ${i.providers} provider(s)` : ""}</span>
                <span className="block">{i.summary}</span>
                {i.categories.length > 0 && <span className="block text-ide-dim">{i.categories.join(", ")}</span>}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

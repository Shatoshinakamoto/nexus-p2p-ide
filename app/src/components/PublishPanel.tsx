/**
 * PublishPanel.tsx -- the Publish tab of the Community view: make a signed package from the open folder (CSH-23).
 *
 * Security references: CWE-79, CWE-200, CWE-352, CWE-532, CWE-602; NIST SP 800-53 AC-6, SI-10; OWASP LLM06.
 *
 * Purpose: three steps. (1) A form: folder or files, kind, name, version, texts, licence, categories. (2) The redaction
 * review of a signed draft: what was cleaned or still needs reading, by rule, file and line. (3) After the person ticks and
 * confirms, the finished package folder, with a separate button that lists it on the active gateway's hub.
 * Docs: docs/features/community-panel.md.
 *
 * Security:
 *   - Nothing is sent before the "List on ..." button, which names the gateway and says what is sent.
 *   - Findings hold a rule, file and line; the text itself never reaches this page (CWE-532).
 *   - Every value is React text, never HTML (CWE-79). Rust checks every field again (CWE-602); the program and the files
 *     are chosen in OS dialogs or named by relative path, checked in Rust.
 */
import { useEffect, useState } from "react";
import { publishConfirm, publishDiscard, publishList, publishPick, publishReview, publishStatus, publishTool, type PublishForm, type PublishReview, type PublishStatus } from "../ipc.ts";
import { ComboInput } from "./pickers.tsx";
import { HUB_CATEGORIES, LICENCES, VERSIONS, type Choice } from "../lib/easy.ts";

const btn = "rounded border border-ide-line px-2 py-0.5 text-[11px] hover:bg-ide-hover disabled:opacity-50";
const input = "rounded border border-ide-line bg-ide-bg px-2 py-1";
const KINDS = ["skill", "prompt", "workflow", "quorum", "router", "mcp"];
const EMPTY: PublishForm = { sources: [], kind: "skill", name: "", version: "1.0.0", title: "", summary: "", licence: "", categories: [], mature: false, pq: true };
const STATE = { removed: "removed", check: "read this yourself", blocked: "must be fixed" } as const;

export function PublishPanel({ hasFolder, onNotice }: { hasFolder: boolean; onNotice: (m: string) => void }) {
  const [status, setStatus] = useState<PublishStatus | null>(null);
  const [form, setForm] = useState<PublishForm>(EMPTY);
  const [sources, setSources] = useState("");
  const [categories, setCategories] = useState("");
  const [review, setReview] = useState<PublishReview | null>(null);
  const [read, setRead] = useState(false);
  const [listed, setListed] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try { await f(); } catch (e) { setError((e as Error).message ?? String(e)); } finally { setBusy(false); }
  };
  useEffect(() => { void run(async () => setStatus(await publishStatus())); }, []);

  const set = (p: Partial<PublishForm>) => setForm((f) => ({ ...f, ...p }));
  const pick = (files: boolean) => run(async () => {
    const r = await publishPick(files);
    if (r.length) setSources(r.join("\n"));
  });
  const makeDraft = () => run(async () => {
    setRead(false);
    const list = (s: string, sep: RegExp) => s.split(sep).map((x) => x.trim()).filter(Boolean);
    setReview(await publishReview({ ...form, title: form.title.trim(), summary: form.summary.trim(), licence: form.licence.trim(), sources: list(sources, /\n/), categories: list(categories, /,/) }));
  });
  const discard = () => run(async () => {
    if (review) await publishDiscard(review.id);
    setReview(null);
  });
  const confirm = () => run(async () => {
    if (!review) return;
    const p = await publishConfirm(review.id);
    setReview(null);
    setStatus(await publishStatus());
    onNotice(`Signed package ${p.name} ${p.version} made. It is only on this computer until you list it.`);
  });
  const list = (cid: string) => run(async () => {
    if (!status?.gateway) return;
    const { id, name } = status.gateway;
    try {
      await publishList(cid, id);
    } catch (e) {
      // The gateway may have changed in another view: show the current one before the next click.
      setStatus(await publishStatus());
      throw e;
    }
    setListed((l) => [...l, cid]);
    onNotice(`Listed on ${name}.`);
  });

  const text = (label: string, key: "name" | "version" | "title" | "summary" | "licence", max: number, hint: string, choices: readonly Choice[] = []) => (
    <label className="flex flex-col">{label}
      <ComboInput aria-label={label} value={form[key]} maxLength={max} placeholder={hint} choices={choices} onChange={(t) => set({ [key]: t })} />
    </label>
  );

  return (
    <>
      <p className="text-ide-dim">Make a signed community package from the open folder. Your files are copied, cleaned of keys and personal details, and shown to you first. They are signed with your publisher key in <code>~/.nexus/share-keys</code>, made on first use. Nothing is sent until you list it.</p>
      {error && <p role="alert" className="text-red-400">{error}</p>}
      {status && (
        <section aria-label="Packing program" className="flex flex-col gap-1">
          {status.tool ? (
            <p className="break-all text-ide-dim">Packing with <code>{status.tool.path}</code> ({status.tool.origin === "setting" ? "chosen by you" : "found on PATH"})</p>
          ) : (
            <div role="status" className="text-amber-400">
              <p>{status.problem}. Publishing needs it.</p>
              <p>nexus-share is part of NEXUS. In a nexus-engine checkout run <code>cargo build --release -p nexus-share</code>, then put <code>target/release/nexus-share</code> on your PATH or choose it here.</p>
            </div>
          )}
          <div className="flex gap-1">
            <button type="button" className={btn} disabled={busy} onClick={() => void run(async () => setStatus(await publishTool(false)))}>Choose nexus-share…</button>
            {status.chosen && <button type="button" className={btn} disabled={busy} onClick={() => void run(async () => setStatus(await publishTool(true)))}>Use PATH instead</button>}
          </div>
        </section>
      )}
      {review ? (
        <section aria-label="Redaction review" className="flex flex-col gap-1">
          <h3 className="font-semibold text-ide-bright">{review.manifest.title} <span className="text-ide-dim">{review.manifest.kind} {review.manifest.version} · {review.manifest.licence}</span></h3>
          <p>{review.removed === 0 ? "No keys or personal details were found." : `${review.removed} place(s) were cleaned in the copy. Your own files are unchanged.`} The search is automatic and can miss things: read your files before you share them.</p>
          {review.findings.length > 0 && (
            <ul aria-label="Findings">{review.findings.map((f, i) => (
              <li key={i} className={f.state === "blocked" ? "text-red-400" : f.state === "check" ? "text-amber-400" : undefined}>
                <code>{f.path}{f.line === null ? "" : `:${f.line}`}</code> {f.rule}{f.count > 1 ? ` (${f.count})` : ""} · {STATE[f.state]}
              </li>
            ))}</ul>
          )}
          {review.left_out.length > 0 && <p className="text-ide-dim">Hidden files are not taken: {review.left_out.join(", ")}</p>}
          <h4 className="mt-1 font-semibold">Files in the package</h4>
          <ul>{review.manifest.files.map((f) => <li key={f.path}><code>{f.path}</code> <span className="text-ide-dim">{f.bytes} B</span></li>)}</ul>
          <p className="break-words text-ide-dim">Signed with your key {review.manifest.publisher.slice(0, 16)}…{review.manifest.hybrid ? " (hybrid, post-quantum half checked by nexus-share)" : ""}. Signature and every file's hash were checked by the IDE.</p>
          {review.manifest.contains_scripts && <p className="text-amber-400">It contains scripts or commands; the listing will say so.</p>}
          {review.blocked ? (
            <p role="status" className="text-red-400">A key or token is still in the files. Remove it from your files and review again.</p>
          ) : (
            <label className="flex items-center gap-1"><input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />I have read this list and want to share these files</label>
          )}
          <div className="flex gap-1">
            <button type="button" className={btn} disabled={busy || review.blocked || !read} onClick={() => void confirm()}>Make package</button>
            <button type="button" className={btn} disabled={busy} onClick={() => void discard()}>Discard draft</button>
          </div>
        </section>
      ) : (
        <form aria-label="Publish form" className="flex flex-col gap-1" onSubmit={(e) => { e.preventDefault(); void makeDraft(); }}>
          <label className="flex flex-col">Folder or files (one per line, inside the open folder)
            <textarea value={sources} rows={3} onChange={(e) => setSources(e.target.value)} placeholder="skills/my-skill" className={input} />
          </label>
          <div className="flex gap-1">
            <button type="button" className={btn} disabled={busy || !hasFolder} onClick={() => void pick(false)}>Pick folder…</button>
            <button type="button" className={btn} disabled={busy || !hasFolder} onClick={() => void pick(true)}>Pick files…</button>
          </div>
          <label className="flex flex-col">Package kind
            <select value={form.kind} onChange={(e) => set({ kind: e.target.value })} className={input}>{KINDS.map((k) => <option key={k} value={k}>{k}</option>)}</select>
          </label>
          {text("Name", "name", 64, "my-skill")}
          {text("Version", "version", 20, "1.0.0", VERSIONS)}
          {text("Title", "title", 120, "Shown in the hub")}
          {text("Summary", "summary", 500, "What it does, in one or two sentences")}
          {text("Licence", "licence", 128, "SPDX id, for example Apache-2.0", LICENCES)}
          <label className="flex flex-col">Categories (comma separated, optional)
            <ComboInput multi aria-label="Categories (comma separated, optional)" value={categories} maxLength={300} onChange={setCategories} choices={HUB_CATEGORIES} placeholder="skills/code-review" />
          </label>
          <label className="flex items-center gap-1"><input type="checkbox" checked={form.mature} onChange={(e) => set({ mature: e.target.checked })} />Mature (18+) content</label>
          <label className="flex items-center gap-1"><input type="checkbox" checked={form.pq} onChange={(e) => set({ pq: e.target.checked })} />Add a post-quantum signature</label>
          <button type="submit" className={btn} disabled={busy || !hasFolder || !status?.tool}>{busy ? "Working…" : hasFolder ? "Review package" : "Open a folder first"}</button>
        </form>
      )}
      {!review && status && status.published.length > 0 && (
        <section aria-label="My packages" className="flex flex-col gap-1">
          <h3 className="font-semibold text-ide-bright">My packages on this computer</h3>
          <p className="text-ide-dim">Listing sends the signed manifest (name, texts, file names, sizes and your public key) to the gateway, where others can see it. The files themselves stay here until you seed the folder in NEXUS.</p>
          <ul className="flex flex-col gap-1">{status.published.map((p) => (
            <li key={p.cid} className="rounded border border-ide-line p-2">
              <span className="font-semibold text-ide-bright">{p.title}</span> <span className="text-ide-dim">{p.kind} {p.name} {p.version}</span>
              <span className="block break-all"><code>{p.folder}</code></span>
              {listed.includes(p.cid) ? <span>Listed on the hub.</span> : (
                <button type="button" className={btn} disabled={busy || !status.gateway} onClick={() => void list(p.cid)}>{status.gateway ? `List on ${status.gateway.name}` : "Add a gateway to list it"}</button>
              )}
            </li>
          ))}</ul>
        </section>
      )}
    </>
  );
}

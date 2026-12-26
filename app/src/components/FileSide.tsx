/**
 * FileSide.tsx -- the pane beside the text of a sheet or a Markdown page (roadmap OMS-I2,
 * docs/features/sheets-and-checkers.md).
 *
 * Purpose: a `.nxs` sheet as a grid whose typed cells can be edited (calculated cells show their formula and what it
 * reads), and a Markdown page as it will look, with `{{ }}` places filled from the sheets it names. The text stays the
 * one source: a grid edit is an ordinary edit of the text, so Ctrl+Z takes it back and Ctrl+S saves it.
 * Trust boundary: file text and the calculated values are untrusted; everything is rendered as React text, page links
 * are not clickable and no markup is interpreted (CWE-79). Security: the Rust core refuses edits of calculated cells
 * and text that would become a formula (CWE-94); an answer for older text is not applied (CWE-362); long sheets show a
 * page of rows at a time (CWE-400). Dependencies: React, the Monaco model that Editor.tsx owns.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Minus, Plus } from "lucide-react";
import { monaco } from "../monaco.ts";
import { pagePreview, sheetEdit, type PagePreview, type SheetBook, type SheetCell, type SheetEdit, type SheetView } from "../ipc.ts";
import { markdown, type Block, type Inline } from "../lib/markdown.ts";
import { oneEdit } from "../lib/sheetText.ts";
import { bookOf, onLive } from "../nxs/live.ts";

type Model = monaco.editor.ITextModel;

interface Props {
  rel: string;
  model: Model;
  kind: "grid" | "preview";
  /** Open sheets by path, with unsaved edits. */
  openSheets: () => [string, Model][];
  onGo: (rel: string, line: number) => void;
  onNotice: (message: string) => void;
}

export function FileSide({ rel, model, kind, openSheets, onGo, onNotice }: Props) {
  return (
    <section aria-label={kind === "grid" ? "Sheet grid" : "Page preview"} className="flex w-1/2 min-w-0 shrink-0 flex-col overflow-auto border-l border-ide-line bg-ide-bg p-3 text-sm">
      {kind === "grid"
        ? <Grid rel={rel} model={model} onGo={onGo} onNotice={onNotice} />
        : <Preview rel={rel} model={model} openSheets={openSheets} onGo={onGo} />}
    </section>
  );
}

/** Rows shown at once. */
const PAGE = 200;
const linkButton = "rounded border border-ide-line px-1.5 text-xs hover:bg-ide-hover";

function Grid({ rel, model, onGo, onNotice }: Pick<Props, "rel" | "model" | "onGo" | "onNotice">) {
  const [book, setBook] = useState<SheetBook | null>(bookOf(model)?.book ?? null);
  useEffect(() => {
    setBook(bookOf(model)?.book ?? null);
    return onLive((m) => { if (m === model) setBook(bookOf(m)?.book ?? null); });
  }, [model]);

  /** Applies one grid edit to the text. False when it was refused. */
  const change = async (edit: SheetEdit): Promise<boolean> => {
    const version = model.getVersionId();
    // Rows and names on screen belong to the text of the last book. After newer typing they may mean another row.
    if (bookOf(model)?.bookVersion !== version) { onNotice("The sheet is being read again. Try once more."); return false; }
    const before = model.getValue();
    try {
      const after = await sheetEdit(before, edit);
      if (model.isDisposed() || model.getVersionId() !== version) { onNotice("The text changed meanwhile. Try once more."); return false; }
      const e = oneEdit(before, after);
      if (e) {
        // Its own undo step, so one Ctrl+Z takes back one grid edit.
        model.pushStackElement();
        model.pushEditOperations(null, [{ range: monaco.Range.fromPositions(model.getPositionAt(e.start), model.getPositionAt(e.end)), text: e.text }], () => null);
        model.pushStackElement();
      }
      return true;
    } catch (err) {
      onNotice((err as Error).message);
      return false;
    }
  };

  if (!book) return <p className="text-ide-dim">Reading the sheet…</p>;
  return (
    <div className="flex flex-col gap-4">
      {book.diagnostics.length > 0 ? (
        <ul aria-label="Sheet problems" className="flex flex-col gap-1 text-xs">
          {book.diagnostics.slice(0, 20).map((d, i) => (
            <li key={i} className="flex gap-2">
              <button type="button" onClick={() => onGo(rel, d.line)} className={linkButton}>Line {d.line}</button>
              <span className="min-w-0 break-words text-[#f48771]">{d.message}{d.help ? <span className="text-ide-dim"> ({d.help})</span> : null}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {book.consts.length > 0 ? (
        <table aria-label="Constants" className="self-start text-xs">
          <tbody>
            {book.consts.map((c) => (
              <tr key={`${c.name}:${c.line}`} title={c.reads.length ? `reads ${c.reads.join(", ")}` : undefined}>
                <th scope="row" className="pr-3 text-left font-normal text-ide-dim">{c.name}</th>
                <td className="pr-3 text-ide-bright">{c.value ?? "error"}</td>
                <td className="font-mono text-ide-dim">{c.formula}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {book.sheets.map((s) => <SheetTable key={s.name} sheet={s} change={change} />)}
      {book.sheets.length === 0 ? <p className="text-ide-dim">This file has no sheet yet. Write a line like <code>sheet Runs</code> and a table under it.</p> : null}
    </div>
  );
}

function SheetTable({ sheet, change }: { sheet: SheetView; change: (e: SheetEdit) => Promise<boolean> }) {
  const [from, setFrom] = useState(0);
  // The calculated cell whose formula is explained under the table.
  const [picked, setPicked] = useState<{ row: number; col: number } | null>(null);
  const start = Math.min(from, Math.max(0, Math.floor((sheet.rows.length - 1) / PAGE) * PAGE));
  const rows = sheet.rows.slice(start, start + PAGE);
  const cell: SheetCell | undefined = picked ? sheet.rows[picked.row]?.cells[picked.col] : undefined;
  const column = picked ? sheet.columns[picked.col] : undefined;
  const formula = cell && column ? (cell.kind === "calc" ? column.formula ?? "" : (cell.text ?? "").trim().replace(/^=\s*/, "")) : "";
  const reads = cell && column ? (cell.kind === "calc" ? column.reads : cell.reads) : [];
  return (
    <div>
      <h3 className="mb-1 font-semibold text-ide-bright">{sheet.name}</h3>
      <div className="overflow-x-auto">
        <table aria-label={`Sheet ${sheet.name}`} className="border-collapse text-xs">
          <thead>
            <tr>
              {sheet.columns.map((c, i) => (
                <th key={i} scope="col" title={c.formula ?? undefined} className="border border-ide-line bg-ide-side px-2 py-1 text-left text-ide-bright">
                  {c.name}{c.unit ? <span className="font-normal text-ide-dim"> {c.unit}</span> : null}
                </th>
              ))}
              <th scope="col" className="px-1"><span className="sr-only">Row actions</span></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, k) => {
              const row = start + k;
              return (
                <tr key={row}>
                  {sheet.columns.map((c, i) => {
                    const x = r.cells[i];
                    return (
                      <td key={i} className="border border-ide-line p-0">
                        {!x ? null : x.kind === "input" ? (
                          <CellInput label={`${c.name}, row ${row + 1}`} text={x.text ?? ""} bad={x.value === null} save={(text) => change({ op: "setCell", sheet: sheet.name, row, column: c.name, text })} />
                        ) : (
                          <button type="button" aria-label={`${c.name}, row ${row + 1}, calculated: ${x.value ?? "error"}`} onClick={() => setPicked({ row, col: i })} className={`w-full whitespace-nowrap px-2 py-1 text-left hover:bg-ide-hover ${x.value === null ? "text-[#f48771]" : "text-ide-dim"}`}>
                            {x.value ?? "error"}
                          </button>
                        )}
                      </td>
                    );
                  })}
                  <td className="whitespace-nowrap px-1">
                    <button type="button" aria-label={`Add a row under row ${row + 1} of ${sheet.name}`} title="Add a row below" onClick={() => void change({ op: "addRow", sheet: sheet.name, row })} className="rounded p-0.5 hover:bg-ide-hover"><Plus size={12} aria-hidden /></button>
                    <button type="button" aria-label={`Remove row ${row + 1} of ${sheet.name}`} title="Remove this row (Ctrl+Z in the text brings it back)" onClick={() => void change({ op: "removeRow", sheet: sheet.name, row })} className="rounded p-0.5 hover:bg-ide-hover"><Minus size={12} aria-hidden /></button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {sheet.rows.length > PAGE ? (
        <div className="mt-1 flex items-center gap-2 text-xs text-ide-dim">
          <button type="button" disabled={start === 0} onClick={() => setFrom(start - PAGE)} className={`${linkButton} disabled:opacity-40`}>Earlier rows</button>
          <span>Rows {start + 1} to {start + rows.length} of {sheet.rows.length}</span>
          <button type="button" disabled={start + PAGE >= sheet.rows.length} onClick={() => setFrom(start + PAGE)} className={`${linkButton} disabled:opacity-40`}>Later rows</button>
        </div>
      ) : null}
      {cell && column && cell.kind !== "input" ? (
        <p role="status" className="mt-1 text-xs text-ide-dim">
          {column.name}, row {picked!.row + 1}: <code className="text-ide-bright">{formula}</code>{reads.length ? `, reads ${reads.join(", ")}` : ""}
        </p>
      ) : null}
    </div>
  );
}

/** One typed cell. Enter or leaving the cell takes the text over; Escape puts the old text back. */
function CellInput({ label, text, bad, save }: { label: string; text: string; bad: boolean; save: (text: string) => Promise<boolean> }) {
  const [draft, setDraft] = useState(text);
  const saving = useRef(false);
  useEffect(() => setDraft(text), [text]);
  const commit = async () => {
    if (draft === text || saving.current) return;
    saving.current = true;
    const ok = await save(draft);
    saving.current = false;
    // A refused text goes back to what the file says, so the grid never shows a value that is not there.
    if (!ok) setDraft(text);
  };
  return (
    <input
      aria-label={label} aria-invalid={bad || undefined} value={draft} maxLength={4096} size={Math.min(40, Math.max(6, draft.length + 1))}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={() => void commit()}
      onKeyDown={(e) => { if (e.key === "Enter") void commit(); else if (e.key === "Escape") setDraft(text); }}
      className={`w-full bg-transparent px-2 py-1 text-ide-bright ${bad ? "text-[#f48771]" : ""}`}
    />
  );
}

/** Milliseconds without a change before the page is made again. */
const PAUSE = 250;

function Preview({ rel, model, openSheets, onGo }: Pick<Props, "rel" | "model" | "openSheets" | "onGo">) {
  const [page, setPage] = useState<PagePreview | null>(null);
  const [failed, setFailed] = useState("");
  const sheets = useRef(openSheets);
  sheets.current = openSheets;
  useEffect(() => {
    let round = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const make = async () => {
      const mine = ++round;
      try {
        const p = await pagePreview(rel, model.getValue(), Object.fromEntries(sheets.current().map(([r, m]) => [r, m.getValue()])));
        if (mine === round) { setPage(p); setFailed(""); }
      } catch (e) {
        if (mine === round) setFailed((e as Error).message);
      }
    };
    const soon = () => { clearTimeout(timer); timer = setTimeout(() => void make(), PAUSE); };
    const subs = [model, ...sheets.current().map(([, m]) => m)].map((m) => m.onDidChangeContent(soon));
    void make();
    return () => { round = -1; clearTimeout(timer); subs.forEach((s) => s.dispose()); };
  }, [rel, model]);

  if (failed) return <p role="alert" className="text-[#f48771]">{failed}</p>;
  if (!page) return <p className="text-ide-dim">Making the page…</p>;
  if (page.text === null) {
    return (
      <div>
        <p className="mb-2 text-ide-dim">The page can't be made until this is fixed:</p>
        <ul aria-label="Page problems" className="flex flex-col gap-1 text-xs">
          {page.problems.map((p, i) => (
            <li key={i} className="flex gap-2">
              <button type="button" onClick={() => onGo(p.file, p.line)} className={linkButton}>{p.file}:{p.line}</button>
              <span className="min-w-0 break-words text-[#f48771]">{p.message}{p.help ? <span className="text-ide-dim"> ({p.help})</span> : null}</span>
            </li>
          ))}
        </ul>
      </div>
    );
  }
  const { blocks, cut } = markdown(page.text);
  return (
    <article className="flex flex-col gap-2 text-ide-text">
      {blocks.map((b, i) => <BlockView key={i} b={b} />)}
      {cut ? <p className="text-xs text-ide-dim">The page is longer than the preview shows.</p> : null}
    </article>
  );
}

const inlines = (list: Inline[]): ReactNode => list.map((x, i) => {
  if (x.t === "code") return <code key={i} className="rounded bg-ide-side px-1 font-mono text-xs">{x.text}</code>;
  if (x.t === "bold" || x.t === "italic") {
    const T = x.t === "bold" ? "strong" : "em";
    return <T key={i}>{inlines(x.inner)}</T>;
  }
  // SECURITY: the address is shown on hover and never followed (no way out of the app, CWE-601).
  if (x.t === "link") return <span key={i} title={x.to} className="underline">{x.text}</span>;
  return x.text;
});

const SIZES = ["text-xl", "text-lg", "text-base", "text-sm", "text-sm", "text-sm"];

function BlockView({ b }: { b: Block }) {
  switch (b.t) {
    case "heading": {
      const H = `h${b.level}` as "h1";
      return <H className={`${SIZES[b.level - 1]} mt-2 font-semibold text-ide-bright`}>{inlines(b.text)}</H>;
    }
    case "para": return <p>{inlines(b.text)}</p>;
    case "quote": return <blockquote className="border-l-2 border-ide-line pl-3 text-ide-dim">{inlines(b.text)}</blockquote>;
    case "code": return <pre className="overflow-x-auto rounded bg-ide-side p-2 font-mono text-xs">{b.text}</pre>;
    case "rule": return <hr className="border-ide-line" />;
    case "list": {
      const L = b.ordered ? "ol" : "ul";
      return <L className={`${b.ordered ? "list-decimal" : "list-disc"} pl-5`}>{b.items.map((x, i) => <li key={i} style={{ marginLeft: `${x.depth}rem` }}>{inlines(x.text)}</li>)}</L>;
    }
    case "table":
      return (
        <div className="overflow-x-auto">
          <table className="border-collapse text-xs">
            <thead><tr>{b.head.map((c, i) => <th key={i} scope="col" className="border border-ide-line bg-ide-side px-2 py-1 text-left">{inlines(c)}</th>)}</tr></thead>
            <tbody>{b.rows.map((r, k) => <tr key={k}>{b.head.map((_, i) => <td key={i} className="border border-ide-line px-2 py-1">{inlines(r[i] ?? [])}</td>)}</tr>)}</tbody>
          </table>
        </div>
      );
  }
}

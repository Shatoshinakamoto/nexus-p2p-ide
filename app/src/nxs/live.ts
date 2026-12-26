/**
 * nxs/live.ts -- keeps open files checked while they are edited (roadmap OMS-I1, docs/features/sheets-and-checkers.md).
 *
 * Purpose: after each pause in typing the Rust core checks the text of a file that has a checker (sheets, model files,
 * JSON). Problems become squiggles; a `help:` text is offered as a hint in the quick-fix menu. A sheet's calculated
 * values are shown behind its cells and constants, and the grid (components/FileSide.tsx) reads the same book.
 * Trust boundary: names, values and messages come from file text; Monaco shows them as text (CWE-79).
 * Security: one check runs at a time per file, a late answer for older text is dropped (CWE-362), only visible lines
 * get value hints (CWE-400), and the hint never changes the file by itself. Dependencies: Monaco, the shell commands.
 */
import { monaco } from "../monaco.ts";
import { fileCheck, sheetBook, type FileProblem, type SheetBook } from "../ipc.ts";
import { editorColumn, sideOf, valueHints, wordEnd } from "../lib/sheetText.ts";

/** Milliseconds without a key press before the text is checked. */
const PAUSE = 250;
const OWNER = "file-check";

/** What is known about one open file. `book` is null for files that are not sheets, or until the first answer. */
interface Live { book: SheetBook | null; bookVersion: number; problems: FileProblem[] }

const files = new Map<monaco.editor.ITextModel, Live>();
const listeners = new Set<(m: monaco.editor.ITextModel) => void>();

/** Calls `f` with a model each time something new is known about it. Returns the way to stop. */
export function onLive(f: (m: monaco.editor.ITextModel) => void): () => void {
  listeners.add(f);
  return () => { listeners.delete(f); };
}

/** The last book of a sheet, with the version of the text it was made from. */
export const bookOf = (m: monaco.editor.ITextModel): Live | null => files.get(m) ?? null;

/** Problems as Monaco markers. A problem without a place is put on the first line. */
function markers(m: monaco.editor.ITextModel, problems: FileProblem[]): monaco.editor.IMarkerData[] {
  return problems.map((p) => {
    const line = Math.min(Math.max(p.line, 1), m.getLineCount());
    const text = m.getLineContent(line);
    const from = Math.min(editorColumn(text, Math.max(p.column, 1)), text.length + 1);
    return {
      severity: monaco.MarkerSeverity.Error, source: "checker",
      message: p.help ? `${p.message}\nhelp: ${p.help}` : p.message,
      startLineNumber: line, startColumn: from, endLineNumber: line, endColumn: wordEnd(text, from),
    };
  });
}

/** Checks a file now and after every change until its model is closed. Files without a checker are asked about once. */
export function keepChecked(rel: string, m: monaco.editor.ITextModel): void {
  const live: Live = { book: null, bookVersion: 0, problems: [] };
  files.set(m, live);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let running = false;
  let again = false;
  let covered = true;
  const run = async () => {
    if (!covered) return;
    if (running) { again = true; return; }
    running = true;
    const version = m.getVersionId();
    try {
      const text = m.getValue();
      const book = sideOf(rel) === "grid" ? await sheetBook(text) : null;
      const problems = book ? book.diagnostics.map((d) => ({ line: d.line, column: d.col, message: d.message, help: d.help })) : await fileCheck(rel, text);
      covered = problems !== null;
      if (covered && !m.isDisposed() && m.getVersionId() === version) {
        Object.assign(live, { book, bookVersion: version, problems });
        monaco.editor.setModelMarkers(m, OWNER, markers(m, problems ?? []));
        listeners.forEach((f) => f(m));
      }
    } catch (e) {
      // Say that the check did not run; silence would read as "no problems".
      if (!m.isDisposed()) monaco.editor.setModelMarkers(m, OWNER, markers(m, [{ line: 1, column: 1, message: `not checked: ${(e as Error).message}`, help: null }]));
    } finally {
      running = false;
      if (again && !m.isDisposed()) { again = false; void run(); }
    }
  };
  m.onDidChangeContent(() => { clearTimeout(timer); timer = setTimeout(() => void run(), PAUSE); });
  m.onWillDispose(() => { clearTimeout(timer); files.delete(m); });
  void run();
}

/** Shows the calculated values of the sheet in `ed` behind its text. They are decorations, never part of the file. */
export function showValues(ed: monaco.editor.IStandaloneCodeEditor): monaco.IDisposable {
  offerHints();
  const shown = ed.createDecorationsCollection();
  const draw = () => {
    const m = ed.getModel();
    const live = m ? files.get(m) : undefined;
    // While the text is ahead of the last answer the old hints stay: Monaco moves them with the text.
    if (m && live?.book && live.bookVersion !== m.getVersionId()) return;
    const range = ed.getVisibleRanges();
    if (!m || !live?.book || range.length === 0) { shown.clear(); return; }
    shown.set(valueHints(live.book, m.getLinesContent(), range[0].startLineNumber, range[range.length - 1].endLineNumber).map((h) => ({
      range: new monaco.Range(h.line, h.column, h.line, h.column),
      options: { showIfCollapsed: true, after: { content: h.text, inlineClassName: "nxs-value", cursorStops: monaco.editor.InjectedTextCursorStops.None } },
    })));
  };
  const off = onLive((m) => { if (m === ed.getModel()) draw(); });
  const subs = [ed.onDidScrollChange(draw), ed.onDidChangeModel(() => { shown.clear(); draw(); })];
  return { dispose: () => { off(); subs.forEach((s) => s.dispose()); } };
}

let offered = false;

/** The `help:` text in the quick-fix menu. It is advice, so the entry has no edit: the person writes the fix. Done once,
 * when the first editor exists: the editor's services must have started. */
function offerHints(): void {
  if (offered) return;
  offered = true;
  monaco.languages.registerCodeActionProvider("*", {
    provideCodeActions: (m, range) => {
      const actions = (files.get(m)?.problems ?? [])
        .filter((p) => p.help && Math.max(p.line, 1) >= range.startLineNumber && Math.max(p.line, 1) <= range.endLineNumber)
        .map((p) => ({ title: `Hint: ${p.help}`, kind: "quickfix", diagnostics: markers(m, [p]) }));
      return { actions, dispose: () => undefined };
    },
  }, { providedCodeActionKinds: ["quickfix"] });
}

/**
 * Editor.tsx -- the editor area: tabs, breadcrumbs and one Monaco editor that swaps models per open file.
 *
 * Purpose: multi-file editing (one Monaco model per tab keeps undo history and cursor per file), multi-cursor and
 * multi-line editing (Monaco's own: Alt+Click, Ctrl+Alt+Up/Down, column selection), find and replace, Ctrl+S to save.
 * Trust boundary: file text is untrusted content; Monaco renders it as text in its own DOM, never as HTML. Saves go
 * through the Rust core with the version the file was loaded at, so an outside change is never overwritten silently
 * (CWE-367); on a conflict the person chooses to reload or keep editing.
 */
import { useEffect, useImperativeHandle, useRef, useState, type ReactNode, type Ref } from "react";
import { Circle, X } from "lucide-react";
import { monaco } from "../monaco.ts";
import { readFile, writeFile } from "../ipc.ts";
import { EXTENSIONS_SYNCED } from "../extensions.ts";
import { baseName, crumbs, languageFor } from "../lib/paths.ts";
import { authorityOf, nodeHost, remotePath } from "../nodeHost.ts";
import { sideOf } from "../lib/sheetText.ts";
import { keepChecked, showValues } from "../nxs/live.ts";
import { FileSide } from "./FileSide.tsx";

/** One open file. `savedAltId` is the model's alternative version id at the last load or save (for dirty tracking). */
interface Tab {
  rel: string;
  version: string;
  dirty: boolean;
}

export interface EditorHandle {
  /** Opens a file in a tab (or focuses its tab) and optionally reveals a line. */
  open: (rel: string, line?: number) => Promise<void>;
  /** Closes every tab and drops every model (when another workspace opens). */
  reset: () => void;
  /** Tells the editor a file was written outside it (an accepted assistant change): a clean tab reloads, a tab with
   * unsaved edits shows the conflict bar so nothing is lost. */
  fileWritten: (rel: string) => void;
  /** Whether any open file has unsaved edits. */
  hasUnsaved: () => boolean;
  /** The files with unsaved edits. */
  unsaved: () => string[];
  /** Saves every file with unsaved edits. False when one could not be saved (it is shown and stays open). */
  saveAll: () => Promise<boolean>;
  /** The text of an open file with its unsaved edits, or null. */
  text: (rel: string) => string | null;
}

interface Props {
  ref?: Ref<EditorHandle>;
  onActiveChange: (rel: string | null) => void;
  onCursor: (line: number, col: number, language: string) => void;
  onNotice: (message: string) => void;
  /** Told how many open files have unsaved edits, whenever that changes. */
  onUnsaved?: (count: number) => void;
  /** Told when the text of an open file changes. */
  onEdit?: () => void;
  /** Shown while no file is open. */
  start: ReactNode;
}

/**
 * A Monaco URI per relative path, under a private scheme so Monaco never treats it as a real file URL. With the Node
 * extension host on (phase I6c), the URI is the file on the server instead, so Node extensions (language servers,
 * linters) see the document as the file it is; the text still loads and saves through the Rust core.
 */
const uriFor = (rel: string) => {
  const node = nodeHost();
  if (!node) return monaco.Uri.from({ scheme: "p2pws", path: `/${rel}` });
  return monaco.Uri.from({ scheme: "vscode-remote", authority: authorityOf(node), path: `${remotePath(node.folder).replace(/\/$/, "")}/${rel}` });
};

export function Editor({ ref, onActiveChange, onCursor, onNotice, onUnsaved, onEdit, start }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const editor = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const savedAlt = useRef<Map<string, number>>(new Map());
  const [tabs, setTabs] = useState<Tab[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [conflict, setConflict] = useState<string | null>(null);
  // OMS-I2: whether the grid or the page is shown beside the text of files that have one.
  const [side, setSide] = useState(false);
  // Refs mirror state for Monaco callbacks, which are created once.
  const tabsRef = useRef<Tab[]>([]);
  const activeRef = useRef<string | null>(null);
  tabsRef.current = tabs;
  activeRef.current = active;
  const unsavedCount = tabs.filter((t) => t.dirty).length;
  useEffect(() => { onUnsaved?.(unsavedCount); }, [unsavedCount, onUnsaved]);

  // Create the one editor instance.
  useEffect(() => {
    if (!host.current) return;
    const ed = monaco.editor.create(host.current, {
      model: null,
      theme: "p2p-dark",
      automaticLayout: true,
      fontSize: 14,
      minimap: { enabled: true },
      multiCursorModifier: "alt",
      renderWhitespace: "selection",
      // SECURITY: links in file text are not opened from the editor (no navigation out of the app).
      links: false,
    });
    editor.current = ed;
    ed.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, () => { void save(); });
    ed.onDidChangeCursorPosition((e) => {
      const rel = activeRef.current;
      onCursor(e.position.lineNumber, e.position.column, rel ? languageFor(rel) : "plaintext");
    });
    // OMS-I1: calculated values of `.nxs` sheets, shown behind what is written.
    const values = showValues(ed);
    return () => {
      values.dispose();
      ed.dispose();
      for (const m of monaco.editor.getModels()) m.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // An extension that was installed, switched on or off may bring or take the language of an open file.
  useEffect(() => {
    const again = () => {
      for (const t of tabsRef.current) {
        const m = monaco.editor.getModel(uriFor(t.rel));
        if (m && m.getLanguageId() !== languageFor(t.rel)) monaco.editor.setModelLanguage(m, languageFor(t.rel));
      }
    };
    window.addEventListener(EXTENSIONS_SYNCED, again);
    return () => window.removeEventListener(EXTENSIONS_SYNCED, again);
  }, []);

  /** Marks a tab dirty or clean from its model's version. */
  const trackDirty = (rel: string, model: monaco.editor.ITextModel) => {
    model.onDidChangeContent(() => {
      onEdit?.();
      const dirty = model.getAlternativeVersionId() !== savedAlt.current.get(rel);
      setTabs((ts) => ts.map((t) => (t.rel === rel && t.dirty !== dirty ? { ...t, dirty } : t)));
    });
  };

  const show = (rel: string, line?: number) => {
    const model = monaco.editor.getModel(uriFor(rel));
    const ed = editor.current;
    if (!model || !ed) return;
    ed.setModel(model);
    setActive(rel);
    onActiveChange(rel);
    // Report this file's language now: the cursor listener reads activeRef, which still names the previous tab
    // until React re-renders, so without this the status bar kept the old language after a tab switch.
    const pos = ed.getPosition();
    onCursor(pos?.lineNumber ?? 1, pos?.column ?? 1, languageFor(rel));
    if (line) {
      ed.revealLineInCenter(line);
      ed.setPosition({ lineNumber: line, column: 1 });
    }
    ed.focus();
  };

  const open = async (rel: string, line?: number) => {
    if (!monaco.editor.getModel(uriFor(rel))) {
      try {
        const f = await readFile(rel);
        const model = monaco.editor.createModel(f.text, languageFor(rel), uriFor(rel));
        savedAlt.current.set(rel, model.getAlternativeVersionId());
        trackDirty(rel, model);
        keepChecked(rel, model); // OMS-I1: squiggles from the file's checker, until the model is closed
        setTabs((ts) => [...ts, { rel, version: f.version, dirty: false }]);
      } catch (e) {
        onNotice((e as Error).message);
        return;
      }
    }
    show(rel, line);
  };

  /** Saves one file (the active one by default). Resolves true when it is on disk. */
  const save = async (which?: string): Promise<boolean> => {
    const rel = which ?? activeRef.current;
    const tab = tabsRef.current.find((t) => t.rel === rel);
    const model = rel ? monaco.editor.getModel(uriFor(rel)) : null;
    if (!rel || !tab || !model) return false;
    // The state that is written. Text typed while the write is on its way is not in it and must stay "unsaved".
    const written = model.getAlternativeVersionId();
    try {
      const version = await writeFile(rel, model.getValue(), tab.version);
      savedAlt.current.set(rel, written);
      const dirty = !model.isDisposed() && model.getAlternativeVersionId() !== written;
      setTabs((ts) => ts.map((t) => (t.rel === rel ? { ...t, version, dirty } : t)));
      // A close that was asked for before this save has to be asked again: the next edits are new ones.
      closeArmed.current.delete(rel);
      setConflict((c) => (c === rel ? null : c));
      onNotice(`Saved ${baseName(rel)}`);
      return true;
    } catch (e) {
      const m = (e as Error).message;
      if (m.includes("changed on disk")) setConflict(rel);
      onNotice(m);
      return false;
    }
  };

  const unsaved = () => tabsRef.current.filter((t) => t.dirty).map((t) => t.rel);
  const saveAll = async () => {
    for (const rel of unsaved()) {
      if (!(await save(rel))) {
        show(rel);
        return false;
      }
    }
    return true;
  };

  /** Replaces the editor's copy with the file on disk (after a conflict). Local edits are dropped. */
  const reload = async (rel: string) => {
    const model = monaco.editor.getModel(uriFor(rel));
    if (!model) return;
    try {
      const f = await readFile(rel);
      model.setValue(f.text);
      savedAlt.current.set(rel, model.getAlternativeVersionId());
      setTabs((ts) => ts.map((t) => (t.rel === rel ? { ...t, version: f.version, dirty: false } : t)));
      closeArmed.current.delete(rel);
      setConflict((c) => (c === rel ? null : c));
      onNotice(`Reloaded ${baseName(rel)} from disk`);
    } catch (e) {
      onNotice((e as Error).message);
    }
  };

  const close = (rel: string) => {
    const tab = tabsRef.current.find((t) => t.rel === rel);
    // A dirty tab needs a second click: the first one only warns, so work is never lost by one stray click.
    if (tab?.dirty && !closeArmed.current.has(rel)) {
      closeArmed.current.add(rel);
      onNotice(`${baseName(rel)} has unsaved changes. Click close again to discard them.`);
      return;
    }
    closeArmed.current.delete(rel);
    monaco.editor.getModel(uriFor(rel))?.dispose();
    savedAlt.current.delete(rel);
    const rest = tabsRef.current.filter((t) => t.rel !== rel);
    setTabs(rest);
    if (activeRef.current === rel) {
      const next = rest.at(-1)?.rel ?? null;
      if (next) show(next);
      else {
        editor.current?.setModel(null);
        setActive(null);
        onActiveChange(null);
      }
    }
  };
  const closeArmed = useRef<Set<string>>(new Set());

  const reset = () => {
    editor.current?.setModel(null);
    for (const m of monaco.editor.getModels()) m.dispose();
    savedAlt.current.clear();
    closeArmed.current.clear();
    setTabs([]);
    setActive(null);
    setConflict(null);
    onActiveChange(null);
  };

  const fileWritten = (rel: string) => {
    const tab = tabsRef.current.find((t) => t.rel === rel);
    if (!tab) return;
    if (tab.dirty) setConflict(rel);
    else void reload(rel);
  };

  useImperativeHandle(ref, () => ({ open, reset, fileWritten, hasUnsaved: () => unsaved().length > 0, unsaved, saveAll, text: (rel) => monaco.editor.getModel(uriFor(rel))?.getValue() ?? null }));

  /** Open sheets by path, so that a page preview shows unsaved numbers. */
  const openSheets = (): [string, monaco.editor.ITextModel][] =>
    tabsRef.current.filter((t) => sideOf(t.rel) === "grid").flatMap((t) => {
      const m = monaco.editor.getModel(uriFor(t.rel));
      return m ? [[t.rel, m] as [string, monaco.editor.ITextModel]] : [];
    });
  const sideModel = side && active ? monaco.editor.getModel(uriFor(active)) : null;

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col bg-ide-bg">
      <div role="tablist" aria-label="Open files" className="flex h-[35px] shrink-0 overflow-x-auto bg-ide-side">
        {tabs.map((t) => (
          <div key={t.rel} className={`group flex items-center border-r border-ide-line ${t.rel === active ? "border-t border-t-ide-focus bg-ide-bg text-white" : "text-ide-dim"}`}>
            <button type="button" role="tab" aria-selected={t.rel === active} title={t.rel} onClick={() => show(t.rel)} className="h-full pl-3 pr-1">
              {baseName(t.rel)}
            </button>
            <button type="button" aria-label={t.dirty ? `Close ${baseName(t.rel)} (unsaved)` : `Close ${baseName(t.rel)}`} onClick={() => close(t.rel)} className="mr-1 rounded p-1 hover:bg-ide-hover">
              {t.dirty ? <Circle size={10} fill="currentColor" aria-hidden /> : <X size={14} aria-hidden />}
            </button>
          </div>
        ))}
      </div>
      {active ? (
        <div className="flex shrink-0 items-center border-b border-ide-line px-4 py-1 text-xs text-ide-dim">
          <span className="min-w-0 flex-1 truncate">{crumbs(active).join(" › ")}</span>
          {sideOf(active) ? (
            <button type="button" aria-pressed={side} onClick={() => setSide((s) => !s)} className={`rounded border border-ide-line px-2 hover:bg-ide-hover ${side ? "bg-ide-hover text-ide-bright" : ""}`}>
              {sideOf(active) === "grid" ? "Grid" : "Preview"}
            </button>
          ) : null}
        </div>
      ) : null}
      {conflict ? (
        <div role="alert" className="flex shrink-0 flex-wrap items-center gap-2 border-b border-[#3c3c3c] bg-[#3a2d1a] px-4 py-2 text-ide-bright">
          <span>{baseName(conflict)} changed on disk since you opened it. Your save was not written.</span>
          <span className="flex-1" />
          <button type="button" onClick={() => void reload(conflict)} className="rounded bg-ide-accent px-3 py-1 text-white">Reload from disk (drop my edits)</button>
          <button type="button" onClick={() => setConflict(null)} className="rounded border border-[#3c3c3c] px-3 py-1">Keep editing</button>
        </div>
      ) : null}
      <div className="flex min-h-0 flex-1">
      <div className="relative min-h-0 min-w-0 flex-1">
        <div ref={host} className="absolute inset-0" />
        {!active ? (
          <div className="absolute inset-0 flex items-center justify-center bg-ide-bg text-ide-text">{start}</div>
        ) : null}
      </div>
      {side && active && sideOf(active) && sideModel ? (
        <FileSide key={active} rel={active} model={sideModel} kind={sideOf(active)!} openSheets={openSheets} onGo={(rel, line) => void open(rel, line)} onNotice={onNotice} />
      ) : null}
      </div>
    </div>
  );
}

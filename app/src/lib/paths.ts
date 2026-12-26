/**
 * lib/paths.ts -- small pure helpers for workspace-relative paths and editor languages.
 *
 * Purpose: shared by the explorer, tabs and editor; kept free of React and Tauri so node --test can check them.
 * Trust boundary: none. These helpers only format paths the Rust core already returned; the core, not this file,
 * enforces path confinement (CWE-22), so nothing here is a security control.
 */

/** The last part of a `/`-separated relative path ("src/main.py" -> "main.py"). */
export function baseName(rel: string): string {
  const i = rel.lastIndexOf("/");
  return i < 0 ? rel : rel.slice(i + 1);
}

/** The folder part of a relative path ("src/main.py" -> "src", "a.txt" -> ""). */
export function dirName(rel: string): string {
  const i = rel.lastIndexOf("/");
  return i < 0 ? "" : rel.slice(0, i);
}

/** Breadcrumb parts for the editor header ("src/a/b.ts" -> ["src", "a", "b.ts"]). */
export function crumbs(rel: string): string[] {
  return rel === "" ? [] : rel.split("/");
}

/**
 * Language id per file extension or file name; "plaintext" when unknown. The ids are VS Code's (phase I6a: the
 * editor colours code with the grammars of VS Code's built-in extensions, registered in monaco.ts), so `.tsx` is
 * "typescriptreact" and shell scripts are "shellscript". Kotlin has no built-in VS Code grammar and shows as plain text.
 */
const BY_EXT: Record<string, string> = {
  ts: "typescript", tsx: "typescriptreact", mts: "typescript", cts: "typescript",
  js: "javascript", jsx: "javascriptreact", mjs: "javascript", cjs: "javascript",
  json: "json", jsonc: "json", md: "markdown", markdown: "markdown",
  py: "python", rs: "rust", go: "go", java: "java", c: "c", h: "c",
  cpp: "cpp", cc: "cpp", hpp: "cpp", cs: "csharp", rb: "ruby", php: "php", swift: "swift",
  sh: "shellscript", bash: "shellscript", ps1: "powershell", psm1: "powershell", bat: "bat", cmd: "bat",
  yml: "yaml", yaml: "yaml", toml: "ini", ini: "ini", cfg: "ini", xml: "xml", svg: "xml",
  html: "html", htm: "html", css: "css", scss: "scss", less: "less", sql: "sql", lua: "lua",
  dockerfile: "dockerfile", nxs: "nxs",
};
const BY_NAME: Record<string, string> = { Dockerfile: "dockerfile", Makefile: "plaintext", ".gitignore": "plaintext" };

/** Languages that installed extensions bring, by extension id. */
const fromExtensions = new Map<string, { byExt: Map<string, string>; byName: Map<string, string> }>();

/**
 * Notes the languages of an extension's `contributes.languages`, or forgets them (`languages` null). Built-in languages
 * keep their files: an extension only adds file types that the IDE does not know.
 *
 * Security: the manifest is third-party data; only short plain ids and names are used, and at most 500 (CWE-20, CWE-770).
 */
export function setExtensionLanguages(id: string, languages: unknown): void {
  fromExtensions.delete(id);
  if (!Array.isArray(languages)) return;
  const e = { byExt: new Map<string, string>(), byName: new Map<string, string>() };
  const strings = (v: unknown) => (Array.isArray(v) ? v : []).filter((x): x is string => typeof x === "string" && x.length > 0 && x.length <= 64);
  for (const l of languages.slice(0, 100) as { id?: unknown; extensions?: unknown; filenames?: unknown }[]) {
    if (typeof l?.id !== "string" || !/^[\w.+#-]{1,64}$/.test(l.id)) continue;
    for (const x of strings(l.extensions)) if (x.startsWith(".") && e.byExt.size < 500) e.byExt.set(x.toLowerCase(), l.id);
    for (const x of strings(l.filenames)) if (e.byName.size < 500) e.byName.set(x, l.id);
  }
  fromExtensions.set(id, e);
}

/** The language an extension gives this file name: the whole name first, then the longest ending. */
function extensionLanguage(name: string): string | undefined {
  for (const e of fromExtensions.values()) {
    const whole = e.byName.get(name);
    if (whole) return whole;
    for (let i = name.indexOf("."); i >= 0; i = name.indexOf(".", i + 1)) {
      const l = e.byExt.get(name.slice(i).toLowerCase());
      if (l) return l;
    }
  }
  return undefined;
}

/** Picks the Monaco language for a file path. */
export function languageFor(rel: string): string {
  const name = baseName(rel);
  if (BY_NAME[name]) return BY_NAME[name];
  const dot = name.lastIndexOf(".");
  const known = dot > 0 ? BY_EXT[name.slice(dot + 1).toLowerCase()] : undefined;
  return known ?? extensionLanguage(name) ?? "plaintext";
}

/** A short size label for the explorer's tooltip (bytes, KiB or MiB). */
export function sizeLabel(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

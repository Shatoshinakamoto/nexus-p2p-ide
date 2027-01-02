/**
 * nxs/language.ts -- colours for `.nxs` sheets in the editor (roadmap OMS-I1, docs/features/sheets-and-checkers.md).
 *
 * Purpose: registers the language `nxs` and its TextMate grammar in the way VS Code's built-in grammars are registered,
 * so every colour theme applies to sheets too. Format: nexus-engine docs/files/nxs-sheet-format.md.
 * Security: declarative only, no code runs; both files are part of the build and served from the app itself. The
 * patterns have no nested repeats over the same text, so a hostile line can't make them slow (ReDoS, CWE-1333).
 * Dependencies: monaco-vscode-api (already used by monaco.ts).
 */
import { registerExtension, type IExtensionManifest, type RegisterLocalExtensionResult } from "@codingame/monaco-vscode-api/extensions";

const manifest = {
  name: "nxs-sheets", publisher: "nexus", version: "1.0.0", engines: { vscode: "*" },
  contributes: {
    languages: [{ id: "nxs", extensions: [".nxs"], aliases: ["NXS sheet"], configuration: "./language-configuration.json" }],
    grammars: [{ language: "nxs", scopeName: "source.nxs", path: "./nxs.tmLanguage.json" }],
  },
} as unknown as IExtensionManifest;

const { registerFileUrl } = registerExtension(manifest, undefined, { system: true }) as RegisterLocalExtensionResult;
// Two literal URLs: Vite copies a file into the build only when its name is written out.
registerFileUrl("language-configuration.json", new URL("./language-configuration.json", import.meta.url).toString(), { mimeType: "application/json" });
registerFileUrl("nxs.tmLanguage.json", new URL("./nxs.tmLanguage.json", import.meta.url).toString(), { mimeType: "application/json" });

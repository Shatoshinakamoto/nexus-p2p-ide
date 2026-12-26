/**
 * hidden.ts -- which files stay hidden from the assistant and from gateway projects. No `vscode` import.
 *
 * Purpose: one rule, used by ./workspace.ts for every file it really opens and by ./tools.ts and ../missions/projects.ts
 * for names. It is the same rule as the IDE's `agent::denied` (core/src/agent.rs); both run the shared cases in
 * core/tests/vectors/agent_tools.json.
 * Inputs / trust boundary: relative paths from a model, a gateway or the disk, all untrusted. No file is touched here.
 * Security: likely secrets and repository internals are never read, listed, sent or changed (CWE-200, NIST AC-6).
 * Dependencies: none.
 */

const DENY_DIRS = [".git", ".ssh", ".gnupg", "secrets", ".aws", ".docker"];
const DENY_NAMES = [".npmrc", ".pypirc", ".netrc", ".git-credentials", "id_rsa", "id_ed25519", "id_ecdsa", "credentials.json"];
const DENY_EXTS = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"];

/**
 * Folders whose files a package manager (pnpm, for example) normally hard-links from its store, so a second name says
 * nothing about them. Same list as core/src/guarded.rs.
 */
export const DEPENDENCY_DIRS = ["node_modules", ".venv", "venv", "target"];

/** One path part as Windows sees it: no trailing dots or spaces, ASCII lower case (like Rust's to_ascii_lowercase). */
function plainPart(s: string): string {
  let end = s.length;
  while (end > 0 && (s[end - 1] === "." || s[end - 1] === " ")) end--;
  return s.slice(0, end).replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/**
 * True for a path the agent must never read or change (likely secrets or repository internals).
 * SECURITY: every component, ASCII case-insensitive, so `config/.ENV` and `a/.git/config` are both caught (CWE-200);
 * trailing dots and spaces are dropped first, because `.env.` opens `.env` on Windows (CWE-178).
 * `.env.example`, `.env.sample` and `.env.template` stay readable because they are meant to be shared.
 */
export function denied(rel: string): boolean {
  const parts = rel.split("/").map(plainPart);
  const last = parts[parts.length - 1];
  if (parts.some((p) => DENY_DIRS.includes(p))) return true;
  if (last === ".env" || (last.startsWith(".env.") && ![".env.example", ".env.sample", ".env.template"].includes(last))) return true;
  return (
    DENY_NAMES.some((n) => last === n || (last.startsWith(n) && last.slice(n.length).startsWith("."))) ||
    DENY_EXTS.some((e) => last.endsWith(e))
  );
}

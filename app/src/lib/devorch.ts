/**
 * lib/devorch.ts -- pure helpers for the Dev-Orchestrator, Routing and Codex sandbox views (roadmap M7, M9/M10, M8/M12).
 *
 * Purpose: input checks that mirror the core's allow-lists (core/src/dev_orch.rs, codexbox.rs) so the views can
 * show a problem before a click, and small formatters. They are a convenience only: the Rust core checks everything
 * again and is the authority (CWE-20). No I/O here. Output is always rendered by React as text (CWE-79).
 */

/** 40 hex digits (a node's peer id). */
export const peerOk = (s: string): boolean => /^[0-9a-fA-F]{40}$/.test(s);

/** Plain host name or address: letters, digits, dots, dashes; 1-253 characters; no leading dash or dot. */
export const hostOk = (h: string): boolean => h.length > 0 && h.length <= 253 && /^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(h);

/** 64 lower-case hex digits after trimming and lower-casing (as the core does). */
export const sha256Ok = (s: string): boolean => /^[0-9a-f]{64}$/.test(s.trim().toLowerCase());

/** A clean absolute path (POSIX): no control characters, no `.`/`..`/empty segments, not the root. */
export function cleanAbs(p: string): boolean {
  if (!p.startsWith("/") || p === "/" || p.length > 4096) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(p)) return false;
  return p.slice(1).split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

/** A clean absolute executable path: POSIX `/` or Windows drive `.exe` (no UNC, traversal, or control chars). */
export function cleanProgramAbs(p: string): boolean {
  if (cleanAbs(p)) return true;
  if (p.length > 4096 || !/^[A-Za-z]:\\/.test(p)) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(p)) return false;
  if (p.includes("\\\\") || p.includes("//")) return false;
  const rest = p.slice(3);
  if (!rest || !rest.toLowerCase().endsWith(".exe")) return false;
  return rest.split(/[\\/]/).every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

/** Ports the sidecar may use: 1024-65535, API and node ports different. */
export function portsOk(port: number, nodePort: number): boolean {
  const ok = (n: number) => Number.isInteger(n) && n >= 1024 && n <= 65535;
  return ok(port) && ok(nodePort) && port !== nodePort;
}

/** Returns a problem sentence for slot caps, or "" when fine: known pools only, never above the default. */
export function slotsProblem(slots: Record<string, number>, pools: [string, number][]): string {
  const max = new Map(pools);
  for (const [k, v] of Object.entries(slots)) {
    const m = max.get(k);
    if (m === undefined) return "a slot pool name is not one of the gateway's pools";
    if (!Number.isInteger(v) || v < 0 || v > m) return "a slot cap can only be lowered from the gateway's default, never raised";
  }
  const tools = slots["tools"] ?? 12;
  if ((slots["tools_per_os"] ?? 0) > tools) return "a slot cap can only be lowered from the gateway's default, never raised";
  return "";
}

/** Problems with the Dev-Orchestrator settings before saving ("" when fine). Mirrors dev_orch::check_settings. */
export function devorchProblem(
  s: { program_path: string; program_sha256: string; port: number; node_port: number; slots: Record<string, number> },
  pools: [string, number][],
): string {
  if (!portsOk(s.port, s.node_port)) return "the ports must be numbers from 1024 to 65535 and different";
  const slots = slotsProblem(s.slots, pools);
  if (slots) return slots;
  if (s.program_path !== "" || s.program_sha256 !== "") {
    if (!cleanProgramAbs(s.program_path) || !sha256Ok(s.program_sha256)) return "pin the program with its absolute path and 64-digit SHA-256";
  }
  return "";
}

/** Problems with the Codex helper pin ("" when fine). Mirrors codexbox::check_settings. */
export function codexProblem(s: { helper_path: string; helper_sha256: string }): string {
  if (s.helper_path !== "" || s.helper_sha256 !== "") {
    if (!cleanAbs(s.helper_path) || !sha256Ok(s.helper_sha256)) return "pin the helper with its absolute path and 64-digit SHA-256";
  }
  return "";
}

/** One argument list as one display line, quoting words that need it. For DISPLAY only; never run by the IDE. */
export function shellLine(argv: string[]): string {
  return argv.map((w) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(w) ? w : `'${w.replace(/'/g, `'\\''`)}'`)).join(" ");
}

/** "3 / 10 used, 7 open" for a pool. */
export function poolLine(key: string, board: { caps: Record<string, number>; used: Record<string, number>; open: Record<string, number> }): string {
  return `${board.used[key] ?? 0} / ${board.caps[key] ?? 0} used, ${board.open[key] ?? 0} open`;
}

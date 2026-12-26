/**
 * unsaved.ts -- one question for every step that would throw away unsaved editor text.
 *
 * Purpose: opening another folder and reloading the window (Node extensions on or off) drop every open file. The App
 * registers how to ask; any component calls {@link mayLeave} before such a step. Closing the window is asked by the
 * Rust shell (main.rs `ask_before_close`), which knows the number from `unsavedSet`.
 * Security: no data leaves this module; it only decides whether a step may go on (CWE-460: no loss of work on the way).
 */

/** Asks the person if files have unsaved edits. Resolves true when the step may go on. */
export type LeaveGuard = () => Promise<boolean>;

let guard: LeaveGuard = () => Promise.resolve(true);

/** Registers the App's question. */
export function setLeaveGuard(g: LeaveGuard): void {
  guard = g;
}

/** True when nothing is unsaved, or the person saved or chose to discard; false to stay. */
export const mayLeave = (): Promise<boolean> => guard();

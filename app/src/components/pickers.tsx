/**
 * components/pickers.tsx -- fields that offer choices and still take typing (UIX-31).
 *
 * Purpose: ComboInput (a text field with a list), NumberInput (the same with less and more buttons), PathCombo (files and
 * folders of the open folder) and ProgramInput (a pinned program with the system's file window). Used instead of a bare
 * text box wherever the IDE knows likely answers; tests/textBoxes.test.ts keeps it that way.
 * Trust boundary: choices can come from the folder, a gateway or a node; they are React text (CWE-79), and the Rust core
 * checks every value again.
 * Security: PathCombo lists through the same checked command as the Explorer (CWE-22). ProgramInput gets a path and a
 * SHA-256 only for a file the person picked in the system's window (NIST AC-6). The list is placed through the CSSOM, which
 * the CSP's `style-src 'self'` allows; no inline style text.
 * Accessibility: the WAI-ARIA combobox pattern (arrow keys, Enter, Escape, aria-activedescendant); the small buttons are
 * for the pointer and out of the tab order, because the arrow keys do the same.
 * Origin: ComboInput and NumberInput come from P2P-AI-Desktop (nexus-p2p-network, same owner, Apache-2.0).
 * Dependencies: react, lucide-react (both already used).
 */
import { useEffect, useId, useLayoutEffect, useRef, useState, type InputHTMLAttributes, type KeyboardEvent } from "react";
import { ChevronDown, Minus, Plus } from "lucide-react";
import { filterChoices, folderOf, lastItem, pickInto, stepNumber, type Choice } from "../lib/easy.ts";
import { listDir, pickProgram } from "../ipc.ts";

const cx = (...c: (string | false | undefined)[]) => c.filter(Boolean).join(" ");

type Base = Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange" | "list" | "type"> & {
  value: string;
  onChange: (text: string) => void;
};
const side = "grid w-5 shrink-0 place-items-center border-l border-ide-line text-ide-dim hover:bg-ide-hover hover:text-ide-bright disabled:cursor-not-allowed disabled:opacity-50";

/**
 * A text field with a list of choices.
 * @param choices what the list offers; anything else can be typed
 * @param onOpen called when the list opens, to load choices only when they are wanted
 * @param multi the field holds a comma-separated list; a pick adds to it
 * @param stepper adds less and more buttons (NumberInput)
 */
export function ComboInput({ value, onChange, choices, onOpen, multi, stepper, className, disabled, onKeyDown, onBlur, id, ...rest }: Base & {
  choices: readonly Choice[]; onOpen?: () => void; multi?: boolean; stepper?: (dir: 1 | -1) => void;
}) {
  const listId = useId();
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const [open, setOpen] = useState(false);
  const [typing, setTyping] = useState(false); // the list narrows only after the person typed, never on opening
  const [at, setAt] = useState(-1);
  const [, setMoved] = useState(0); // drawn again after a scroll, which places the list again
  const shown = open ? filterChoices(choices, typing ? (multi ? lastItem(value) : value) : "") : [];
  const visible = open && shown.length > 0;

  const show = () => { if (disabled) return; onOpen?.(); setTyping(false); setAt(-1); setOpen(true); };
  const pick = (c: Choice) => { onChange(multi ? pickInto(value, c.value, typing) : c.value); setOpen(false); input.current?.focus(); };

  // The list is `fixed`, so a scrolling table cannot cut it off; it opens upwards when there is more room there.
  useLayoutEffect(() => {
    if (!visible || !box.current || !list.current) return;
    const r = box.current.getBoundingClientRect();
    const below = window.innerHeight - r.bottom;
    const up = below < 200 && r.top > below;
    const s = list.current.style;
    s.left = `${r.left}px`;
    s.minWidth = `${r.width}px`;
    s.maxWidth = `${Math.max(r.width, Math.min(460, window.innerWidth - r.left - 8))}px`;
    s.maxHeight = `${Math.max(96, Math.min(280, (up ? r.top : below) - 12))}px`;
    s.top = up ? "auto" : `${r.bottom + 4}px`;
    s.bottom = up ? `${window.innerHeight - r.top + 4}px` : "auto";
  });
  useEffect(() => {
    if (!visible) return;
    // When the page moves, the list is placed again beside its field; it closes once the field is out of the window.
    const follow = (e: Event) => {
      if (e.target instanceof Node && list.current?.contains(e.target)) return; // scrolling inside the list
      const r = box.current?.getBoundingClientRect();
      if (!r || r.bottom < 0 || r.top > window.innerHeight) setOpen(false);
      else setMoved((n) => n + 1);
    };
    window.addEventListener("scroll", follow, true);
    window.addEventListener("resize", follow);
    return () => { window.removeEventListener("scroll", follow, true); window.removeEventListener("resize", follow); };
  }, [visible]);
  useEffect(() => { if (visible && at >= 0) list.current?.children[at]?.scrollIntoView({ block: "nearest" }); }, [visible, at]);

  const keys = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      if (choices.length === 0 && !onOpen) { if (stepper) { e.preventDefault(); stepper(e.key === "ArrowUp" ? 1 : -1); } return; }
      e.preventDefault();
      if (!visible) { show(); return; }
      setAt((i) => (e.key === "ArrowDown" ? (i + 1) % shown.length : i <= 0 ? shown.length - 1 : i - 1));
    } else if (e.key === "Enter" && visible && at >= 0 && shown[at]) { e.preventDefault(); pick(shown[at]); }
    else if (e.key === "Escape" && open) { e.preventDefault(); e.stopPropagation(); setOpen(false); }
    else onKeyDown?.(e);
  };

  return (
    <div ref={box} className={cx("flex w-full min-w-0 items-stretch overflow-hidden rounded border border-ide-line bg-ide-bg focus-within:outline-2 focus-within:outline-offset-[-1px] focus-within:outline-ide-focus", disabled && "opacity-50", className)}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}>
      <input
        {...rest} id={id} ref={input} spellCheck={false} autoComplete="off" disabled={disabled} value={value}
        role="combobox" aria-expanded={visible} aria-controls={visible ? listId : undefined} aria-autocomplete="list"
        aria-activedescendant={visible && at >= 0 ? `${listId}-${at}` : undefined}
        className="min-w-0 flex-1 bg-transparent px-2 py-1 text-ide-bright outline-none placeholder:text-ide-dim"
        onChange={(e) => { onChange(e.target.value); if (!open) onOpen?.(); setTyping(true); setAt(-1); setOpen(true); }}
        onKeyDown={keys} onBlur={onBlur}
      />
      {(choices.length > 0 || onOpen) && (
        <button type="button" tabIndex={-1} className={side} disabled={disabled} aria-label="Show choices" title="Show choices"
          onMouseDown={(e) => e.preventDefault()} onClick={() => { input.current?.focus(); if (visible) setOpen(false); else show(); }}>
          <ChevronDown size={13} aria-hidden="true" />
        </button>
      )}
      {stepper && ([[-1, "Less", Minus], [1, "More", Plus]] as const).map(([dir, label, Icon]) => (
        <button key={label} type="button" tabIndex={-1} className={side} disabled={disabled} aria-label={label} title={label}
          onMouseDown={(e) => e.preventDefault()} onClick={() => { setOpen(false); stepper(dir); }}><Icon size={11} aria-hidden="true" /></button>
      ))}
      {visible && (
        <ul ref={list} id={listId} role="listbox" aria-label="Choices" className="fixed z-40 overflow-y-auto rounded border border-ide-line bg-ide-side p-1 text-[13px] text-ide-text shadow-lg">
          {shown.map((c, i) => (
            <li key={c.value} id={`${listId}-${i}`} role="option" aria-selected={i === at}
              className={cx("cursor-pointer rounded px-2 py-1", i === at ? "bg-ide-sel text-ide-bright" : "hover:bg-ide-hover")}
              onMouseDown={(e) => e.preventDefault()} onClick={() => pick(c)}>
              <span className="block break-all">{c.label ?? c.value}</span>
              {c.note && <span className="line-clamp-2 text-xs text-ide-dim">{c.note}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A number with less and more buttons and likely values. The text is kept as typed; the caller checks it. */
export function NumberInput({ value, onChange, choices = [], min, max, step, ...rest }: Omit<Base, "min" | "max" | "step"> & { choices?: readonly Choice[]; min?: number; max?: number; step?: number }) {
  return <ComboInput {...rest} inputMode="decimal" value={value} onChange={onChange} choices={choices} stepper={(dir) => onChange(stepNumber(value, dir, { min, max, step }))} />;
}

/**
 * A file or folder of the open folder, relative to its root: the list shows the entries of the folder typed so far, and a
 * picked folder opens itself so the next level can be picked.
 * @param folders only folders are offered
 * @param root also offers the root itself (an empty field)
 */
export function PathCombo({ value, onChange, folders, root, ...rest }: Base & { folders?: boolean; root?: boolean }) {
  const [list, setList] = useState<{ dir: string; choices: Choice[] } | null>(null);
  const dir = folderOf(value);
  const asked = useRef<string | null>(null);
  const load = (d: string) => {
    if (asked.current === d) return;
    asked.current = d;
    // A folder that does not exist simply has nothing to offer; the person may be typing a new path.
    listDir(d).then((l) => l.entries, () => []).then((entries) => {
      if (asked.current !== d) return; // a later folder was asked for meanwhile
      setList({ dir: d, choices: entries.filter((e) => e.kind === "dir" || !folders).map((e) => ({ value: e.rel, note: e.kind === "dir" ? "folder" : undefined })) });
    });
  };
  // The next level is read while the person types a slash, only after the list was opened once.
  useEffect(() => { if (asked.current !== null) load(dir); });
  const top: Choice[] = root ? [{ value: "", label: "(root)", note: "the whole folder" }] : [];
  return <ComboInput {...rest} value={value} onChange={onChange} onOpen={() => { asked.current = null; load(dir); }} choices={[...top, ...(list?.dir === dir ? list.choices : [])]} />;
}

/**
 * A program that is pinned by path and SHA-256, with the system's file window.
 * After a pick the file's SHA-256 is shown and only a second click puts it into the pin.
 * Security: the pin means "this very file". The text says what the click trusts, and that a downloaded file should be
 * compared with the value its publisher states (CWE-494); the core checks path, owner rights and digest at every start.
 * @param name the start of both fields' accessible names, for example "Program"
 */
export function ProgramInput({ name, path, sha256, placeholder, className, onChange, onProblem }: {
  name: string; path: string; sha256: string; placeholder: string; className: string;
  onChange: (p: { path: string; sha256: string }) => void; onProblem: (text: string) => void;
}) {
  const [seen, setSeen] = useState<{ path: string; sha256: string } | null>(null);
  const browse = async () => {
    try {
      const p = await pickProgram(name);
      if (!p) return; // cancelled: the fields keep what they had
      setSeen(p);
      onChange({ path: p.path, sha256: p.path === path ? sha256 : "" });
    } catch (e) { onProblem((e as Error).message); }
  };
  const offer = seen && seen.path === path && seen.sha256 !== sha256 ? seen : null;
  return (
    <>
      <div className="flex gap-1">
        <input aria-label={`${name} path`} className={className} value={path} maxLength={4096} placeholder={placeholder} spellCheck={false} onChange={(e) => onChange({ path: e.target.value, sha256 })} />
        <button type="button" onClick={() => void browse()} className="shrink-0 rounded border border-ide-line px-2 text-ide-bright hover:bg-ide-hover">Browse…</button>
      </div>
      <input aria-label={`${name} SHA-256`} className={className} value={sha256} maxLength={64} placeholder="SHA-256 (64 hex digits)" spellCheck={false} onChange={(e) => onChange({ path, sha256: e.target.value })} />
      {offer ? (
        <div role="group" aria-label="Fingerprint of the picked file" className="flex flex-col gap-1 rounded border border-ide-line p-1.5 text-ide-dim">
          <span>This file has the SHA-256 <code className="break-all text-ide-bright">{offer.sha256}</code>. If you downloaded it, compare this with the value its publisher states. Pinning trusts the file as it is now.</span>
          <button type="button" onClick={() => onChange(offer)} className="self-start rounded border border-ide-line px-2 py-0.5 text-ide-bright hover:bg-ide-hover">Pin this file</button>
        </div>
      ) : null}
    </>
  );
}

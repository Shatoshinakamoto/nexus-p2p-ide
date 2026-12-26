/**
 * StartPage.tsx -- what the editor area shows while no file is open: "What do you want to do?" with a card for each common
 * goal (UIX-31). A card opens the view that does it.
 *
 * Security: fixed texts and view names only; a card starts nothing and sends nothing.
 * Dependencies: react.
 */
import { GOALS, START_GOALS, type ViewId } from "../lib/easy.ts";

export function StartPage({ hasFolder, connected, onFolder, onGo, onMore }: {
  hasFolder: boolean; connected: boolean; onFolder: () => void; onGo: (v: ViewId) => void; onMore: () => void;
}) {
  // A step that is done leaves the page: the folder card once one is open, the AI card once a gateway is in use.
  const goals = GOALS.filter((g) => !(g.view === "network" && connected)).slice(0, START_GOALS);
  const card = "flex flex-col gap-0.5 rounded border border-ide-line bg-ide-side p-3 text-left hover:bg-ide-hover disabled:opacity-60 disabled:hover:bg-ide-side";
  return (
    <section aria-label="Start" className="flex max-h-full w-full max-w-2xl flex-col gap-3 overflow-y-auto p-6">
      <h1 className="text-lg text-ide-bright">What do you want to do?</h1>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-2">
        {hasFolder ? null : (
          <button type="button" onClick={onFolder} className={`${card} border-ide-focus`}>
            <span className="text-ide-bright">Pick the project to work on</span>
            <span className="text-xs text-ide-dim">Any folder on this computer. The other steps need it.</span>
          </button>
        )}
        {goals.map((g) => (
          <button key={g.title} type="button" disabled={!hasFolder && !g.anywhere} onClick={() => onGo(g.view)} className={card}>
            <span className="text-ide-bright">{g.title}</span>
            <span className="text-xs text-ide-dim">{g.text}</span>
          </button>
        ))}
      </div>
      <p className="text-xs text-ide-dim">
        {hasFolder ? "Or open a file from the Explorer. Ctrl+S saves. " : ""}
        <button type="button" onClick={onMore} className="underline">Find anything else</button> with Ctrl+Shift+P.
      </p>
    </section>
  );
}

/**
 * CommunityScores.tsx -- how good a community item is, in its item view (CSH-33, docs/features/community-panel.md).
 *
 * Purpose: asks the core for the one kind of score an item has (benchmarks for models and adapters, replays for packs,
 * votes for the rest) and lists it. An answer for an item that was closed meanwhile is dropped.
 * Security: only the content id is sent; the core verifies the manifest again (CWE-345). React text only (CWE-79). A
 * gateway without these pages never blocks reading or installing the item.
 */
import { useEffect, useState } from "react";
import { communityScores } from "../ipc.ts";
import { scoreLines } from "../lib/communityScores.ts";

export function CommunityScores({ cid, kind }: { cid: string; kind: string }) {
  const [lines, setLines] = useState<string[]>([]);
  useEffect(() => {
    let live = true;
    setLines(["Looking for scores…"]);
    communityScores(cid)
      .then((s) => { if (live) setLines(scoreLines(s, kind)); })
      .catch((e) => { if (live) setLines([`Scores could not be read: ${(e as Error).message ?? String(e)}`]); });
    return () => { live = false; };
  }, [cid, kind]);
  return (
    <section aria-label="Scores">
      <h4 className="mt-1 font-semibold">Scores</h4>
      <ul>{lines.map((l, i) => <li key={i} className={l.startsWith("Warning") ? "text-amber-400" : undefined}>{l}</li>)}</ul>
    </section>
  );
}

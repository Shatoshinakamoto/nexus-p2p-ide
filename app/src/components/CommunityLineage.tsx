/**
 * CommunityLineage.tsx -- who taught a model or adapter, in its item view (DST-11, docs/features/community-panel.md).
 *
 * Purpose: asks the core for the signed training records about the item's file and lists what they say. The answer for an
 * item that was closed meanwhile is dropped.
 * Security: only the content id is sent; the core verifies the manifest and every record (CWE-345). React text only
 * (CWE-79). A gateway without these records never blocks reading the item.
 */
import { useEffect, useState } from "react";
import { communityLineage } from "../ipc.ts";
import { lineageLines } from "../lib/communityLineage.ts";

export function CommunityLineage({ cid }: { cid: string }) {
  const [groups, setGroups] = useState<string[][]>([]);
  useEffect(() => {
    let live = true;
    setGroups([["Looking for training records…"]]);
    communityLineage(cid)
      .then((l) => { if (live) setGroups(lineageLines(l)); })
      .catch((e) => { if (live) setGroups([[`Training records could not be read: ${(e as Error).message ?? String(e)}`]]); });
    return () => { live = false; };
  }, [cid]);
  return (
    <section aria-label="Training">
      <h4 className="mt-1 font-semibold">Training</h4>
      {groups.map((g, i) => (
        <ul key={i} className={i > 0 ? "mt-1 border-t border-ide-line pt-1" : undefined}>
          {g.map((l, j) => <li key={j} className={l.startsWith("Warning") ? "text-amber-400" : undefined}>{l}</li>)}
        </ul>
      ))}
    </section>
  );
}

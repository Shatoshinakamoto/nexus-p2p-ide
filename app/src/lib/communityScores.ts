/**
 * communityScores.ts -- the sentences of an item's score in the Community view (CSH-33).
 *
 * Purpose: turns what the core found (benchmark scores, replays of a pack, votes) into short plain lines for
 * CommunityScores.tsx. Tested in tests/communityScores.test.ts.
 * Security: every value was checked in the core. The lines are plain text for React text nodes (CWE-79), and each one says
 * whose number it is, so a gateway's count or a published result is never read as measured here (CWE-345).
 */
import type { ItemScores, OtherModel } from "../ipc.ts";

const of1000 = (n: number) => `${n} of 1000`;
const named = (m: OtherModel) => (m.universal === null ? m.name : `${m.name} (${m.universal})`);

/** `+40`, `-12`, `the same`. */
export function difference(n: number): string {
  return n === 0 ? "the same" : n > 0 ? `+${n}` : String(n);
}

/** The lines to show, first the most important one. `kind` is the item's kind. Never empty. */
export function scoreLines(s: ItemScores, kind: string): string[] {
  if (s.state === "no_file") return ["No benchmark scores: choose a scores file in Gateways, Benchmark scores."];
  if (s.state === "bad_file") return ["The scores file can't be used; see Gateways, Benchmark scores."];
  if (s.benchmarks) {
    const b = s.benchmarks;
    const out: string[] = [];
    if (b.universal !== null) out.push(`Universal Score ${of1000(b.universal)}${b.universal_network !== null ? `, ${b.universal_network} from the network's own runs` : ""}`);
    for (const t of b.types) {
      const base = t.versus_base !== null && b.base ? `, ${difference(t.versus_base)} against ${b.base.name}, the base its publisher names` : "";
      out.push(`${t.title}: ${of1000(t.score)}${t.provisional ? " (few benchmarks yet)" : ""}${base}`);
    }
    if (b.nearest.length > 0) out.push(`Closest models: ${b.nearest.map(named).join(", ")}`);
    const share = b.imported_milli === 0 ? "" : ` ${b.imported_milli < 10 ? "Less than 1" : Math.round(b.imported_milli / 10)} % of the results were published elsewhere.`;
    out.push(`From your scores file of ${b.created_at.slice(0, 10)}, not measured by this app.${share}`);
    return out;
  }
  if (s.replays) {
    const r = s.replays;
    const out = [`Replay score ${r.percent} %: ${r.ok} worked, ${r.fail} failed, from ${r.reporters} reporter(s)`];
    if (r.warning) out.push("Warning: it fails for many on a newer version of the app.");
    out.push("Counted by the active gateway.");
    return out;
  }
  if (s.votes.length > 0) {
    const out = s.votes.map((v) => `${v.with === null ? "Works" : `Works with ${v.with}`}: ${v.works} yes, ${v.broken} no`);
    out.push("Votes of people who used it, counted by the active gateway. Vote in NEXUS Desktop.");
    return out;
  }
  if (kind === "model" || kind === "lora") return ["Your scores file has no entry for exactly this package."];
  if (kind === "embodied-pack" || kind === "nxdb-pack") return ["Nobody has reported a replay of this pack on the active gateway yet."];
  return ["Nobody has voted for this item on the active gateway yet."];
}

/**
 * communityLineage.ts -- the sentences about where a model or adapter in the Community view comes from (DST-11).
 *
 * Purpose: turns the signed training records the core found into short plain lines for CommunityLineage.tsx. Tested in
 * tests/communityLineage.test.ts.
 * Security: every record was checked in the core. Anybody can sign a record about any file, so the lines name the key and say
 * whether it is the publisher's, and a lesson nobody else measured is called just that (CWE-345). Plain text for React text
 * nodes (CWE-79).
 */
import type { Lineage } from "../ipc.ts";

type Lesson = Lineage["lessons"][number];

const loss = (micro: number) => (micro / 1e6).toFixed(3);
const key = (k: string) => `${k.slice(0, 16)}…`;
const changes = { better: "better", worse: "worse", no_clear_difference: "no clear difference" } as const;

/** Points of 100, with one digit when it is not whole: 300000 -> `30`. */
export function points(micro: number): string {
  return String(Math.round(micro / 1000) / 10);
}

function lesson(l: Lesson): string[] {
  const out: string[] = [];
  const p = l.plan;
  if (p) {
    out.push(`${p.teacher} taught ${p.student}: ${p.axis}. The teacher was ${points(p.gain_micro)} points of 100 better on ${p.items} benchmark questions${p.network ? ", confirmed by a second machine" : ", measured on one machine"}.`);
    if (p.generation > 1) out.push(`The teacher had learned from another model itself (generation ${p.generation}).`);
  } else {
    out.push("Taught by another model. The record that names the two models is not on this gateway.");
  }
  const a = l.answers;
  if (a) {
    const means = a.verdict === "counts_only" ? "" : `, ${a.verdict === "better" ? "clearly better" : a.verdict === "worse" ? "clearly worse" : "no clear difference"}`;
    out.push(`Right answers in the lesson's own test: ${a.before} before, ${a.after} after, of ${a.n}${means}.`);
  } else {
    out.push("Warning: the lesson checked no answers, only how well the text is predicted.");
  }
  out.push(`Loss on held-out text: ${loss(l.loss_before_micro)} before, ${loss(l.loss_after_micro)} after.`);
  for (const e of l.effects) out.push(`Benchmarks with the adapter, ${e.axis}${e.taught ? " (what it was taught)" : ""}: ${changes[e.change]} on ${e.items} questions, signed by ${key(e.signer)}`);
  if (l.disagree > 0) out.push(`Warning: ${l.disagree} other key(s) measured the lesson again and could not confirm it.`);
  out.push(l.agree > 0 ? `${l.agree} other key(s) measured the lesson again and agree.` : "Nobody else has measured the lesson again.");
  out.push(`Signed on ${l.created_at.slice(0, 10)} by ${key(l.signer)}, ${l.by_publisher ? "the key that published this package" : "not the key that published this package"}.`);
  return out;
}

/** The lines to show, one group per lesson. Never empty. */
export function lineageLines(l: Lineage): string[][] {
  if (l.state === "no_board") return [["The active gateway keeps no training records."]];
  if (l.state === "not_one_file") return [["The package has more than one weights file, so no training record can be matched to it."]];
  if (l.lessons.length === 0) return [["No training record about exactly this file on the active gateway."]];
  return l.lessons.map(lesson);
}

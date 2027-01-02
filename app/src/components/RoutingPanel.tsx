/**
 * RoutingPanel.tsx -- optional engine policy and route for one gateway (roadmap I8a, owner goals G-07 / G-16).
 *
 * Purpose: a P2P-AI Go gateway with engine routing on (`GATEWAY_ENGINE_ROUTING=auto`) can serve a chat from its
 * Ollama ("bruteforce") lanes or its NEXUS lanes and walk its tier ladder in a chosen order. This panel lets the person
 * ASK for that per gateway. Default: nothing is sent and the gateway decides. The IDE never routes by itself.
 * Trust boundary: values go through ipc.ts to the Rust core (core/src/routing.rs), which checks them against the
 * gateway's own allow-lists and grammar before saving or sending (CWE-20, CWE-113). Errors shown are fixed sentences
 * from the core (CWE-209). Everything is rendered as React text (CWE-79).
 */
import { useEffect, useState } from "react";
import { routingGet, routingSet, type RoutingView } from "../ipc.ts";
import { ComboInput } from "./pickers.tsx";
import type { Choice } from "../lib/easy.ts";

/** The gateway's engine policies (P2P-AI engine_routing.go), with plain words for each. */
const POLICIES: [string, string][] = [
  ["", "gateway decides (send nothing)"],
  ["auto", "auto: heavy work to NEXUS, light work to Ollama"],
  ["ollama", "Ollama lanes only"],
  ["nexus", "any NEXUS lane"],
  ["nexus-proxy", "NEXUS proxy lanes"],
  ["nexus-native", "NEXUS native lanes"],
  ["nexus-slice", "NEXUS sliced (swarm) lanes"],
  ["mixed", "mixed: both kinds"],
];
const ROUTE_PRESETS: Choice[] = ([
  ["", "gateway's default order"],
  ["climb-up", "climb up: smallest capable tier first"],
  ["climb-down", "climb down: biggest tier first"],
] as const).map(([value, label]) => ({ value, label }));

const input = "w-full rounded border border-ide-line bg-ide-bg px-2 py-1 text-ide-bright placeholder:text-ide-dim";

interface Props {
  id: string;
  name: string;
  onNotice: (m: string) => void;
  onSaved?: (v: RoutingView) => void;
}

export function RoutingPanel({ id, name, onNotice, onSaved }: Props) {
  const [policy, setPolicy] = useState("");
  const [route, setRoute] = useState("");

  useEffect(() => {
    routingGet(id)
      .then((v) => { setPolicy(v.engine_policy ?? ""); setRoute(v.route ?? ""); })
      .catch((e) => onNotice((e as Error).message));
  }, [id, onNotice]);

  return (
    <form
      className="flex flex-col gap-1 pl-5 pt-1 text-xs"
      onSubmit={(e) => {
        e.preventDefault();
        routingSet(id, policy, route)
          .then((v) => { onNotice(v.label ? `Routing for ${name}: ${v.label}` : `Routing for ${name}: gateway decides`); onSaved?.(v); })
          .catch((err) => onNotice((err as Error).message));
      }}
    >
      <p className="text-ide-dim">Optional. Applies only when the gateway has engine routing on; otherwise it is ignored.</p>
      <label className="text-ide-dim">Engine
        <select aria-label={`Engine policy for ${name}`} value={policy} onChange={(e) => setPolicy(e.target.value)} className={input}>
          {POLICIES.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
        </select>
      </label>
      <label className="text-ide-dim">Route (or custom:TIER/ENGINE,...)
        <ComboInput choices={ROUTE_PRESETS} aria-label={`Route for ${name}`} value={route} maxLength={256} onChange={setRoute} placeholder="gateway's default order" />
      </label>
      <button type="submit" className="self-start rounded bg-ide-accent px-2 text-white">Save routing</button>
    </form>
  );
}

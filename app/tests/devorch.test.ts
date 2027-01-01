/**
 * tests/devorch.test.ts -- unit tests for src/lib/devorch.ts and src/lib/routingPages.ts (run with `npm test`).
 * Includes malicious inputs: shell metacharacters, path traversal, oversize and wrong-case values (CWE-78, CWE-22).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { cleanAbs, cleanProgramAbs, codexProblem, devorchProblem, hostOk, peerOk, poolLine, portsOk, sha256Ok, shellLine, slotsProblem } from "../src/lib/devorch.ts";
import {
  addCombo, addRule, comboNames, comboProblem, deciderProblem, defaultDecider, dryModel, dryRunPromptProblem,
  knownComboModels, loopbackUrl, modelOk, nameOk, pickerProblem, removeCombo, removeRule, setDecider, setPickerMode,
  setupProblem, splitModels, summary, updateCombo, updateRule,
} from "../src/lib/routingPages.ts";
import type { RoutingSetup } from "../src/ipc.ts";

const POOLS: [string, number][] = [["small_ollama", 20], ["tools", 12], ["tools_per_os", 3]];
const SHA = "a".repeat(64);

test("peer ids are 40 hex digits only", () => {
  assert.ok(peerOk("0123456789abcdef0123456789ABCDEF01234567"));
  assert.ok(!peerOk("0123"));
  assert.ok(!peerOk("g".repeat(40)));
  assert.ok(!peerOk("a".repeat(40) + "; rm -rf /"));
});

test("host names refuse shell and URL characters", () => {
  assert.ok(hostOk("gw.example.org"));
  assert.ok(hostOk("203.0.113.5"));
  for (const bad of ["", "-x", ".x", "a b", "a;b", "a$(id)", "a/b", "a:80", "x".repeat(254), "a\nb"]) assert.ok(!hostOk(bad), bad);
});

test("sha256 and clean absolute paths", () => {
  assert.ok(sha256Ok(SHA));
  assert.ok(sha256Ok(` ${"A".repeat(64)} `));
  assert.ok(!sha256Ok("abc"));
  assert.ok(cleanAbs("/opt/gw/p2p-gateway"));
  for (const bad of ["", "/", "rel/path", "/a/../b", "/a/./b", "/a//b", "/a\u0000b", "/a\nb", "/" + "x".repeat(4100)]) assert.ok(!cleanAbs(bad), JSON.stringify(bad).slice(0, 30));
});

test("ports", () => {
  assert.ok(portsOk(18080, 18090));
  assert.ok(!portsOk(80, 18090));
  assert.ok(!portsOk(18080, 18080));
  assert.ok(!portsOk(70000, 18090));
  assert.ok(!portsOk(18080.5, 18090));
});

test("slot caps can only be lowered", () => {
  assert.equal(slotsProblem({ small_ollama: 5 }, POOLS), "");
  assert.notEqual(slotsProblem({ small_ollama: 21 }, POOLS), "");
  assert.notEqual(slotsProblem({ nope: 1 }, POOLS), "");
  assert.notEqual(slotsProblem({ tools: 2, tools_per_os: 3 }, POOLS), "");
  assert.notEqual(slotsProblem({ small_ollama: -1 }, POOLS), "");
});

test("settings and codex pin problems", () => {
  const ok = { program_path: "", program_sha256: "", port: 18080, node_port: 18090, slots: {} };
  assert.equal(devorchProblem(ok, POOLS), "");
  assert.notEqual(devorchProblem({ ...ok, program_path: "/opt/x" }, POOLS), "");
  assert.equal(devorchProblem({ ...ok, program_path: "/opt/x", program_sha256: SHA }, POOLS), "");
  assert.ok(cleanProgramAbs("C:\\Program Files\\P2P-AI\\p2p-gateway.exe"));
  assert.equal(devorchProblem({ ...ok, program_path: "C:\\Program Files\\P2P-AI\\p2p-gateway.exe", program_sha256: SHA }, POOLS), "");
  for (const badWin of [
    "\\\\server\\share\\p2p-gateway.exe",
    "\\\\?\\C:\\p2p-gateway.exe",
    "C:\\",
    "C:\\a\\..\\p2p-gateway.exe",
    "C:\\a\\\\p2p-gateway.exe",
    "C:\\a\\p2p-gateway.bat",
  ]) {
    assert.ok(!cleanProgramAbs(badWin), badWin);
    assert.notEqual(devorchProblem({ ...ok, program_path: badWin, program_sha256: SHA }, POOLS), "");
  }
  assert.equal(codexProblem({ helper_path: "", helper_sha256: "" }), "");
  assert.notEqual(codexProblem({ helper_path: "/opt/../x", helper_sha256: SHA }), "");
});

test("shellLine quotes so a pasted line cannot carry a second command", () => {
  assert.equal(shellLine(["a.sh", "--x", "1,2"]), "a.sh --x 1,2");
  assert.equal(shellLine(["a", "b; rm -rf /"]), "a 'b; rm -rf /'");
  assert.equal(shellLine(["it's"]), "'it'\\''s'");
});

test("poolLine", () => {
  assert.equal(poolLine("tools", { caps: { tools: 12 }, used: { tools: 2 }, open: { tools: 10 } }), "2 / 12 used, 10 open");
  assert.equal(poolLine("zzz", { caps: {}, used: {}, open: {} }), "0 / 0 used, 0 open");
});

const base = (): RoutingSetup => ({ version: 1, picker: { default: "a" }, ollama: { combos: [{ name: "a", models: ["m"] }] }, nexus: { combos: [] } });

test("routing names and models", () => {
  assert.ok(nameOk("fast-1"));
  for (const bad of ["", "-a", "A", "a_b", "a".repeat(33)]) assert.ok(!nameOk(bad), bad);
  assert.ok(modelOk("llama3:8b"));
  assert.ok(modelOk("org/model-v1.2"));
  for (const bad of ["", ".x", "a..b", "a b", "a;b", "a".repeat(129)]) assert.ok(!modelOk(bad), bad);
  assert.deepEqual(splitModels("a, b  a\nc"), ["a", "b", "c"]);
});

test("combo problems and edits", () => {
  assert.equal(comboProblem({ name: "b", models: ["m"], tiers: ["own"] }, ["a"]), "");
  assert.notEqual(comboProblem({ name: "auto", models: ["m"] }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["combo:a"] }, ["a"]), "");
  assert.notEqual(comboProblem({ name: "a", models: ["m"] }, ["a"]), "");
  assert.notEqual(comboProblem({ name: "b", models: [] }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: Array(9).fill("m") }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], tiers: ["root"] }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], tiers: ["own", "own"] }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], description: "a\nb" }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], description: "x".repeat(201) }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], max_requests_per_minute: 100_001 }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], max_tokens_per_hour: -1 }, []), "");
  assert.notEqual(comboProblem({ name: "b", models: ["m"], rtk_max_tool_chars: 10 }, []), "");
  assert.equal(comboProblem({ name: "b", models: ["m"], rtk_max_tool_chars: 0 }, []), "");
  assert.equal(comboProblem({ name: "b", models: ["m"], rtk_max_tool_chars: 8000 }, []), "");
  assert.equal(dryRunPromptProblem("line1\n\tline2"), "");
  assert.equal(dryRunPromptProblem("x".repeat(8192)), "");
  assert.notEqual(dryRunPromptProblem(""), "");
  assert.notEqual(dryRunPromptProblem("a\u{0}b"), "");
  assert.notEqual(dryRunPromptProblem("x".repeat(8193)), "");
  assert.notEqual(dryRunPromptProblem("é".repeat(4097)), "");
  const s = addCombo(base(), "nexus", { name: "b", models: ["m2"] });
  assert.deepEqual(comboNames(s), ["a", "b"]);
  assert.deepEqual(comboNames(base()), ["a"], "original is not changed");
  const r = removeCombo(s, "a");
  assert.deepEqual(comboNames(r), ["b"]);
  assert.equal(r.picker.default, "");
  assert.equal(summary(s), "2 combos, default a");
  assert.equal(dryModel(""), "combo:auto");
  assert.equal(dryModel("b"), "combo:b");
});

test("addCombo stops at the combo limit", () => {
  let s = base();
  for (let i = 0; i < 40; i++) s = addCombo(s, "ollama", { name: `c${i}`, models: ["m"] });
  assert.equal(comboNames(s).length, 32);
});

test("loopbackUrl mirrors core/src/routing_pages.rs", () => {
  for (const ok of [
    "http://127.0.0.1:11434",
    "http://localhost",
    "https://127.0.0.2:5/",
    "http://[::1]:11434",
    "http://127.1.2.3",
  ]) {
    assert.ok(loopbackUrl(ok), ok);
  }
  for (const bad of [
    "http://evil.example",
    "http://127.0.0.1.evil.example",
    "http://127.0.0.1@evil.example",
    "http://user@127.0.0.1",
    "http://127.0.0.1/path",
    "http://127.0.0.1?x=1",
    "ftp://127.0.0.1",
    "http://10.0.0.1",
    "http://0.0.0.0",
    "127.0.0.1",
    "http://[::1",
    "http://localhost.evil.example",
    "http://127.0.0.1:0",
    "http://127.0.0.1:65536",
    "http://127.0.0.1:+80",
    "http://127.0.0.1:abc",
    "HTTP://127.0.0.1:11434",
    "http://0x7f000001",
    "http://127.00.0.1",
    "http://127.1",
    "http://[::ffff:127.0.0.1]:11434",
    "http://127.0.0.1\r\nHost: evil",
  ]) {
    assert.ok(!loopbackUrl(bad), bad);
  }
});

test("picker, decider, per-combo budget edits and setupProblem parity", () => {
  let s = base();
  assert.equal(setupProblem(s), "");
  assert.deepEqual(knownComboModels(s), ["m"]);

  // Update combo budgets, description and RTK in place without mutating original.
  const edited = updateCombo(s, "ollama", "a", {
    description: "Primary code combo",
    max_requests_per_minute: 60,
    max_tokens_per_hour: 1_000_000,
    rtk: true,
    rtk_max_tool_chars: 16_000,
    tiers: ["own", "slot"],
  });
  assert.equal(setupProblem(edited), "");
  assert.equal(s.ollama.combos[0].description, undefined, "original combo untouched");
  assert.equal(edited.ollama.combos[0].max_requests_per_minute, 60);

  // Add a NEXUS combo and verify nexus-first mode + rules + removal cleanup.
  s = addCombo(edited, "nexus", { name: "nx", models: ["nexus-chat"], tiers: ["own"] });
  s = { ...s, nexus: { ...s.nexus, pass_fields: ["nexus_inject"], inject_relay: true } };
  s = setPickerMode(s, "nexus-first");
  assert.equal(s.picker.nexus_combo, "nx");
  assert.equal(setupProblem(s), "");
  s = addRule(s, { has_tools: true, min_prompt_tokens: 100, max_prompt_tokens: 4000, combo: "nx" });
  s = updateRule(s, 0, { has_tools: undefined, min_prompt_tokens: 500 });
  assert.equal(s.picker.rules?.[0].has_tools, undefined);
  assert.equal(s.picker.rules?.[0].min_prompt_tokens, 500);
  assert.equal(setupProblem(s), "");
  assert.equal(summary(s), "2 combos, default a");

  // Removing a combo referenced by rules cleans dangling references.
  const afterRemove = removeCombo(s, "nx");
  assert.equal(afterRemove.picker.nexus_combo, undefined);
  assert.equal(afterRemove.picker.rules?.length, 0);
  assert.notEqual(setupProblem(afterRemove), "", "nexus-first now lacks a nexus_combo");

  // Switching to decision seeds a valid loopback decider; leaving nexus-first clears nexus_combo.
  let d = setPickerMode(s, "decision");
  assert.equal(d.picker.nexus_combo, undefined);
  assert.deepEqual(d.decider, defaultDecider());
  assert.equal(setupProblem(d), "");
  assert.notEqual(deciderProblem({ url: "http://evil.example", models: ["pjev-2b"] }), "");
  assert.notEqual(deciderProblem({ models: [] }), "");
  assert.notEqual(deciderProblem({ models: ["a", "b", "c", "d", "e"] }), "");
  assert.notEqual(deciderProblem({ models: ["pjev-2b"], confidence: 0.4 }), "");
  assert.notEqual(deciderProblem({ models: ["pjev-2b"], confidence: Number.NaN }), "");
  assert.notEqual(deciderProblem({ models: ["pjev-2b"], timeout_ms: 99 }), "");
  assert.notEqual(deciderProblem({ models: ["pjev-2b"], timeout_ms: 30_001 }), "");
  d = setDecider(d, undefined);
  assert.notEqual(setupProblem(d), "", "decision mode needs a decider block");

  // Picker validation parity.
  assert.notEqual(pickerProblem({ mode: "random" as never, default: "a" }, ["a"], []), "");
  assert.notEqual(pickerProblem({ mode: "rules", default: "ghost" }, ["a"], []), "");
  assert.notEqual(pickerProblem({ mode: "rules", default: "a" }, [], []), "");
  assert.notEqual(pickerProblem({ mode: "rules", default: "a", nexus_combo: "nx" }, ["a"], ["nx"]), "");
  assert.notEqual(pickerProblem({ mode: "nexus-first", default: "a", nexus_combo: "a" }, ["a"], ["nx"]), "");
  assert.notEqual(pickerProblem({ mode: "rules", default: "a", rules: [{ combo: "ghost" }] }, ["a"], []), "");
  assert.notEqual(pickerProblem({ mode: "rules", default: "a", rules: [{ combo: "a", min_prompt_tokens: 10, max_prompt_tokens: 5 }] }, ["a"], []), "");
  assert.notEqual(pickerProblem({ mode: "rules", default: "a", rules: Array.from({ length: 17 }, () => ({ combo: "a" })) }, ["a"], []), "");

  // Rule cap and removal.
  let many = base();
  for (let i = 0; i < 20; i++) many = addRule(many, { combo: "a" });
  assert.equal(many.picker.rules?.length, 16);
  assert.equal(removeRule(many, 0).picker.rules?.length, 15);

  // Pool-level and global setup validation parity.
  assert.notEqual(setupProblem({ ...base(), version: 2 }), "");
  assert.notEqual(setupProblem({ ...base(), ollama: { combos: [{ name: "a", models: ["m"] }], inject_relay: true } }), "");
  assert.notEqual(setupProblem({ ...base(), nexus: { combos: [], pass_fields: ["steal"] } }), "");
  assert.notEqual(setupProblem({ ...base(), nexus: { combos: [], pass_fields: ["nexus_inject", "nexus_inject"] } }), "");
  assert.notEqual(setupProblem({ ...base(), nexus: { combos: [], inject_relay: true } }), "");
  assert.notEqual(setupProblem({ ...base(), nexus: { combos: [{ name: "a", models: ["m"] }] } }), "", "dup across pools");
  assert.notEqual(setupProblem({ ...base(), ollama: { combos: [{ name: "a", models: ["m"], description: "x".repeat(70_000) }] } }), "");
});

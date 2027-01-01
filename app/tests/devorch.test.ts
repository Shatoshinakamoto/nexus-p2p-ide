/**
 * tests/devorch.test.ts -- unit tests for src/lib/devorch.ts and src/lib/routingPages.ts (run with `npm test`).
 * Includes malicious inputs: shell metacharacters, path traversal, oversize and wrong-case values (CWE-78, CWE-22).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { cleanAbs, cleanProgramAbs, codexProblem, devorchProblem, hostOk, peerOk, poolLine, portsOk, sha256Ok, shellLine, slotsProblem } from "../src/lib/devorch.ts";
import { addCombo, comboNames, comboProblem, dryModel, dryRunPromptProblem, modelOk, nameOk, removeCombo, splitModels, summary } from "../src/lib/routingPages.ts";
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

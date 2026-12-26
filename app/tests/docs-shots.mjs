// tests/docs-shots.mjs -- takes the documentation screenshots of the IDE (welcome, editor, search, source control,
// gateways, agent chat, change review, missions, run and test, run approval, benchmark scores, a model below the
// minimum) for README.md, docs/user-guide.md and docs/features/benchmark-scores.md.
// Run: `npm run build && node tests/docs-shots.mjs [output folder]` (default: ../docs/images).
//
// Purpose: keep the pictures in docs/images/ reproducible. It reuses the fake Tauri bridge of tests/ui-smoke.mjs (the
// in-memory workspace the UI test checks), taken as source text so the two never drift apart, and replaces only the
// workspace files and the agent's answers with a small, friendly sample project.
// Trust boundary: documentation only; nothing here ships in the app. The page is served from dist/ on 127.0.0.1 under
// the app's real CSP, and no request leaves the machine. The sample gateway key below is a placeholder, not a secret.
// Security: ui-smoke's sample data holds hostile strings on purpose (it proves they render as text, CWE-79); `tidy`
// swaps them for plain text in the pictures only.
// Dependencies: playwright (preinstalled in the test environment, not a project dependency), node:http, node:fs.
import { createRequire } from "node:module";
import { createServer } from "node:http";
import { readFile, stat, mkdir } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const here = fileURLToPath(new URL(".", import.meta.url));
const dist = join(here, "..", "dist");
const out = process.argv[2] ?? join(here, "..", "..", "docs", "images");
await mkdir(out, { recursive: true });
const conf = JSON.parse(await readFile(join(here, "..", "src-tauri", "tauri.conf.json"), "utf8"));
const csp = conf.app.security.csp;

// The fake bridge is the `fake` arrow function of ui-smoke.mjs.
const smoke = await readFile(join(here, "ui-smoke.mjs"), "utf8");
const from = smoke.indexOf("const fake = () => {");
const to = smoke.indexOf("\nconst checks = [];");
if (from < 0 || to < 0) throw new Error("ui-smoke.mjs changed shape: const fake = () => {...} not found");
const fakeSource = smoke.slice(from + "const fake = ".length, to).trim().replace(/;$/, "");

const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".ttf": "font/ttf", ".svg": "image/svg+xml", ".png": "image/png" };
const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  const file = normalize(join(dist, url.pathname === "/" ? "index.html" : decodeURIComponent(url.pathname)));
  // SECURITY (test server): only files under dist/ are served, on loopback only.
  if (!file.startsWith(dist)) return res.writeHead(403).end();
  try {
    if (!(await stat(file)).isFile()) throw new Error("not a file");
    res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream", "content-security-policy": csp });
    res.end(await readFile(file));
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

/** Runs in the page after the fake: a friendlier sample project and agent, and plain text for ui-smoke's hostile strings. */
function tidy() {
  const files = new Map([
    ["src/server.py", "\"\"\"Shop API: a tiny HTTP service for orders.\"\"\"\nimport os\n\nfrom src.orders import list_orders\n\nREQUEST_TIMEOUT = 5  # seconds\n\n\ndef fetch(url: str) -> bytes:\n    \"\"\"Fetch a URL with the shop's timeout.\"\"\"\n    import urllib.request\n    with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT) as r:\n        return r.read()\n\n\ndef handle(path: str) -> dict:\n    if path == \"/orders\":\n        return {\"orders\": list_orders()}\n    return {\"error\": \"not found\"}\n"],
    ["src/orders.py", "\"\"\"Orders kept in memory.\"\"\"\n\nORDERS = [{\"id\": 1, \"item\": \"tea\", \"qty\": 2}]\n\n\ndef list_orders() -> list:\n    return list(ORDERS)\n"],
    ["tests/test_orders.py", "from src.orders import list_orders\nfrom src.server import handle\n\n\ndef test_list_orders():\n    assert list_orders()[0][\"item\"] == \"tea\"\n\n\ndef test_unknown_path():\n    assert handle(\"/nothing\") == {\"error\": \"not found\"}\n"],
    ["tests/test_timeout.py", "import importlib\n\nfrom src import server\n\n\ndef test_timeout_default():\n    assert server.REQUEST_TIMEOUT == 5\n\n\ndef test_timeout_from_environment(monkeypatch):\n    monkeypatch.setenv(\"SHOP_TIMEOUT\", \"2.5\")\n    assert importlib.reload(server).REQUEST_TIMEOUT == 2.5\n"],
    ["README.md", "# Shop API\n\nA tiny example service. Run `python -m src.server`.\n\nTimeouts: REQUEST_TIMEOUT in src/server.py.\n"],
    ["requirements.txt", "pytest==9.1.1\n"],
  ]);
  // What `python3 -m pytest -v -p no:cacheprovider` (the command of the app, core/src/testparse.rs) printed for exactly
  // these files with the accepted change, on 2026-12-26 with pytest 9.1.1. The three lines about the computer are left out.
  const tests = ["tests/test_orders.py::test_list_orders", "tests/test_orders.py::test_unknown_path", "tests/test_timeout.py::test_timeout_default", "tests/test_timeout.py::test_timeout_from_environment"];
  const stdout = [`${"=".repeat(29)} test session starts ${"=".repeat(30)}`, "collecting ... collected 4 items", "",
    ...tests.map((t, i) => `${t} PASSED`.padEnd(73) + `[${String(25 * (i + 1)).padStart(3)}%]`), "", `${"=".repeat(30)} 4 passed in 0.02s ${"=".repeat(31)}`].join("\n");
  window.__rail = {
    updates: [{ tests: tests.map((name, id) => ({ id, name, state: "passed" })), passed: 4, failed: 0, skipped: 0, more: false }],
    result: { exit_code: 0, stdout, stderr: "", tests: { passed: 4, failed: 0, skipped: 0, total: 4, failures: [] } },
  };
  const sha = async (t) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const list = (rel) => {
    const prefix = rel === "" ? "" : rel + "/";
    const names = new Map();
    for (const p of files.keys()) {
      if (!p.startsWith(prefix)) continue;
      const rest = p.slice(prefix.length);
      const i = rest.indexOf("/");
      names.set(i >= 0 ? rest.slice(0, i) : rest, i >= 0 ? "dir" : "file");
    }
    const entries = [...names].map(([name, kind]) => ({ name, rel: prefix + name, kind, size: kind === "file" ? files.get(prefix + name).length : 0 }));
    entries.sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "dir" ? -1 : 1));
    return { entries, truncated: false };
  };
  const pending = new Map();
  const clean = (v) => {
    if (typeof v === "string") {
      if (!v.includes("<")) return v;
      if (v === "run_tests pytest <i>now</i>") return "run_tests pytest";
      if (v === "<b>bold</b> idea") return "Run the tests on every push, so a broken change is caught before review.";
      if (v === "HumanEval+ <i>x</i>") return "HumanEval+"; // NBS-51
      return v.replace(/<script>.*?<\/script>/g, "").replace(/<img[^>]*>/g, "").replace(/<[^>]*>/g, "");
    }
    // The card of a test run, as core/src/runner.rs (detail) and core/src/command_risk.rs answer for `pytest`.
    if (v && v.kind === "approval" && v.summary === "run_tests pytest <i>now</i>") return { ...v, summary: "run_tests pytest", detail: "test framework: pytest\nfolder: (the open folder)\ntime limit: 120 s", risk: { level: "low", reasons: [] } };
    if (Array.isArray(v)) return v.filter((x) => !(typeof x === "string" && /^<img/.test(x))).map(clean);
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).filter(([, x]) => !(typeof x === "object" && x && typeof x.rel === "string" && x.rel.startsWith("<img"))).map(([k, x]) => [k, clean(x)]));
    return v;
  };
  const core = window.__TAURI_INTERNALS__;
  const invoke = core.invoke.bind(core);
  const callbacks = new Map();
  const transform = core.transformCallback.bind(core);
  core.transformCallback = (fn) => { const id = transform((p) => fn(clean(p))); callbacks.set(id, (p) => fn(clean(p))); return id; };
  core.invoke = async (cmd, args) => {
    switch (cmd) {
      case "list_dir": return list(args.rel);
      case "read_file": { const t = files.get(args.rel); if (t === undefined) throw "file or folder not found"; return { text: t, version: await sha(t) }; }
      case "write_file": files.set(args.rel, args.text); return sha(args.text);
      case "search": {
        const q = args.query.toLowerCase(); const matches = [];
        for (const [rel, t] of files) t.split("\n").forEach((l, i) => { if (l.toLowerCase().includes(q)) matches.push({ rel, line: i + 1, preview: l.trim() }); });
        return { matches, truncated: false };
      }
      case "scm_status": {
        await invoke(cmd, args); // ui-smoke's first answer is a refusal; take it here so the picture shows the list
        const r = await invoke(cmd, args);
        return clean({ ...r, status: r.status && { ...r.status, files: [
          { rel: "src/server.py", index: ".", work: "M", conflict: false, untracked: false, actionable: true },
          { rel: "src/orders.py", index: "M", work: ".", conflict: false, untracked: false, actionable: true },
          { rel: "tests/test_timeout.py", index: ".", work: "?", conflict: false, untracked: true, actionable: true }] } });
      }
      case "scm_log": return [{ id: "4f2a9c1", subject: "Add the orders endpoint", author: "You", time: 1794800000 }, { id: "a71be03", subject: "First commit", author: "You", time: 1794700000 }];
      case "agent_send": {
        if (args.runs || window.__bench.floors.agent) return invoke(cmd, args); // with a minimum set, the fake decides
        const cb = callbacks.get(args.onEvent.id);
        const evs = [
          { kind: "tool", name: "read_file", target: "src/server.py", ok: true },
          { kind: "tool", name: "search", target: "REQUEST_TIMEOUT", ok: true },
          { kind: "delta", text: "The timeout is fixed at 5 seconds in `src/server.py`. I suggest reading it from the `SHOP_TIMEOUT` environment variable, with 5 as the default:\n\n```python\nREQUEST_TIMEOUT = float(os.environ.get(\"SHOP_TIMEOUT\", \"5\"))\n```\n\nThe change is below for you to review. Nothing is written until you accept it." },
        ];
        evs.forEach((message, index) => cb({ index, message }));
        cb({ index: evs.length, end: true });
        const before = files.get("src/server.py");
        pending.set("src/server.py", { before, after: before.replace("REQUEST_TIMEOUT = 5  # seconds", "# Seconds; set SHOP_TIMEOUT to change it.\nREQUEST_TIMEOUT = float(os.environ.get(\"SHOP_TIMEOUT\", \"5\"))").replace("Fetch a URL with the shop's timeout.", "Fetch a URL and wait at most REQUEST_TIMEOUT seconds."), created: false });
        return { steps: 3, tool_calls: 2, pending: pending.size, finish_reason: "stop" };
      }
      case "changes_list": return [...pending].map(([rel, c]) => ({ rel, created: c.created, added: 3, removed: 2 }));
      // What core/src/edit_hunks.rs (compute_hunks) and core/src/symbol_outline.rs answer for src/server.py, 2026-12-26.
      case "change_parts": return [
        { id: 0, before_start: 5, before_len: 1, before_lines: ["REQUEST_TIMEOUT = 5  # seconds\n"], after_lines: ["# Seconds; set SHOP_TIMEOUT to change it.\n", "REQUEST_TIMEOUT = float(os.environ.get(\"SHOP_TIMEOUT\", \"5\"))\n"] },
        { id: 1, before_start: 9, before_len: 1, before_lines: ["    \"\"\"Fetch a URL with the shop's timeout.\"\"\"\n"], after_lines: ["    \"\"\"Fetch a URL and wait at most REQUEST_TIMEOUT seconds.\"\"\"\n"] }];
      case "symbol_outline": return args.rel === "src/server.py" ? { symbols: [{ kind: "function", name: "fetch", line: 9, end_line: 15, children: [] }, { kind: "function", name: "handle", line: 16, end_line: 20, children: [] }], truncated: false } : null;
      case "change_get": { const c = pending.get(args.rel); if (!c) throw "that change is no longer pending"; return { rel: args.rel, ...c }; }
      case "change_accept": { const c = pending.get(args.rel); files.set(args.rel, c.after); pending.delete(args.rel); return sha(c.after); }
      case "change_reject": pending.delete(args.rel); return null;
      default: return clean(await invoke(cmd, args));
    }
  };
}

const browser = await chromium.launch();
/** Opens the IDE with the fake bridge in a new window; `scale` is the number of picture points per screen point. */
const open = async (scale) => {
  const p = await browser.newPage({ viewport: { width: 1400, height: 860 }, deviceScaleFactor: scale, colorScheme: "dark" });
  p.setDefaultTimeout(10000);
  await p.addInitScript(`(${fakeSource})();`);
  await p.addInitScript(tidy);
  if (conf.app?.security?.freezePrototype) await p.addInitScript(() => Object.freeze(Object.prototype));
  await p.goto(`http://127.0.0.1:${port}/`);
  return p;
};
const page = await open(1);
const taken = [];
const shot = async (name) => { await page.waitForTimeout(600); await page.screenshot({ path: join(out, `${name}.png`) }); taken.push(`${name}.png`); };
const files = page.getByRole("navigation", { name: "Files" });

await page.getByText("No folder is open.").waitFor({ timeout: 10000 });
await shot("welcome");
await page.getByRole("button", { name: "Open folder" }).first().click();
await files.getByText("README.md").waitFor();
await files.getByText("src").click();
await files.getByText("orders.py").click();
await files.getByText("server.py").click();
await page.locator(".monaco-editor .view-lines").getByText("REQUEST_TIMEOUT").first().waitFor({ timeout: 10000 });
const outline = page.getByRole("region", { name: "Outline" });
await outline.getByRole("button", { name: "Outline" }).click();
await outline.getByText("handle", { exact: true }).waitFor();
await shot("editor");
await outline.getByRole("button", { name: "Outline" }).click(); // closed again for the other pictures

await page.getByRole("button", { name: "Search" }).click();
await page.getByLabel("Search in workspace (plain text)").fill("timeout");
await page.keyboard.press("Enter");
await page.getByText(/results? in \d+ files?/).waitFor();
await shot("search");

await page.getByRole("button", { name: "Source control", exact: true }).click();
await page.getByRole("region", { name: "Changes", exact: true }).getByText("src/server.py").waitFor();
await page.getByLabel("Commit message").fill("Read the request timeout from SHOP_TIMEOUT");
await shot("source-control");

await page.getByRole("button", { name: "Agent chat", exact: true }).click();
await page.getByRole("button", { name: "Open Gateways" }).click();
await page.getByRole("button", { name: "Add gateway" }).click();
await page.getByLabel("Gateway name").fill("Home");
await page.getByLabel("Gateway address").fill("https://gateway.example.org");
await page.getByLabel("Gateway key").fill("p2p_example_placeholder_key");
await page.getByRole("button", { name: "Add by address" }).click();
await page.getByRole("list", { name: "Saved gateways" }).getByText("key in keychain").waitFor();
await page.getByRole("button", { name: "Check" }).click();
await page.getByText("12 ms, 2 models").waitFor();
await page.getByLabel("Directory address").fill("https://directory.example.org/");
await page.getByRole("button", { name: "Add directory" }).click();
await page.getByRole("button", { name: "Refresh list" }).click();
await page.getByRole("list", { name: "Public gateway list" }).getByText("41 ms").waitFor();
await page.getByRole("list", { name: "Saved gateways" }).scrollIntoViewIfNeeded(); // the view is longer than the window
await shot("gateways");

await page.getByRole("button", { name: "Agent chat", exact: true }).click();
await page.getByLabel("Model").locator("option", { hasText: "tiny-model" }).waitFor({ state: "attached" });
await page.getByLabel("Message", { exact: true }).fill("Can the request timeout be set without editing the code?");
await page.keyboard.press("Control+Enter");
await page.getByRole("list", { name: "Pending changes" }).getByText("src/server.py").waitFor();
await shot("agent-chat");
await page.getByRole("button", { name: "Review src/server.py" }).click();
const dlg = page.getByRole("dialog", { name: "Review change to src/server.py" });
await dlg.locator(".monaco-diff-editor").waitFor();
await dlg.getByText("line 10: +1 -1").waitFor(); // both parts of the change are listed
await page.setViewportSize({ width: 1760, height: 1081 }); // the editor shows two columns only when it is wide enough
await shot("review-change");
await page.setViewportSize({ width: 1400, height: 860 });
await dlg.getByRole("button", { name: "Accept and save" }).click();
await dlg.waitFor({ state: "detached" });

await page.getByRole("button", { name: "Missions: Autopilot and Auto Improve", exact: true }).click();
await page.getByRole("button", { name: "Create project and link" }).click();
await page.getByRole("button", { name: /Send folder to the project/ }).click();
await page.getByLabel("Last send").waitFor();
await page.getByRole("checkbox", { name: "Autopilot" }).check();
await page.getByRole("button", { name: /Autopilot on/ }).waitFor();
await page.getByLabel("Mission goal").fill("Add a test for the SHOP_TIMEOUT setting and make every test pass");
await page.getByRole("button", { name: "Start Autopilot" }).click();
await page.getByRole("button", { name: "Review approval" }).waitFor();
await shot("missions");

await page.getByRole("button", { name: "Run and test", exact: true }).click();
await page.getByRole("button", { name: "Run pytest tests" }).click();
await page.getByText(/4 passed/).first().waitFor();
await shot("run-and-test");

await page.getByRole("button", { name: "Agent chat", exact: true }).click();
await page.getByRole("button", { name: "New chat" }).click();
const runsBtn = page.getByRole("button", { name: "Runs", exact: true });
if ((await runsBtn.getAttribute("aria-pressed")) !== "true") await runsBtn.click();
await page.getByLabel("Message", { exact: true }).fill("Run the tests, please");
await page.keyboard.press("Control+Enter");
await page.getByRole("alertdialog", { name: "Run request" }).waitFor();
await shot("run-approval");

// NBS-51: one part of the window each, so with twice the points.
const near = await open(2);
const part = async (name, place) => { await near.waitForTimeout(600); await place.screenshot({ path: join(out, `${name}.png`) }); taken.push(`${name}.png`); };
await near.getByRole("button", { name: "Open folder" }).first().click();
await near.getByRole("button", { name: "Agent chat", exact: true }).click();
await near.getByRole("button", { name: "Open Gateways" }).click();
await near.getByRole("button", { name: "Add gateway" }).click();
await near.getByLabel("Gateway name").fill("Home");
await near.getByLabel("Gateway address").fill("https://gateway.example.org");
await near.getByLabel("Gateway key").fill("p2p_example_placeholder_key");
await near.getByRole("button", { name: "Add by address" }).click();
await near.getByRole("list", { name: "Saved gateways" }).getByText("key in keychain").waitFor();
const scores = near.getByRole("region", { name: "Benchmark scores" });
await scores.getByRole("button", { name: "Choose file: Results per kind of computer" }).click();
await scores.getByRole("button", { name: "Choose file: Scores" }).click();
await scores.getByLabel("This computer is").fill("gpu-24g");
await scores.getByRole("button", { name: "Save class" }).click();
const add = scores.getByRole("form", { name: "Add a minimum score" });
const minimums = scores.getByRole("list", { name: "Minimum scores" });
for (const [work, measure, min, said] of [["agent", "type:t2t", "600", "at least 600"], ["agent", "benchmark:humaneval-plus", "60", "at least 60"], ["autopilot", "type:t2t", "700", "at least 700"]]) {
  await add.getByLabel("Kind of work").selectOption(work);
  await add.getByLabel("Benchmark or type").selectOption(measure);
  await add.getByLabel("Minimum", { exact: true }).fill(min);
  await add.getByRole("button", { name: "Add minimum" }).click();
  await minimums.getByText(said).first().waitFor();
}
await part("benchmark-scores", scores);
await near.getByRole("button", { name: "Agent chat", exact: true }).click();
await near.getByLabel("Model").locator("option", { hasText: "tiny-model" }).waitFor({ state: "attached" });
const tools = near.getByRole("button", { name: "Tools", exact: true });
if ((await tools.getAttribute("aria-pressed")) !== "true") await tools.click();
await near.getByLabel("Message", { exact: true }).fill("Can the request timeout be set without editing the code?");
await near.keyboard.press("Control+Enter");
await near.getByText(/not sent, your minimum score for agent work is not met/).waitFor();
await near.setViewportSize({ width: 1400, height: 480 }); // less empty space between the answer and the message box
await part("benchmark-minimum", near.getByRole("log", { name: "Messages" }).locator("xpath=.."));

await browser.close();
server.close();
console.log(`${taken.length} screenshots in ${out}:\n${taken.join("\n")}`);

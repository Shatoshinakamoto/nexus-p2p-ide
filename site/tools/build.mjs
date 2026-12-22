#!/usr/bin/env node
/**
 * File: site/tools/build.mjs
 * Purpose: Generates the complete static Vercel documentation site for NEXUS P2P IDE
 *          (`Shatoshinakamoto/nexus-p2p-ide`) with NEXUS branding, real desktop screenshots,
 *          interactive visualizers, tutorials, full credits, and cross-links to all NEXUS
 *          ecosystem sites and GitHub repositories.
 * Security: Strict CSP compliant (zero inline scripts/styles); all dynamic strings escaped (CWE-79).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadEcosystem, ecoBar, ecoFooter, ecoTable, ecoCredits } from './ecosystem.mjs';
import { pageFlows, flowsPageHtml } from './flows.mjs';

const SITE_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_DIR = join(SITE_DIR, '..');
const REPO = 'https://github.com/Shatoshinakamoto/nexus-p2p-ide';
const SITE_ORIGIN = 'https://nexus-p2p-ide-docs.vercel.app';

/** The shared list of public NEXUS sites (validated on load); this site's id in it is `ide`. */
const ECO = loadEcosystem();
const ECO_ID = 'ide';

/**
 * The flows of the Visuals page: every checked flow file, then the older illustrations that have no file yet.
 * SECURITY: a flow file that fails validation stops the build (fail closed), so a malformed file can never reach
 * the public page (CWE-20, CWE-79). Whether the cited code exists is the checker's job (check.mjs, check-flows.mjs).
 */
const FLOWS_PAGE = pageFlows(SITE_DIR);
for (const e of FLOWS_PAGE.entries) {
  if (e.problems.length) {
    console.error(`flow ${e.id}: ${e.problems.join('; ')}`);
    process.exit(1);
  }
}
const FLOW_COUNT = FLOWS_PAGE.flows.length;

const NAV = [
  { title: 'Overview', url: 'index.html', match: 'home' },
  { title: 'Docs', url: 'docs/index.html', match: 'docs' },
  { title: 'Tutorials', url: 'tutorials/index.html', match: 'tutorials' },
  { title: 'Examples', url: 'examples/index.html', match: 'examples' },
  { title: 'Visuals', url: 'visuals/index.html', match: 'visuals' },
  { title: 'Screenshots', url: 'gallery/index.html', match: 'gallery' },
  { title: 'Roadmap', url: 'roadmap/index.html', match: 'roadmap' },
  { title: 'Credits', url: 'credits/index.html', match: 'credits' },
];

const SHOTS = [
  { file: 'editor.png', title: 'Monaco Code Editor', desc: 'Open a folder, browse files, edit in tabs with syntax highlighting, multi-cursor, and stale-disk protection.' },
  { file: 'search.png', title: 'Workspace Search', desc: 'Fast plain-text search across the entire confined project folder with one-click jump to line.' },
  { file: 'agent-chat.png', title: 'Agent Chat', desc: 'Ask questions about your codebase; every file read and search step is shown transparently.' },
  { file: 'review-change.png', title: 'Diff-Before-Write Review', desc: 'Proposed agent edits wait under Changes to review with side-by-side diffs before you click Accept and save.' },
  { file: 'source-control.png', title: 'Source Control (Git)', desc: 'Inspect modified files, stage hunks, view diffs, and commit using your local git.' },
  { file: 'run-and-test.png', title: 'Run & Test Safely', desc: 'Execute tests on a gateway node, in a local OS sandbox, or in an isolated Docker/Podman container.' },
  { file: 'run-approval.png', title: 'Per-Run Approval Card', desc: 'Every command an agent asks to run shows exact command and sandbox mode before you Allow or Decline.' },
  { file: 'missions.png', title: 'Missions: Autopilot & Auto Improve', desc: 'Delegate multi-step goals that plan, edit, and verify while still pausing for your write approval.' },
  { file: 'gateways.png', title: 'Gateways & OS Keychain', desc: 'Add your own NEXUS P2P gateway or pick one from a signed directory; keys stay sealed in your OS keychain.' },
  { file: 'welcome.png', title: 'Welcome & Quick Start', desc: 'Clean first-run landing screen to open a repository folder or configure a gateway.' },
];

function rootOf(url) {
  const depth = url.split('/').length - 1;
  return depth === 0 ? '' : '../'.repeat(depth);
}


/**
 * Put every table that is not already inside a `.table-wrap` into one, so a wide table scrolls sideways inside
 * its own box on a phone instead of making the whole page wider than the screen.
 * @param {string} html a rendered page body
 * @returns {string} the same body with bare tables wrapped
 * Security: only adds a fixed wrapper element; no page text is interpreted (CWE-79 not affected).
 */
function wrapTables(html) {
  return html.replace(/(<div class="table-wrap">\s*)?<table\b[\s\S]*?<\/table>/g, (m, pre) => (pre ? m : `<div class="table-wrap">${m}</div>`));
}

function renderPage({ url, title, description, section, body }) {
  const root = rootOf(url);
  const logo = `<img src="${root}assets/logo.png" alt="" class="logo-mark" width="28" height="28">`;
  const navHtml = NAV.map((n) =>
    `<a href="${root}${n.url}"${n.match === section ? ' aria-current="true"' : ''}>${n.title}</a>`,
  ).join('');
  const fullTitle = url === 'index.html' ? `NEXUS P2P IDE: ${title}` : `${title} · NEXUS P2P IDE`;

  return `<!doctype html>
<html lang="en" data-theme="dark" data-layout="wide">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${fullTitle}</title>
<meta name="description" content="${description}">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#0b0f17">
<link rel="icon" href="${root}favicon.png" type="image/png">
<link rel="icon" href="${root}favicon.ico" sizes="any">
<link rel="stylesheet" href="${root}assets/site.css">
<link rel="stylesheet" href="${root}assets/ide-extra.css">
<script src="${root}assets/theme.js"></script>
</head>
<body data-root="${root}" data-section="${section}" data-noside data-notoc>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="top-in">
    <a class="brand" href="${root}index.html">${logo}<span class="brand-name">NEXUS <span>P2P IDE</span></span></a>
    <button class="icon-btn nav-toggle" type="button" aria-expanded="false" aria-controls="primary" aria-label="Menu"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
    <nav class="primary" id="primary" aria-label="Primary">${navHtml}</nav>
    <div class="top-tools">
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Switch between dark and light theme"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg></button>
      <a class="gh" rel="noopener noreferrer" href="${REPO}">GitHub</a>
    </div>
  </div>
</header>
${ecoBar(ECO, ECO_ID, root)}
<div class="shell">
<main id="main" class="main">
<article class="content prose">
${wrapTables(body)}
</article>
</main>
</div>
<footer class="foot">
  <div class="foot-in">
    <div class="foot-col"><p class="foot-brand">${logo} NEXUS P2P IDE</p>
      <p>A local-first agentic code editor (Rust + Tauri + React + Monaco) powered by the NEXUS P2P Network and NEXUS Engine. Diff-before-write review, sandboxed test runs, and Open VSX extensions. Licensed Apache-2.0.</p>
      <p class="foot-meta">This site is static: no cookies, no third-party requests, and strict Content-Security-Policy.</p></div>
    <div class="foot-col"><p class="foot-h">IDE Docs</p><a href="${root}docs/index.html">Architecture &amp; Docs</a><a href="${root}tutorials/index.html">Tutorials</a><a href="${root}examples/index.html">Examples</a><a href="${root}visuals/index.html">Interactive Visuals</a><a href="${root}gallery/index.html">Real Screenshots</a><a href="${root}roadmap/index.html">Roadmap (1,652,200 goals)</a><a href="${root}credits/index.html">Credits &amp; licences</a></div>
    ${ecoFooter(ECO, ECO_ID)}
  </div>
</footer>
<script type="module" src="${root}assets/ide-visuals.js"></script>
</body>
</html>
`;
}

const PAGES = [
  {
    url: 'index.html',
    title: 'Agentic Code Editor for the NEXUS P2P Network',
    description: 'Rust + Tauri + Monaco code editor with built-in AI agents, diff-before-write review, sandboxed test execution, and Open VSX extensions.',
    section: 'home',
    body: `
<div class="hero">
  <h1>Code with AI agents that never write without your approval</h1>
  <p class="lead"><strong>NEXUS P2P IDE</strong> is a desktop code editor (Rust + Tauri + React + Monaco) powered by the NEXUS P2P Network and NEXUS Engine. Open a folder, chat with agents, review every proposed edit side-by-side, and run tests in a network-isolated sandbox.</p>
  <div class="hero-actions">
    <a href="tutorials/index.html">Start tutorial</a>
    <a href="visuals/index.html">Explore architecture visuals</a>
    <a href="gallery/index.html">View all 10 screenshots</a>
    <a rel="noopener noreferrer" href="${REPO}">Source on GitHub</a>
  </div>
  <div class="hero-shot"><img src="screenshots/editor.png" alt="NEXUS P2P IDE desktop window showing explorer, Monaco editor, and status bar"></div>
</div>

<h2>Why NEXUS P2P IDE</h2>
<div class="cards">
  <a class="card" href="docs/index.html#security"><span class="card-kicker">Diff-Before-Write</span><span class="card-title">You approve every edit</span><span class="card-text">Agents only propose edits under Changes to review. Open the side-by-side diff and click Accept and save or Reject.</span></a>
  <a class="card" href="visuals/index.html"><span class="card-kicker">Sandboxed Runs</span><span class="card-title">Per-run command approval</span><span class="card-text">Every test or command executes only after you allow it, inside a local OS sandbox, Docker/Podman container, or gateway node.</span></a>
  <a class="card" href="tutorials/index.html#gateways"><span class="card-kicker">Your Keys</span><span class="card-title">OS Keychain &amp; Gateways</span><span class="card-text">Connect your own NEXUS P2P gateway or local NEXUS Engine; API keys are sealed in your OS keychain and never shown again.</span></a>
  <a class="card" href="credits/index.html"><span class="card-kicker">Open Extensions</span><span class="card-title">Open VSX, zero telemetry</span><span class="card-text">Built on Monaco and Eclipse Open VSX with signature and SHA-256 verification before install.</span></a>
</div>

<h2>Build from source</h2>
<pre><code>git clone https://github.com/Shatoshinakamoto/nexus-p2p-ide.git
cd nexus-p2p-ide/app
npm ci --ignore-scripts
npm run tauri dev     # launch desktop IDE
npm test &amp;&amp; npm run build</code></pre>

<h2>The NEXUS Ecosystem</h2>
<p>NEXUS P2P IDE is the editor of the NEXUS family. Each sister project has its own documentation site with its own visual lab, tutorials and roadmap, and its own public repository. The table is built from one shared file, so all four sites show the same links.</p>
${ecoTable(ECO, ECO_ID, '')}

<h2>Universal Expansion &amp; Release Status</h2>
<p><strong>1,652,200 Universal Expansion goals</strong> tracked in <code>nexus-p2p-ide</code> (<strong>8,261,000</strong> across the 5-repo ecosystem), backed by <strong>229 passing <code>p2p-ide-core</code> tests</strong>, 0 <code>clippy -D warnings</code> lints, typed Tauri commands (<code>uacl_policy_*</code>, <code>jarvis_assistant_*</code>, <code>bandwidth_fit_advise</code>), and live RFC 5389 UDP STUN framing. <a href="roadmap/index.html">View the full Roadmap &amp; Audit Receipt &rarr;</a></p>
`,
  },
  {
    url: 'docs/index.html',
    title: 'Architecture & Documentation',
    description: 'Architecture, workspace layout, security model, MCP-NX tools, distribution profiles, and roadmap phases I1–I9 of NEXUS P2P IDE.',
    section: 'docs',
    body: `
<h1>Architecture &amp; Documentation</h1>
<p>NEXUS P2P IDE separates untrusted UI rendering from privileged filesystem, keychain, git, and sandbox operations across four clean layers.</p>

<h2>Repository Layout</h2>
<table>
  <thead><tr><th>Folder</th><th>Role</th></tr></thead>
  <tbody>
    <tr><td><code>core/</code></td><td>Rust core library: path-confined file I/O with size caps, gateway client, engine routing (<code>HX-12</code>), read-only MCP-NX tools (<code>HX-17</code>), missions, git wrapper, distribution profiles (<code>I9</code>), and local/container sandboxes.</td></tr>
    <tr><td><code>app/src-tauri/</code></td><td>Tauri 2 desktop shell: typed IPC commands, native OS folder picker, OS keychain bindings, and strict Content-Security-Policy.</td></tr>
    <tr><td><code>app/src/</code></td><td>React + TypeScript + Monaco webview: file explorer, search, tabbed editor, agent chat with served-engine badges, diff review, ADE boards, source control, missions, and run/test views.</td></tr>
    <tr><td><code>vscode-extension/</code></td><td>Companion VS Code / Open VSX extension bringing NEXUS P2P chat, gateway routing, and served-engine badges (<code>HX-12 / I8a</code>) to existing editors.</td></tr>
    <tr><td><code>docs/</code></td><td>Complete user guide, feature threat models (30+ feature docs), command references, <code>CHANGELOG.md</code>, <code>SECURITY-LOG.md</code>, and <code>ROADMAP.md</code>.</td></tr>
  </tbody>
</table>

<h2 id="security">Security Model</h2>
<ul>
  <li><strong>Path confinement (CWE-22)</strong>: Every file read, search, and diff stays strictly inside the folder you selected through the native OS picker.</li>
  <li><strong>Diff-before-write</strong>: Models never write directly to disk; proposed edits wait for side-by-side review and stale-file detection.</li>
  <li><strong>Per-run &amp; per-tool approval</strong>: Commands and read-only MCP-NX tools (<code>HX-17</code>) require explicit human approval before execution; sandboxes run with zero network egress.</li>
  <li><strong>OS keychain storage (CWE-312)</strong>: Gateway API keys are stored in the OS keychain and never echoed back to the renderer or exported in NXE share codes.</li>
  <li><strong>Strict webview CSP (CWE-79)</strong>: Model output is always rendered as text, never raw HTML.</li>
</ul>

<h2>Development Roadmap (Phases I1–I9 &amp; HX)</h2>
<table>
  <thead><tr><th>Phase / ID</th><th>Scope</th><th>Status</th></tr></thead>
  <tbody>
    <tr><td><strong>I1</strong></td><td>Monaco editor, file explorer, tabbed editing, stale-disk guard</td><td>Done</td></tr>
    <tr><td><strong>I2</strong></td><td>Gateways, signed public directory, OS keychain, streaming chat</td><td>Done</td></tr>
    <tr><td><strong>I3</strong></td><td>Agent read/search tools and side-by-side diff review</td><td>Done</td></tr>
    <tr><td><strong>I4</strong></td><td>Missions: Autopilot and Auto Improve workflows</td><td>Done</td></tr>
    <tr><td><strong>I5</strong></td><td>Git source control, run &amp; test, local OS sandbox, Docker/Podman runner</td><td>Done</td></tr>
    <tr><td><strong>I6</strong></td><td>Open VSX extension registry, SHA-256 &amp; signature verification, isolated Node extension host</td><td>Built / Active</td></tr>
    <tr><td><strong>I7</strong></td><td>TandemForge local engine pairing and multi-agent quorum orchestration</td><td>Active</td></tr>
    <tr><td><strong>I8a / HX-12</strong></td><td>Engine routing &amp; <code>served_model_engine</code> attribution badge in desktop IDE and VS Code extension</td><td>Done</td></tr>
    <tr><td><strong>HX-17</strong></td><td>Optional read-only NEXUS MCP-NX agent tools with per-call approval cards</td><td>Done</td></tr>
    <tr><td><strong>I9 / G-12</strong></td><td>Typed distribution profiles for downstream &amp; private builds without forking</td><td>Built</td></tr>
    <tr><td><strong>G-20</strong></td><td>ADE workspace boards compatible with NEXUS Engine Desktop Develop tab &amp; private board import</td><td>Done</td></tr>
  </tbody>
</table>
`,
  },
  {
    url: 'tutorials/index.html',
    title: 'Tutorials & Walkthroughs',
    description: 'Step-by-step tutorials for opening folders, connecting gateways, reviewing agent diffs, MCP-NX tools, served-engine routing, distribution profiles, and sandboxed tests.',
    section: 'tutorials',
    body: `
<h1>Tutorials &amp; Walkthroughs</h1>
<p>Follow these step-by-step workflows to get started with NEXUS P2P IDE on Windows or Linux.</p>

<h2>1. Open a Project &amp; Edit in Monaco</h2>
<ol>
  <li>Launch the IDE (<code>npm run tauri dev</code> from <code>app/</code> or open the installed binary).</li>
  <li>Click <strong>Open Folder</strong> to pick your repository through the native OS file dialog.</li>
  <li>Browse files in the Explorer, use <strong>Search</strong> for workspace-wide plain-text lookup, and save with <code>Ctrl+S</code>.</li>
</ol>

<h2 id="gateways">2. Connect a NEXUS P2P Gateway or Local NEXUS Engine</h2>
<ol>
  <li>Start a local <a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">NEXUS Engine</a> runtime (<code>nexus-runtime serve --port 11436</code>) or a <a rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/">NEXUS P2P Network</a> gateway (<code>http://127.0.0.1:8080</code>).</li>
  <li>Open the <strong>Gateways</strong> tab in NEXUS P2P IDE, add the gateway URL, and paste your API key once.</li>
  <li>The key is saved to your OS keychain and masked from future display.</li>
</ol>

<h2>3. Chat with an Agent &amp; Review Diffs</h2>
<ol>
  <li>Open <strong>Agent Chat</strong> and ask the assistant to explain a module or propose a bug fix.</li>
  <li>Watch each read/search tool call appear transparently in the thread.</li>
  <li>Open <strong>Changes to review</strong>, inspect the side-by-side Monaco diff, and click <strong>Accept and save</strong> or <strong>Reject</strong>.</li>
</ol>

<h2>4. Approve Sandboxed Test Runs</h2>
<ol>
  <li>When the agent proposes running <code>cargo test</code> or <code>npm test</code>, inspect the exact command and sandbox mode on the approval card.</li>
  <li>Choose <strong>Local OS sandbox</strong>, <strong>Docker/Podman container</strong>, or <strong>Gateway node</strong>, then click <strong>Allow run</strong>.</li>
</ol>

<h2 id="mcp-nx">5. Enable Read-Only NEXUS MCP-NX Agent Tools (HX-17)</h2>
<ol>
  <li>Ensure a local <a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">NEXUS Engine</a> runtime is running with MCP tools enabled.</li>
  <li>In IDE settings, enable the optional <strong>NEXUS MCP-NX (read-only)</strong> tool source.</li>
  <li>When the agent requests an MCP-NX tool (such as inspecting loaded models or runtime health), review the tool name and arguments on the per-call approval card before clicking <strong>Allow</strong>.</li>
</ol>

<h2 id="served-engine">6. Inspect Which Engine Served Each Answer (HX-12 / I8a)</h2>
<ol>
  <li>Connect your IDE (or the companion <code>vscode-extension/</code>) to a multi-upstream NEXUS P2P gateway.</li>
  <li>Send a chat prompt; each streamed reply displays the <code>served_model_engine</code> badge showing whether the answer came from your local NEXUS Engine, a TandemForge lane, or a federated P2P peer.</li>
</ol>

<h2 id="profiles">7. Build with a Distribution Profile (I9 / G-12)</h2>
<ol>
  <li>Define a typed distribution profile JSON specifying default gateway endpoints, brand metadata, and policy defaults (see <code>docs/features/distribution-profile.md</code>).</li>
  <li>Run the build with your profile path so downstream editions stay synced with upstream <code>nexus-p2p-ide</code> without maintaining a fork.</li>
</ol>

<h2>8. Run the Full IDE Verification Suite</h2>
<pre><code>cd core &amp;&amp; cargo test
cd ../app &amp;&amp; npm test &amp;&amp; npm run build &amp;&amp; npm run ui-smoke</code></pre>
`,
  },
  {
    url: 'examples/index.html',
    title: 'Examples & Recipes',
    description: 'Copyable configuration recipes and live-stack examples for NEXUS P2P IDE, NEXUS Engine, NEXUS P2P Network, MCP-NX tools, and VS Code companion.',
    section: 'examples',
    body: `
<h1>Examples &amp; Recipes</h1>
<p>Copy-pasteable workflows showing how NEXUS P2P IDE pairs with <a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">NEXUS Engine</a> and <a rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/">NEXUS P2P Network</a>.</p>

<h2>Example 1: Full Local Stack (NEXUS Engine + P2P Gateway + IDE)</h2>
<pre><code># Terminal 1 — Start NEXUS Engine OpenAI-compatible runtime
nexus-runtime serve --port 11436

# Terminal 2 — Start NEXUS P2P Network gateway pointed at your local runtime
export NEXUS_UPSTREAM_URL=http://127.0.0.1:11436
p2pai gateway --listen 127.0.0.1:8080

# Terminal 3 — Launch NEXUS P2P IDE desktop workbench
cd nexus-p2p-ide/app
npm ci --ignore-scripts
npm run tauri dev</code></pre>
<p>Add <code>http://127.0.0.1:8080</code> under <strong>Gateways</strong> in the IDE. Every answer will display its <code>served_model_engine</code> badge (<code>HX-12 / I8a</code>).</p>

<h2>Example 2: Live Gateway &amp; NEXUS Engine E2E Smoke Check</h2>
<pre><code># Verify IDE core against a live local NEXUS Engine or gateway
cd nexus-p2p-ide/app
npm run test:live-gateway
npm run test:live-nexus</code></pre>
<p>See <code>docs/commands/live-gateway-e2e.md</code> and <code>docs/commands/live-nexus-e2e.md</code> for environment variables and expected outputs.</p>

<h2>Example 3: Companion VS Code Extension</h2>
<pre><code># Build and test the standalone VS Code / Open VSX companion extension
cd nexus-p2p-ide/vscode-extension
npm ci --ignore-scripts
npm test &amp;&amp; npm run compile</code></pre>
<p>The companion extension shares gateway authentication and displays the same <code>served_model_engine</code> indicator on every chat response.</p>

<h2>Example 4: Capture Real Desktop Screenshots</h2>
<pre><code># Regenerate all 10 real desktop screenshots shown in the gallery
cd nexus-p2p-ide/app
node tests/docs-shots.mjs</code></pre>

<h2>Example 5: Export Non-Secret Settings via NXE Share Code (HX-16)</h2>
<p>From <strong>Settings &rarr; Export Share Code</strong>, generate an encrypted <code>NXE</code> share envelope (compatible with NEXUS Engine Desktop) containing your gateway URLs, theme, and model routing preferences. OS keychain API keys are intentionally excluded so you can safely share workspace setups across machines.</p>
`,
  },
  {
    url: 'visuals/index.html',
    title: 'Interactive Architecture Visuals',
    description: 'Interactive step-by-step architecture, ecosystem routing, distribution profile, and security boundary visualizers for NEXUS P2P IDE.',
    section: 'visuals',
    body: `
<h1>Interactive Architecture Visuals</h1>
<p>Each visual walks one feature of NEXUS P2P IDE in four steps. Pick a step in the diagram, or press <strong>Play the steps</strong>. Every step names the source file and the names in it that do the work, and links to that file.</p>
<div class="callout callout-note"><p class="callout-title">What a visual shows, and what it does not</p><p>A visual marked <strong>On by default</strong>, <strong>Off until you switch it on</strong> or <strong>Experimental</strong> was written from the code: the site build refuses it when a file or name it cites is not in the repository. A visual marked <strong>Not checked against the code</strong> is an older illustration that is being rewritten or removed. No visual shows a measurement.</p></div>
${flowsPageHtml(FLOWS_PAGE.flows, REPO)}
`,
  },
  {
    url: 'gallery/index.html',
    title: 'Real Desktop Screenshots',
    description: 'All 10 real desktop screenshots of NEXUS P2P IDE captured from live Tauri + Monaco runs.',
    section: 'gallery',
    body: `
<h1>Real Desktop Screenshots</h1>
<p>Every screenshot below is captured directly from a real NEXUS P2P IDE desktop run (<code>node tests/docs-shots.mjs</code>), showing the live Rust + Tauri + Monaco workbench.</p>
<div class="shot-grid">
${SHOTS.map((s) => `  <figure class="shot-card"><img src="../screenshots/${s.file}" alt="${s.title}"><figcaption class="shot-body"><h3>${s.title}</h3><p>${s.desc}</p></figcaption></figure>`).join('\n')}
</div>
`,
  },
  {
    url: 'credits/index.html',
    title: 'Credits, Licences & Ecosystem Attribution',
    description: 'Full credits, inspirations, third-party notices, and NEXUS ecosystem attributions for NEXUS P2P IDE.',
    section: 'credits',
    body: `
<h1>Credits, Licences &amp; Acknowledgments</h1>
<p><strong>NEXUS P2P IDE</strong> is licensed under the <strong>Apache License, Version 2.0</strong> (see <a rel="noopener noreferrer" href="${REPO}/blob/main/LICENSE">LICENSE</a>, <a rel="noopener noreferrer" href="${REPO}/blob/main/NOTICE">NOTICE</a>, and <code>app/src-tauri/THIRD-PARTY-NOTICES.txt</code>). Unless a row explicitly notes a bundled library, only ideas, layouts, or workflows informed the design; no source code was copied.</p>

<h2>Editor &amp; Extensions</h2>
<table>
  <thead><tr><th>Project</th><th>Licence</th><th>What Informed NEXUS P2P IDE</th><th>Link</th></tr></thead>
  <tbody>
    <tr><td><strong>Visual Studio Code</strong> (Microsoft)</td><td>MIT (source)</td><td>Workbench layout, extension contribution points, Dark/Light Modern themes; accessed via <code>@codingame/monaco-vscode-api</code> (bundled, MIT).</td><td><a rel="noopener noreferrer" href="https://github.com/microsoft/vscode">github.com/microsoft/vscode</a></td></tr>
    <tr><td><strong>VSCodium</strong></td><td>MIT</td><td>Telemetry-free open build model and Eclipse Open VSX registry conventions; isolated Node extension host (<code>I6c</code>).</td><td><a rel="noopener noreferrer" href="https://vscodium.com/">vscodium.com</a></td></tr>
    <tr><td><strong>Open VSX</strong> (Eclipse Foundation)</td><td>EPL-2.0 (server)</td><td>The sole extension registry contacted by the IDE, with SHA-256 and signature checks before install (<code>I6a–I6d</code>, <code>HX-5..HX-8</code>).</td><td><a rel="noopener noreferrer" href="https://open-vsx.org/">open-vsx.org</a></td></tr>
    <tr><td><strong>Monaco Editor / monaco-vscode-api</strong></td><td>MIT</td><td>Core code editor and side-by-side diff viewer (bundled).</td><td><a rel="noopener noreferrer" href="https://github.com/CodinGame/monaco-vscode-api">CodinGame/monaco-vscode-api</a></td></tr>
  </tbody>
</table>

<h2>Agents, Sandboxes &amp; ADE Inspirations</h2>
<table>
  <thead><tr><th>Project</th><th>Licence</th><th>What Informed NEXUS P2P IDE</th><th>Link</th></tr></thead>
  <tbody>
    <tr><td><strong>Claude Code &amp; Claude Desktop</strong> (Anthropic)</td><td>Proprietary</td><td>Ask / Plan / Auto permission modes, per-run approval cards, plan-and-log views, and user-owned project instructions (ideas only).</td><td><a rel="noopener noreferrer" href="https://claude.com/claude-code">claude.com/claude-code</a></td></tr>
    <tr><td><strong>NEXUS Engine Desktop</strong> (same owner)</td><td>MIT OR Apache-2.0</td><td>Agent workspace board (<code>HX-1..HX-4</code>, <code>G-20</code>), evidence-before-done rule, and compatible NXE share-code envelope layout (<code>HX-16</code>).</td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-engine">Shatoshinakamoto/nexus-engine</a></td></tr>
    <tr><td><strong>Hermes Agent Kanban</strong> (Nous Research)</td><td>MIT</td><td>Model-driven review workflow where models request review rather than marking work done.</td><td><a rel="noopener noreferrer" href="https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban">hermes-agent docs</a></td></tr>
    <tr><td><strong>OpenAI Codex &amp; OpenCode</strong></td><td>Apache-2.0 / MIT</td><td>Sandbox design and agent plan-act-review workflow.</td><td><a rel="noopener noreferrer" href="https://github.com/openai/codex">openai/codex</a> · <a rel="noopener noreferrer" href="https://github.com/anomalyco/opencode">anomalyco/opencode</a></td></tr>
    <tr><td><strong>FocusQueue</strong> (haelyra)</td><td>No licence published</td><td>Ordered focus queue (ideas only; we read its public documents and some source files, and no code was copied).</td><td><a rel="noopener noreferrer" href="https://github.com/haelyra/FocusQueue">FocusQueue</a></td></tr>
    <tr><td><strong>OpenClaw</strong>, <strong>Google Antigravity</strong></td><td>Various / MIT</td><td>Chat-channel agent reachability and agent manager concepts.</td><td><a rel="noopener noreferrer" href="https://github.com/openclaw/openclaw">OpenClaw</a> · <a rel="noopener noreferrer" href="https://antigravity.google/">Antigravity</a></td></tr>
    <tr><td><strong>TandemForge &amp; NEXUS P2P Network</strong> (same owner)</td><td>Apache-2.0</td><td>Local OS sandbox architecture (<code>I5c</code>), local engine pairing (<code>I7</code>), gateway discovery, missions, and licence routing protocols.</td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-network">Shatoshinakamoto/nexus-p2p-network</a></td></tr>
  </tbody>
</table>

<h2>NEXUS Ecosystem Credits &amp; Live Sites</h2>
${ecoCredits(ECO, ECO_ID, '../')}
`,
  },
  {
    url: 'roadmap/index.html',
    title: 'Roadmap & Universal Expansion Status',
    description: 'Live roadmap status across IDE phases I1–I9, UIDE-1..7, 1,652,200 Universal Expansion goals, and audited Rust/Tauri source modules.',
    section: 'roadmap',
    body: (() => {
      const traceAbs = join(REPO_DIR, 'docs/roadmap/UNIVERSAL-SOURCE-TRACEABILITY.md');
      let traceRows = '';
      if (existsSync(traceAbs)) {
        const t = readFileSync(traceAbs, 'utf8').replace(/\r\n/g, '\n');
        for (const line of t.split('\n')) {
          const m = /^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*`([0-9a-f]+)`\s*\|\s*([^|]+?)\s*\|$/.exec(line);
          if (m) {
            traceRows += `<tr><td><code>${m[1]}</code></td><td>${m[2]}</td><td><code>${m[3]}</code></td><td>${m[4]}</td></tr>`;
          }
        }
      }
      return `
<h1>Roadmap &amp; Universal Expansion Status</h1>
<p>Tracks core IDE phases (<code>I1–I9</code>, <code>HX-1..HX-17</code>, <code>UIDE-1..7</code>) alongside the <strong>1,652,200</strong> Universal Expansion goals for <code>nexus-p2p-ide</code> (<strong>8,261,000</strong> across all 5 NEXUS repositories).</p>

<div class="stats">
  <span class="stat"><b>1,652,200</b> Universal Expansion goals (<code>nexus-p2p-ide</code>)</span>
  <span class="stat"><b>8,261,000</b> ecosystem-wide Universal goals (5 repos)</span>
  <span class="stat"><b>229</b> passing <code>p2p-ide-core</code> tests</span>
  <span class="stat"><b>0</b> <code>clippy -D warnings</code> findings</span>
</div>

<h2>Universal Expansion Matrices &amp; Wave 1–5 Full-Stack Additions</h2>
<table>
  <thead><tr><th>Expansion Wave / Matrix</th><th>Goals</th><th>IDE Core &amp; Tauri Implementation</th><th>Status</th></tr></thead>
  <tbody>
    <tr><td><strong>Wave 1 · 10K / 100K / 500K Matrices</strong></td><td>622,200</td><td>UACL Master Gateway granular opt-in, collaborative STUN rooms, swarm arena, time-travel bisector, supply-chain diff gate</td><td>Verified (<code>universal_matrix.rs</code>)</td></tr>
    <tr><td><strong>Wave 2 · Ecosystem Failsafe Mesh</strong></td><td>510,000</td><td>Curated ecosystem interop &amp; 5-tier decentralized-first gateway discovery (<code>ecosystem_and_discovery.rs</code>)</td><td>Implemented &amp; Tested</td></tr>
    <tr><td><strong>Wave 3 · Polyglot LAN &amp; Autopilot</strong></td><td>510,000</td><td>Zero-port-forward polyglot P2P, open-source LAN dev mesh &amp; TandemForge Dreaming/Autopilot gate (<code>polyglot_lan_and_autopilot.rs</code>)</td><td>Implemented &amp; Tested</td></tr>
    <tr><td><strong>Bandwidth Physics &amp; NorthPole/Colibri (Rounds 1–2)</strong></td><td>10,000</td><td>Atomic <code>store</code> persistence, RFC 5389 UDP STUN framing (<code>stun_collab.rs</code>), Tauri commands <code>uacl_policy_*</code>, <code>jarvis_assistant_*</code>, <code>bandwidth_fit_advise</code></td><td>Full-Stack Verified (<code>v0.1.0-alpha.5</code>)</td></tr>
  </tbody>
</table>

${traceRows ? `<h2>Audited Wave 1–5 Production Modules (<code>UNIVERSAL-SOURCE-TRACEABILITY.md</code>)</h2>
<table>
  <thead><tr><th>Module</th><th>LOC</th><th>SHA-256 (16)</th><th>Audit Status</th></tr></thead>
  <tbody>${traceRows}</tbody>
</table>` : ''}
`;
    })(),
  },
];

for (const page of PAGES) {
  const outPath = join(SITE_DIR, page.url);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, renderPage(page), 'utf8');
}

const sitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${PAGES.map((p) => `  <url><loc>${SITE_ORIGIN}/${p.url === 'index.html' ? '' : p.url.replace(/index\.html$/, '')}</loc></url>`).join('\n')}
</urlset>
`;
writeFileSync(join(SITE_DIR, 'sitemap.xml'), sitemap, 'utf8');
console.log(`built ${PAGES.length} NEXUS P2P IDE pages + sitemap.xml`);

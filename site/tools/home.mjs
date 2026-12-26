/**
 * File: site/tools/home.mjs
 * Purpose: The front page of the NEXUS P2P IDE site, and the numbers and pictures it shares with other pages.
 * Inputs:  counted facts from build.mjs (tests, archived runs, visuals), the shared list of NEXUS sites, and the
 *          repository's test files and run index (read only).
 * Outputs: one HTML string, the list of screenshots and counts. This file writes nothing.
 * Security controls:
 *   - CWE-79: every value that is not a literal of this file is escaped.
 *   - CWE-1104 / NIST SP 800-53 SA-11 (honest claims): numbers are counted when the site is built, and the page says
 *     what is not there yet (a public installer, macOS) beside what is.
 * Dependencies: Node.js built-in modules, lib/md.mjs.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr } from './lib/md.mjs';

/**
 * The pictures. They show the real interface of the app in a browser, with a small sample project and prepared
 * answers behind it (app/tests/docs-shots.mjs), and the captions say so.
 */
export const SHOTS = Object.freeze([
  { file: 'welcome.png', title: 'The first window', alt: 'Start window with the buttons to open a folder', desc: 'What you see before a folder is open.' },
  { file: 'editor.png', title: 'Editor', alt: 'File list on the left, a Python file open in a tab, status bar at the bottom', desc: 'Files on the left, tabs in the middle. A save checks first that the file did not change on disk.' },
  { file: 'search.png', title: 'Search', alt: 'Search view with results grouped by file', desc: 'Plain text search in the open folder. A click jumps to the line.' },
  { file: 'gateways.png', title: 'Gateways', alt: 'Gateways view with saved gateways and their status', desc: 'Where models come from: a gateway of the NEXUS P2P Network or an engine on your own computer.' },
  { file: 'benchmark-scores.png', title: 'Benchmark scores', alt: 'Panel with two chosen files, the class of this computer and three minimum scores', desc: 'How well a model did in tests, read from files that you choose, and the least you accept for each kind of work.' },
  { file: 'agent-chat.png', title: 'Agent chat', alt: 'Chat view in which the assistant read a file, searched and proposes a change', desc: 'The assistant shows each file it reads and each search it makes.' },
  { file: 'benchmark-minimum.png', title: 'A model below your minimum', alt: 'Chat that did not send a message because the score of the model is below the minimum', desc: 'The message was not sent, and the chat says which minimum the model misses.' },
  { file: 'review-change.png', title: 'Review of a change', alt: 'Two versions of a file side by side with the buttons to accept or reject', desc: 'A proposed edit, old and new side by side. Nothing is written before you accept it.' },
  { file: 'source-control.png', title: 'Source control', alt: 'The field for the commit message, staged and changed files, checkpoints and agent worktrees', desc: 'Changed files, checkpoints, worktrees for agents and a commit with your own Git.' },
  { file: 'run-and-test.png', title: 'Run and test', alt: 'Run view with the choice of the place to run and the output of a test run', desc: 'Choose where a command runs: on a gateway, in a sandbox on this computer or in a container.' },
  { file: 'run-approval.png', title: 'Approval of a run', alt: 'Yellow card that asks before a run, with the buttons to allow or decline it', desc: 'When the assistant wants to run something, a card asks you first and names the place. You decide.' },
  { file: 'missions.png', title: 'Missions', alt: 'Missions view with its switches, the form for a new mission and one running mission', desc: 'A larger goal that a gateway works on. You review what comes back.' },
]);

/** Number of `#[test]` functions in the Rust core (crate `core/`). */
export function countRustTests(repoDir) {
  const walk = (dir) => (existsSync(dir) ? readdirSync(dir, { withFileTypes: true }) : []).reduce((n, e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return n + walk(p);
    return e.isFile() && e.name.endsWith('.rs') ? n + (readFileSync(p, 'utf8').match(/^\s*#\[(?:tokio::)?test\b/gm) || []).length : n;
  }, 0);
  return walk(join(repoDir, 'core/src')) + walk(join(repoDir, 'core/tests'));
}

/** Number of `test(` calls in the TypeScript tests of a folder. */
export function countNodeTests(dir) {
  return readdirSync(dir).filter((n) => n.endsWith('.test.ts')).reduce((n, f) => n + (readFileSync(join(dir, f), 'utf8').match(/^\s*(?:await )?(?:test|it)\(/gm) || []).length, 0);
}

const card = (href, kicker, title, text) => `<a class="card" href="${escAttr(href)}"><span class="card-kicker">${esc(kicker)}</span><span class="card-title">${esc(title)}</span><span class="card-text">${esc(text)}</span></a>`;

/**
 * The body of the front page.
 * @param {{tests: number, runs: {total: number}, flows: number, guides: number, eco: string, repo: string}} f
 * @returns {string} HTML
 */
export function homeHtml(f) {
  const stat = (n, text) => `<span class="stat"><b>${esc(n)}</b> ${esc(text)}</span>`;
  return `
<div class="hero">
  <h1>A code editor whose AI agents ask before they change anything</h1>
  <p class="lead">NEXUS P2P IDE runs on your own computer. Open a folder, edit in tabs, and ask an assistant for help. It can read your project and propose edits. <strong>You see every change side by side before it is written, and every command before it runs.</strong></p>
  <div class="hero-actions">
    <a href="tutorials/index.html">Start with a tutorial</a>
    <a href="docs/index.html">Read the guides</a>
    <a href="visuals/index.html">See ${f.flows} features step by step</a>
    <a rel="noopener noreferrer" href="${escAttr(f.repo)}">Source on GitHub</a>
  </div>
  <div class="hero-shot"><img src="screenshots/review-change.png" alt="A proposed change: the old and the new version of a file side by side, with the buttons to accept or reject it"></div>
</div>

<div class="stats">
  ${stat(f.tests, 'tests in the Rust core')}
  ${stat(f.runs.total, 'archived test runs, failed ones included')}
  ${stat(f.flows, 'features drawn step by step')}
  ${stat(f.guides, 'guides and tutorials')}
</div>

<h2>What it does</h2>
<div class="cards">
  ${card('docs/reviewing-changes.html', 'Review', 'You accept each edit', 'The assistant writes into a draft. You open the old and the new version side by side and accept or reject. A file that changed meanwhile is not overwritten.')}
  ${card('docs/running-code.html', 'Run', 'Each command needs a yes', 'A yellow card asks you before each run and names the place: on a gateway, in a sandbox on this computer, or in a container without network.')}
  ${card('docs/gateways-and-chat.html', 'Models', 'Your gateways, your keys', 'Models come from a NEXUS P2P gateway you choose or from an engine on your computer. Keys stay in the keychain of your system.')}
  ${card('docs/agents-side-by-side.html', 'Agents', 'Several agents, one project', 'Each agent can work in its own Git worktree. Path locks and announced plans show when two of them want the same file.')}
  ${card('docs/checkpoints-and-rewind.html', 'Undo', 'Go back to before a prompt', 'Checkpoints are kept as hidden Git references. You can return the files to an earlier turn, or continue from an earlier answer.')}
  ${card('docs/extensions.html', 'Extend', 'Extensions from Open VSX', 'Themes, languages and extensions are installed only when you press Install, and each package is checked first.')}
</div>

<h2>How far it is</h2>
<p>The parts above are built and have tests. These things are not there yet:</p>
<ul>
  <li><strong>No public installer.</strong> You build the app from source; the <a href="tutorials/build-and-open.html">first tutorial</a> shows how. Installers for Windows and Linux can be made with a script, and none is published.</li>
  <li><strong>No macOS version.</strong> Parts for macOS exist in the code and were not tried on a Mac.</li>
  <li><strong>Some checks wait for a real desktop.</strong> Many features ran in automated tests on Linux and wait for a check on a Windows or Linux desktop. Each guide says what was tried.</li>
</ul>
<p>The <a href="roadmap/index.html">roadmap</a> lists what is open. Failed runs stay in the <a rel="noopener noreferrer" href="${escAttr(f.repo)}/tree/main/HistoryTest">test archive</a>.</p>

<h2>The other NEXUS projects</h2>
<p>The editor works with the other projects of the family. Each has its own site.</p>
${f.eco}
`;
}

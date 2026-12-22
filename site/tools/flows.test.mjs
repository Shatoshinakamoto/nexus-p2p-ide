/**
 * File: site/tools/flows.test.mjs
 * Purpose: Tests for the Visuals page rules (flows.mjs) and the command line checker (check-flows.mjs).
 * Run:     node --test site/tools/flows.test.mjs
 * Inputs:  the flow files of this site and small throw-away folders made under the system temp folder.
 * Security: these are the security unit tests for the rules, with hostile inputs: a path that climbs out of the
 *           repository (CWE-22), a link that leaves it (CWE-59), markup in flow text (CWE-79), unknown keys and
 *           wrong types (CWE-20), and wording that overclaims. Temp folders are made with mkdtemp and removed.
 * Dependencies: Node.js built-in test runner and modules only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CATEGORIES, KINDS, LEGACY_NOTE, STATUSES, checkFlowSources, checkFlows, cleanPath, esc, flowPanelHtml,
  flowsPageHtml, loadFlows, pageFlows, validateFlow,
} from './flows.mjs';

const TOOLS = dirname(fileURLToPath(import.meta.url));
const SITE = resolve(TOOLS, '..');
const REPO = resolve(SITE, '..');
const REPO_URL = 'https://github.com/Shatoshinakamoto/nexus-p2p-ide';

/** A well formed flow that cites two files of a throw-away repository made by `scratchRepo`. */
function goodFlow() {
  return {
    id: 'sample-flow',
    order: 1,
    title: 'A sample flow',
    summary: 'Shows how a flow is written.',
    cat: 'editor',
    status: 'on',
    statusNote: 'Part of the editor.',
    zones: ['App window', 'Rust core', 'Disk'],
    stages: [
      { node: 'Open', title: 'You open a folder', body: 'The folder is picked.', kind: 'input', path: 'app/src/open.ts', symbols: ['openFolder'] },
      { node: 'Check', title: 'The path is checked', body: 'A bad path is refused.', kind: 'refuse', path: 'core/src/ws.rs', symbols: ['check_rel'] },
      { node: 'Read', title: 'The file is read', body: 'Up to a fixed size.', kind: 'check', path: 'core/src/ws.rs', symbols: ['read_text', 'MAX_BYTES'] },
      { node: 'Show', title: 'The text is shown', body: 'In a tab.', kind: 'show', path: 'app/src/open.ts', symbols: ['showTab'] },
    ],
  };
}

/** Make a throw-away repository with a site folder; returns its paths. The caller removes `root`. */
function scratchRepo() {
  const root = mkdtempSync(join(tmpdir(), 'ide-flows-test-'));
  mkdirSync(join(root, 'app', 'src'), { recursive: true });
  mkdirSync(join(root, 'core', 'src'), { recursive: true });
  mkdirSync(join(root, 'site', 'tools', 'flows'), { recursive: true });
  writeFileSync(join(root, 'app', 'src', 'open.ts'), 'export function openFolder() {}\nexport function showTab() {}\n');
  writeFileSync(join(root, 'core', 'src', 'ws.rs'), 'pub const MAX_BYTES: u64 = 5;\npub fn check_rel() {}\npub fn read_text() {}\npub fn reopen_all() {}\n');
  return { root, site: join(root, 'site'), flows: join(root, 'site', 'tools', 'flows') };
}

test('a well formed flow passes, and its sources are found', () => {
  const r = scratchRepo();
  try {
    assert.deepEqual(validateFlow(goodFlow(), 'sample-flow'), []);
    assert.deepEqual(checkFlowSources(goodFlow(), r.root), []);
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});

test('shape, vocabulary and length are enforced', () => {
  const bad = (change, want) => {
    const f = goodFlow();
    change(f);
    const got = validateFlow(f, 'sample-flow').join(' | ');
    assert.match(got, want, got);
  };
  bad((f) => { f.extra = 1; }, /unknown key "extra"/);
  bad((f) => { f.id = 'Other'; }, /id:/);
  bad((f) => { f.id = 'other-flow'; }, /does not match the file name/);
  bad((f) => { f.order = 0; }, /order:/);
  bad((f) => { f.cat = 'misc'; }, /cat:/);
  bad((f) => { f.status = 'verified'; }, /status:/);
  bad((f) => { f.title = 'x'.repeat(71); }, /title: 71 characters/);
  bad((f) => { f.zones = ['a', 'b']; }, /zones: exactly 3/);
  bad((f) => { f.stages.pop(); }, /stages: exactly 4/);
  bad((f) => { f.stages[0].kind = 'magic'; }, /stages\[0\]\.kind/);
  bad((f) => { f.stages[1].symbols = []; }, /stages\[1\]\.symbols: 1 to 4/);
  bad((f) => { f.stages[1].symbols = ['a b']; }, /a plain name/);
  bad((f) => { f.stages[2].symbols = ['read_text', 'read_text']; }, /same name twice/);
  bad((f) => { f.stages[3].meta = 'x'; }, /stages\[3\]: unknown key "meta"/);
  bad((f) => { f.summary = 'two\nlines'; }, /control character or line break/);
  assert.deepEqual(validateFlow(null), ['must be an object']);
  assert.deepEqual(validateFlow([]), ['must be an object']);
});

test('wording that overclaims or names the private repository is refused', () => {
  for (const text of ['Guaranteed safe.', 'It is 100% confined.', 'STIG compliant.', 'Measured at 3 ms.', 'Twice faster than before.', 'See nexus-p2p-private.', 'Military-grade seal.']) {
    const f = goodFlow();
    f.stages[0].body = text;
    assert.ok(validateFlow(f, 'sample-flow').length > 0, text);
  }
  // A plain fact from the code, with a number, is fine.
  const f = goodFlow();
  f.stages[0].body = 'The search stops at 200 matches or 20,000 files.';
  assert.deepEqual(validateFlow(f, 'sample-flow'), []);
});

test('a cited path cannot climb out of the repository or point at pages and docs', () => {
  for (const p of ['../secret.rs', '/etc/passwd', 'core/../../x.rs', 'core//x.rs', './core/x.rs', 'C:\\x.rs', 'core/src/x.rs?y', 'site/index.html', 'docs/features/x.md', 'HistoryTest/runs/x.json', 'core/src/notes.md', 'core/src/key.pem', '', 'a'.repeat(170) + '.rs']) {
    assert.notEqual(cleanPath(p), null, p);
  }
  for (const p of ['core/src/workspace.rs', 'app/src/components/SearchView.tsx', 'app/src-tauri/tauri.conf.json', 'scripts/build.ps1']) {
    assert.equal(cleanPath(p), null, p);
  }
});

test('a missing file, a missing name, a part-word match and a link out of the repository are all refused', () => {
  const r = scratchRepo();
  try {
    let f = goodFlow();
    f.stages[0].path = 'app/src/missing.ts';
    assert.match(checkFlowSources(f, r.root).join('|'), /app\/src\/missing\.ts is not in the repository/);
    f = goodFlow();
    f.stages[1].symbols = ['no_such_fn'];
    assert.match(checkFlowSources(f, r.root).join('|'), /"no_such_fn" is not in core\/src\/ws\.rs/);
    // `reopen_all` is in the file, `open` alone is not: a part of a longer name does not count.
    f = goodFlow();
    f.stages[1].symbols = ['open'];
    assert.match(checkFlowSources(f, r.root).join('|'), /"open" is not in/);
    // SECURITY: a link inside the repository that points outside it must not be read (CWE-59).
    const outside = mkdtempSync(join(tmpdir(), 'ide-flows-outside-'));
    try {
      writeFileSync(join(outside, 'leak.rs'), 'pub fn check_rel() {}\n');
      symlinkSync(join(outside, 'leak.rs'), join(r.root, 'core', 'src', 'link.rs'));
      f = goodFlow();
      f.stages[1].path = 'core/src/link.rs';
      assert.match(checkFlowSources(f, r.root).join('|'), /leaves the repository/);
    } finally { rmSync(outside, { recursive: true, force: true }); }
    // A folder is not a file.
    mkdirSync(join(r.root, 'core', 'src', 'dir.rs'));
    f = goodFlow();
    f.stages[1].path = 'core/src/dir.rs';
    assert.match(checkFlowSources(f, r.root).join('|'), /is not a file/);
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});

test('the loader refuses bad JSON, an invalid flow and a wrong id, and never returns them as usable', () => {
  const r = scratchRepo();
  try {
    writeFileSync(join(r.flows, 'sample-flow.json'), JSON.stringify(goodFlow()));
    writeFileSync(join(r.flows, 'broken.json'), '{ not json');
    const wrong = goodFlow();
    writeFileSync(join(r.flows, 'renamed.json'), JSON.stringify(wrong));
    writeFileSync(join(r.flows, 'big.json'), JSON.stringify({ pad: 'x'.repeat(20000) }));
    writeFileSync(join(r.flows, 'notes.txt'), 'ignored');
    const got = Object.fromEntries(loadFlows(r.site).map((e) => [e.id, e]));
    assert.deepEqual(Object.keys(got).sort(), ['big', 'broken', 'renamed', 'sample-flow']);
    assert.ok(got['sample-flow'].flow && !got['sample-flow'].problems.length);
    assert.equal(got.broken.flow, null);
    assert.match(got.broken.problems[0], /not valid JSON/);
    assert.equal(got.renamed.flow, null);
    assert.match(got.renamed.problems.join('|'), /does not match the file name/);
    assert.equal(got.big.flow, null);
    assert.match(got.big.problems[0], /larger than/);
    // Only the valid flow reaches the page.
    assert.deepEqual(pageFlows(r.site).flows.map((f) => f.id), ['sample-flow']);
    const res = checkFlows({ siteDir: r.site, repoDir: r.root });
    assert.ok(res.problems.some((p) => p.id === 'broken'));
    assert.ok(!res.problems.some((p) => p.id === 'sample-flow'));
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});

test('legacy flows are listed after conversion only while they have no file, and strict mode fails on them', () => {
  const r = scratchRepo();
  try {
    const legacy = (order, title) => ({ order, title, summary: 'Old text.', cat: 'security', zones: ['a', 'b', 'c'], stages: [1, 2, 3, 4].map((n) => ({ node: `N${n}`, title: `${n}. Old step`, body: 'Old body.' })) });
    writeFileSync(join(r.site, 'tools', 'flows-legacy.json'), JSON.stringify({ 'sample-flow': legacy(1, 'Old sample'), 'old-only': legacy(2, 'Old only') }));
    writeFileSync(join(r.flows, 'sample-flow.json'), JSON.stringify(goodFlow()));
    const page = pageFlows(r.site);
    assert.deepEqual(page.flows.map((f) => [f.id, Boolean(f.legacy)]), [['sample-flow', false], ['old-only', true]]);
    assert.deepEqual(page.legacyIds, ['old-only']);
    assert.equal(checkFlows({ siteDir: r.site, repoDir: r.root }).problems.length, 0);
    const strict = checkFlows({ siteDir: r.site, repoDir: r.root, strict: true });
    assert.deepEqual(strict.problems.map((p) => p.id), ['old-only']);
    // A malformed legacy file stops everything (fail closed).
    writeFileSync(join(r.site, 'tools', 'flows-legacy.json'), JSON.stringify({ 'old-only': { order: 2 } }));
    assert.throws(() => pageFlows(r.site), /malformed/);
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});

test('two flows cannot share an order, and two steps cannot cite the same code', () => {
  const r = scratchRepo();
  try {
    const a = goodFlow();
    const b = { ...goodFlow(), id: 'second-flow' };
    writeFileSync(join(r.flows, 'sample-flow.json'), JSON.stringify(a));
    writeFileSync(join(r.flows, 'second-flow.json'), JSON.stringify(b));
    assert.match(checkFlows({ siteDir: r.site, repoDir: r.root }).problems.map((p) => p.msg).join('|'), /order: 1 is also used by/);
    const c = goodFlow();
    c.stages[2] = { ...c.stages[2], symbols: ['check_rel'] };
    writeFileSync(join(r.flows, 'sample-flow.json'), JSON.stringify(c));
    rmSync(join(r.flows, 'second-flow.json'));
    assert.match(checkFlows({ siteDir: r.site, repoDir: r.root }).problems.map((p) => p.msg).join('|'), /same file and names as an earlier step/);
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});

test('flow text is escaped on the page and the only link goes to this repository', () => {
  const f = goodFlow();
  // validateFlow would accept these characters (they are ordinary text); the renderer must make them harmless.
  f.title = 'A <script>alert(1)</script> & "quoted" title';
  f.stages[0].node = '"><img src=x>';
  f.stages[0].body = "<b onclick='x()'>bold</b>";
  f.zones[0] = '" data-x="1';
  const html = flowPanelHtml(f, 3, REPO_URL);
  assert.ok(!html.includes('<script>'));
  assert.ok(!html.includes('<img'));
  assert.ok(!html.includes('<b onclick'));
  assert.ok(!/data-zone-a="" data-x/.test(html));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quoted&quot; title'));
  const links = [...html.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(links.length, 4);
  for (const l of links) assert.ok(l.startsWith(`${REPO_URL}/blob/main/`), l);
  assert.equal(esc(`<&>"'`), '&lt;&amp;&gt;&quot;&#39;');
  // A legacy flow carries the warning and no code link.
  const old = flowPanelHtml({ id: 'old', order: 9, title: 'Old', summary: 'S', cat: 'gateway', zones: ['a', 'b', 'c'], legacy: true, stages: [1, 2, 3, 4].map((n) => ({ node: 'N', title: `${n}. T`, body: 'B' })) }, 9, REPO_URL);
  assert.ok(old.includes(LEGACY_NOTE));
  assert.ok(old.includes('data-viz-legacy'));
  assert.ok(!old.includes('href='));
  assert.ok(old.includes('1. T') && !old.includes('1. 1. T'));
});

test('the filter bar counts the flows and offers only the groups in use', () => {
  const html = flowsPageHtml([goodFlow()], REPO_URL);
  assert.ok(html.includes('All (1)'));
  assert.ok(html.includes('1 / 1 visuals'));
  assert.ok(html.includes(`data-viz-filter="editor"`));
  assert.ok(!html.includes(`data-viz-filter="gateway"`));
  for (const k of Object.keys(KINDS)) assert.ok(typeof KINDS[k] === 'string');
  for (const k of Object.keys(STATUSES)) assert.ok(STATUSES[k].label && STATUSES[k].chip);
  assert.equal(Object.keys(CATEGORIES).length, 5);
});

test('the page script knows the same step kinds as the rules', () => {
  const js = readFileSync(join(SITE, 'assets', 'ide-visuals.js'), 'utf8');
  const block = js.slice(js.indexOf('const KIND_LABELS = {'), js.indexOf('};', js.indexOf('const KIND_LABELS = {')));
  for (const [k, label] of Object.entries(KINDS)) assert.ok(block.includes(`${k}: '${label}'`), k);
  // SECURITY: the script must stay free of markup parsing and inline styles (strict CSP, CWE-79).
  // Comments are taken out first: the file header names these calls to say that it does not use them.
  const code = js.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|\.style\./.test(code));
});

test('every flow of this site passes, and the built page holds each of them', () => {
  const res = checkFlows({ siteDir: SITE, repoDir: REPO });
  assert.deepEqual(res.problems, []);
  assert.ok(res.checked.length >= 1, 'at least one flow is written from the code');
  const html = readFileSync(join(SITE, 'visuals', 'index.html'), 'utf8');
  for (const id of [...res.checked, ...res.legacy]) assert.ok(html.includes(`data-viz-flow="${id}"`), id);
  assert.ok(html.includes(`All (${res.checked.length + res.legacy.length})`));
});

test('the command line checker reports, limits to one flow, and refuses bad arguments', () => {
  const run = (...args) => spawnSync(process.execPath, [join(TOOLS, 'check-flows.mjs'), ...args], { encoding: 'utf8' });
  const all = run();
  assert.equal(all.status, 0, all.stderr);
  assert.match(all.stdout, /check-flows: \d+ flow\(s\) checked against the code, \d+ older illustration\(s\) left, 0 problem\(s\)/);
  const json = JSON.parse(run('--json').stdout);
  assert.ok(Array.isArray(json.problems) && Array.isArray(json.checked) && Array.isArray(json.legacy));
  assert.equal(run('--only', 'workspace-search-confinement').status, 0);
  assert.equal(run('--only', 'no-such-flow').status, 1);
  assert.equal(run('--only').status, 2);
  assert.equal(run('--only', '../x').status, 2);
  assert.equal(run('--only', 'workspace-search-confinement', '--strict').status, 2);
  assert.equal(run('--frobnicate').status, 2);
});

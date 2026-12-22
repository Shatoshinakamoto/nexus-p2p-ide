/**
 * File: site/tools/roadmap.test.mjs
 * Purpose: Tests for the Roadmap page (site/tools/roadmap.mjs). Run: node --test site/tools/roadmap.test.mjs
 * Inputs:  small made-up plan texts, plus this repository's real plan files for the last test. Writes nothing.
 * Security: negative tests for the controls named in roadmap.mjs: escaping (CWE-79), the private repository's name
 *           (CWE-200) and an empty status list (CWE-754, fail closed).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseChecklist, parseTasks, countRuns, plain, publicLine, roadmapPageHtml } from './roadmap.mjs';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

/** A stand-in repository with the three status lists. */
function fakeRepo({ list = '## Phases\n- [x] **A1** Shell (#1)\n', plan = '| HX-1 | Board | Done 2026-12-08 |\n', csv = 'h\na,b,c,d,e,f,pass,1\n' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'roadmap-test-'));
  mkdirSync(join(dir, 'docs/roadmap'), { recursive: true }); mkdirSync(join(dir, 'HistoryTest'));
  writeFileSync(join(dir, 'docs/ROADMAP.md'), list);
  writeFileSync(join(dir, 'docs/roadmap/HYBRID-IDE-ADE-PLAN.md'), plan);
  writeFileSync(join(dir, 'HistoryTest/INDEX.csv'), csv);
  return dir;
}

test('checkbox marks become the three states, and sub-items keep their id', () => {
  const rows = parseChecklist('## Phases\n- [x] **A1** Shell (#1)\n  - [~] A1b Second part (2026-11-22; more)\n- [ ] **A2:** Not built. Later text\n');
  assert.deepEqual(rows.map((r) => [r.name, r.status, r.text, r.depth]), [['A1', 'done', 'Shell', 0], ['A1b', 'partial', 'Second part', 1], ['A2', 'open', 'Not built', 0]]);
});

test('a task counts as done only when its status starts with Done', () => {
  const rows = parseTasks('| HX-1 | A | Done 2026 |\n| HX-2 | B | Planned, needs PC |\n| HX-3 | C | Open: not Done |\n| HX-4 | D | Partly done |\n');
  assert.deepEqual(rows.map((r) => r.status), ['done', 'open', 'open', 'partial']);
});

test('the private repository never reaches the page (CWE-200)', () => {
  assert.equal(publicLine('- [x] **I9 Private fork:** a fork in P2P-AI-Private'), null);
  assert.equal(publicLine('share ids with P2P-AI-Private/nexus-engine develop tab'), 'share ids with nexus-engine develop tab');
  assert.equal(parseChecklist('## P\n- [x] **X** uses nexus-p2p-private\n').length, 0);
});

test('names of people are replaced, links keep their label, long text is cut at a word', () => {
  assert.equal(plain("mockup for Pheonix's approval ([page](a/b.md))"), "mockup for the maintainer's approval");
  assert.ok(plain('word '.repeat(100)).length <= 172);
});

test('runs are counted by verdict; a comma in the summary changes nothing', () => {
  assert.deepEqual(countRuns('h\na,b,c,d,e,f,pass,1,0,0,"x, fail, y"\na,b,c,d,e,f,fail,1\n'), { total: 2, pass: 1, fail: 1, partial: 0, invalid: 0 });
});

test('plan text is escaped (CWE-79) and an empty status list stops the build (CWE-754)', () => {
  const dir = fakeRepo({ list: '## Phases\n- [x] **A1** <img src=x onerror=alert(1)> shell\n' });
  const empty = fakeRepo({ plan: 'no table here\n' });
  try {
    const html = roadmapPageHtml(dir, 'https://example.org/r');
    assert.ok(!html.includes('<img') && html.includes('&lt;img'));
    assert.throws(() => roadmapPageHtml(empty, 'https://example.org/r'), /status list is empty/);
  } finally { rmSync(dir, { recursive: true, force: true }); rmSync(empty, { recursive: true, force: true }); }
});

test("the page made from this repository's own files names neither the private repository nor a goal total", () => {
  const html = roadmapPageHtml(REPO, 'https://example.org/r');
  assert.ok(!/P2P-AI-Private|nexus-p2p-private|Pheonix/i.test(html));
  assert.ok(!/1,652,200|8,261,000/.test(html));
});

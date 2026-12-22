/**
 * File: site/tools/pages.test.mjs
 * Purpose: Tests of the hand-written pages of the documentation site: the header parser, the link rules, the text rules,
 *          the list of repository documents that may be shown and the generators. Run with `npm test` in site/tools.
 * Inputs:  this repository and a temporary folder. Outputs: the test report; the temporary folder is removed.
 * Security controls covered: CWE-22 and CWE-59 (paths and links), CWE-79 and CWE-601 (link schemes, escaping),
 *          CWE-200 (private repositories, local paths), CWE-798 (values that look like keys), CWE-1104 / NIST SP 800-53
 *          SA-11 (buttons and commands named on a page have to exist), CWE-1321 (generator names).
 * Dependencies: Node.js built-in modules and the modules of this folder.
 */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { documentMap, documentResolvers, documentTitle, unlinkPrivate } from './lib/docs.mjs';
import { findConst, makeGenerators } from './lib/gen.mjs';
import { checkPages, labelTest, npmScripts, textProblems } from './lib/page-checks.mjs';
import { loadPages, makePageRenderer, parsePage } from './lib/pages.mjs';

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoDir = resolve(siteDir, '..');
const known = { repoDir, scripts: npmScripts(repoDir) };

/** A page object with a body and otherwise harmless values. */
const page = (body, file = 'docs/x.page', meta = {}) => ({ file, url: file.replace('.page', '.html'), body, meta: { title: 'T', description: 'D', status: 'tested', ...meta } });
/** A guide that keeps every text rule; a test adds one fault to it. */
const good = '# T\n\n:::plain\nWords.\n:::\n\nSee [the code](repo:README.md).\n\n:::honest\nNot tried on a Mac.\n:::\n';
/** Renders one page body with small stand-ins for the parts the build supplies. */
const render = (body) => makePageRenderer({
  repoDir, repoUrl: 'https://github.com/x/y', docs: new Map([['docs/a.md', { url: 'reference/a.html', group: 'project' }]]), docTitle: () => 'A', byUrl: new Map(),
  facts: { 'flows.count': 7 }, flows: new Map(), hasLabel: (l) => l === 'Accept and save', gen: () => '', diagrams: new Map(), failedDiagrams: new Set(),
})(page(body)).html;

test('the header parser refuses unknown, repeated and missing keys', () => {
  assert.equal(parsePage('---\ntitle: A\ndescription: B\n---\n# A\n', 'x').meta.title, 'A');
  assert.throws(() => parsePage('# A\n', 'x'), /needs a header/);
  assert.throws(() => parsePage('---\ntitle: A\ndescription: B\nscript: x\n---\n', 'x'), /unknown header line/);
  assert.throws(() => parsePage('---\ntitle: A\ntitle: B\ndescription: C\n---\n', 'x'), /twice/);
  assert.throws(() => parsePage('---\ntitle: A\n---\n', 'x'), /"description" is missing/);
  assert.throws(() => parsePage('---\ntitle: A\ndescription: B\nstatus: perfect\n---\n', 'x'), /status "perfect"/);
});

test('page files are plain files with allow-listed names', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ide-pages-'));
  try {
    mkdirSync(join(dir, 'docs'));
    writeFileSync(join(dir, 'docs/_section.json'), '{"title":"Docs","groups":["G"]}');
    writeFileSync(join(dir, 'docs/ok.page'), '---\ntitle: A\ndescription: B\ngroup: G\n---\n# A\n');
    assert.equal(loadPages(dir).pages.length, 1);
    // SECURITY: a link to a file outside the folder must not become a page (CWE-59).
    symlinkSync('/etc/hostname', join(dir, 'docs/linked.page'));
    assert.throws(() => loadPages(dir), /plain file/);
    rmSync(join(dir, 'docs/linked.page'));
    writeFileSync(join(dir, 'docs/Bad Name.page'), 'x');
    assert.throws(() => loadPages(dir), /page names use/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('links outside the allowed kinds stop the build', () => {
  assert.match(render('# T\n\n[c](repo:README.md) [d](doc:docs/a.md#x) {{flows.count}}\n'), /blob\/main\/README\.md[\s\S]*reference\/a\.html#x[\s\S]*7/);
  for (const [href, why] of [['repo:../etc/passwd', /missing path/], ['repo:nothing-here.md', /missing path/], ['doc:docs/none.md', /unpublished/], ['//evil.example/x', /not allowed/], ['http://evil.example/', /not allowed/]]) {
    assert.throws(() => render(`# T\n\n[x](${href})\n`), why, href);
  }
  // The renderer already refuses this scheme; no link with it may reach the page (CWE-79).
  assert.doesNotMatch((() => { try { return render('# T\n\n[x](javascript:alert(1))\n'); } catch { return ''; } })(), /href="javascript/i);
  assert.throws(() => render('# T\n\n{{made.up}}\n'), /unknown fact/);
  assert.throws(() => render('No title\n'), /exactly one/);
});

test('a button name has to stand in the source of the app', () => {
  assert.match(render('# T\n\nPress [[Accept and save]]. `[[not a label]]`\n'), /<b class="ui-label">Accept and save<\/b>[\s\S]*\[\[not a label\]\]/);
  assert.throws(() => render('# T\n\nPress [[Do magic]].\n'), /no button or text "Do magic"/);
  const has = labelTest(repoDir);
  assert.equal(has('Accept and save'), true);
  assert.equal(has('Order a pizza with extra cheese'), false);
});

test('the text rules find each kind of fault', () => {
  assert.deepEqual(textProblems(page(good), known), []);
  const faults = [
    [`${good}It is seamless.\n`, /promises too much/], [`${good}A — B\n`, /long dash/], [`${good}It is certified.\n`, /compliance claim/], [`${good}Row HX-1 is done.\n`, /plan row id/],
    [`${good}Open 10.1.2.3 now.\n`, /network address/], [`${good}\`npm run does-not-exist\`\n`, /npm script does not exist/], [`${good}\`node scripts/none.mjs\`\n`, /script does not exist/],
    // The value is built here so that no secret scanner stops at this file.
    [`${good}token: ${'Ab1'.repeat(14)}\n`, /real token or key/],
    [good.replace(':::honest', ':::note'), /:::honest/], [good.replace(':::plain', ':::note'), /:::plain/], [good.replace('](repo:README.md)', '](x.html)'), /links to no source file/],
  ];
  for (const [body, why] of faults) assert.ok(textProblems(page(body), known).some((m) => why.test(m)), String(why));
  assert.ok(textProblems(page(good, 'docs/x.page', { status: '' }), known).some((m) => /no status/.test(m)));
});

test('only documents on the list are shown, and never one by a link', () => {
  const docs = documentMap(repoDir);
  assert.ok(docs.has('docs/user-guide.md') && docs.has('CREDITS.md') && docs.size > 80);
  for (const [path, { url }] of docs) {
    assert.match(url, /^reference\/[a-z0-9/._-]+\.html$/, path);
    assert.doesNotMatch(path, /project-memory|CLAUDE|HistoryTest\/runs|\.env|\.\./, path);
  }
  assert.equal(new Set([...docs.values()].map((d) => d.url)).size, docs.size, 'two documents share an address');
  const { resolveLink, resolveImage } = documentResolvers({ repoDir, repoUrl: 'https://github.com/x/y', siteOrigin: 'https://own.example', docs, screenshots: new Set(['diff.png']) }, 'docs/user-guide.md', 'reference/user-guide.html');
  assert.deepEqual(resolveLink('javascript:alert(1)'), { href: '#' });
  assert.deepEqual(resolveLink('../../../etc/passwd'), { href: '#' });
  assert.equal(resolveLink('CHANGELOG.md#top').href, 'changelog.html#top');
  assert.equal(resolveLink('../core/src/lib.rs').href, 'https://github.com/x/y/blob/main/core/src/lib.rs');
  // A link to this very site becomes relative; a look-alike host or a path with ".." stays outside.
  assert.deepEqual(resolveLink('https://own.example/'), { href: '../index.html' });
  assert.deepEqual(resolveLink('https://own.example/docs/x.html#a'), { href: '../docs/x.html#a' });
  assert.equal(resolveLink('https://own.example.evil.test/').external, true);
  assert.equal(resolveLink('https://own.example/../x').external, true);
  assert.equal(resolveImage('images/none.png'), null);
  assert.equal(documentTitle('```\n# no\n```\n# `Real` [title](x.md)\n', 'a.md'), 'Real title');
});

test('links to repositories that are not public lose their address', () => {
  const base = 'https://github.com/Shatoshinakamoto/';
  assert.equal(unlinkPrivate(`[a](${base}nexus-engine/pull/1)`), `[a](${base}nexus-engine/pull/1)`);
  assert.equal(unlinkPrivate(`[a](${base}some-closed-repo/pull/1) ${base}some-closed-repo <${base}some-closed-repo>`), 'a a repository that is not public not a public repository');
});

test('generators read only allowed files and known names', () => {
  const gen = makeGenerators({ repoDir, repoUrl: 'https://github.com/x/y', docs: new Map(), docTitle: () => '', pages: [], flows: new Map(), shots: [], credits: () => '', renderDocument: () => '' });
  const env = { root: '', pageUrl: 'docs/x.html' };
  for (const name of ['constructor', '__proto__', 'nothing']) assert.throws(() => gen(name, {}, '', env), /unknown generator/);
  for (const path of ['.env', '../x.py', 'site/vercel.json', 'app/src/../../.env', '/etc/passwd']) assert.throws(() => gen('source', { path }, '', env), /file not allowed/, path);
  assert.throws(() => gen('consts', { file: 'core/src/lib.rs', names: 'NO_SUCH_NAME' }, '', env), /not found/);
  assert.throws(() => gen('flow', { id: 'none' }, '', env), /no visual/);
  assert.throws(() => gen('document', { path: 'CLAUDE.md' }, '', env), /not on the site/);
  assert.deepEqual(findConst('/// At most this many.\npub const MAX: usize = 4 * 2;\n', 'MAX'), { name: 'MAX', value: '4 * 2', doc: 'At most this many.', line: 2 });
});

test('every page of the site passes its checks', () => {
  const { checked, problems } = checkPages({ siteDir, repoDir });
  assert.ok(checked.length > 4);
  assert.deepEqual(problems, []);
});

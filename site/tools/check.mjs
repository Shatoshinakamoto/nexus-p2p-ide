#!/usr/bin/env node
/**
 * File: site/tools/check.mjs
 * Purpose: Validates internal links, image paths, and strict CSP compliance (zero inline scripts/styles)
 *          across the generated NEXUS P2P IDE Vercel site. It also checks the links to the
 *          other NEXUS sites against tools/ecosystem.json (this site keeps the pages it
 *          promises, links only to pages the other sites promise, never links to a private
 *          repository) and that vercel.json still sends the strict Content-Security-Policy.
 *          It also runs the Visuals page rules (flows.mjs): every flow file is well formed and every source file
 *          and name it cites is in this repository.
 * Inputs:  the built files under site/ (read only). Nothing is fetched from the network.
 * Security: read only; the header assertions keep a later edit from quietly loosening the
 *          policy the pages are written for (CWE-693, CWE-1021).
 * Exit codes: 0 no problem; 1 at least one problem.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkEcosystem } from './ecosystem.mjs';
import { checkFlows } from './flows.mjs';

const SITE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const htmlFiles = [];

function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === 'tools' || name === 'node_modules') continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (name.endsWith('.html')) htmlFiles.push(p);
  }
}

walk(SITE_DIR);
let errors = 0;
let checkedLinks = 0;

for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf8');
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    console.error(`CSP error: inline <script> in ${file}`);
    errors += 1;
  }
  if (/\son[a-z]+\s*=/i.test(html) || /\sstyle\s*=/i.test(html)) {
    console.error(`CSP error: inline event handler or style attribute in ${file}`);
    errors += 1;
  }
  for (const m of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    const target = m[1];
    if (/^(?:https?:|mailto:|#)/.test(target)) continue;
    const clean = target.split('#')[0].split('?')[0];
    if (!clean) continue;
    let resolved = resolve(dirname(file), clean);
    checkedLinks += 1;
    // A link to a folder is served as that folder's index.html.
    if (existsSync(resolved) && statSync(resolved).isDirectory()) resolved = join(resolved, 'index.html');
    if (!existsSync(resolved)) {
      console.error(`Broken link/asset in ${file}: ${target} -> ${resolved}`);
      errors += 1;
    }
  }
}

// Links to the other NEXUS sites follow the shared manifest. SECURITY: a bad manifest throws and stops the check.
const eco = checkEcosystem(SITE_DIR, 'ide');
for (const p of eco.problems) {
  console.error(`Ecosystem: ${p.file}: ${p.msg}`);
  errors += 1;
}

// Visuals page: a flow may only cite code that exists. SECURITY: the page must not describe code that is not there
// (CWE-1104, NIST SA-11). FLOWS_STRICT also fails on an illustration that was never checked against the code. The
// last of the older ones was rewritten or removed on 2026-12-22, so it stays true.
const FLOWS_STRICT = true;
{
  const res = checkFlows({ siteDir: SITE_DIR, repoDir: resolve(SITE_DIR, '..'), strict: FLOWS_STRICT });
  for (const p of res.problems) {
    console.error(`Flow ${p.id}: ${p.msg}`);
    errors += 1;
  }
  // The built page must hold one section per flow, so a stale page cannot pass after a flow file changed.
  const page = join(SITE_DIR, 'visuals', 'index.html');
  const html = existsSync(page) ? readFileSync(page, 'utf8') : '';
  for (const id of [...res.checked, ...res.legacy]) {
    if (!html.includes(`data-viz-flow="${id}"`)) {
      console.error(`Flow ${id}: missing from visuals/index.html (run the site build)`);
      errors += 1;
    }
  }
}

// Response headers: the pages are written for `script-src 'self'; style-src 'self'` and loopback-only connections.
{
  const vercel = JSON.parse(readFileSync(join(SITE_DIR, 'vercel.json'), 'utf8'));
  const base = (vercel.headers || []).find((h) => h.source === '/(.*)');
  const csp = base && (base.headers.find((h) => h.key === 'Content-Security-Policy') || {}).value;
  const fail = (msg) => { console.error(`Headers: vercel.json: ${msg}`); errors += 1; };
  if (!csp) fail('no Content-Security-Policy for /(.*)');
  else {
    const dir = (name) => (csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name} `)) || '').slice(name.length + 1).split(/\s+/).filter(Boolean);
    // SECURITY: these assertions keep a later edit from quietly loosening the policy.
    if (dir('script-src').join(' ') !== "'self'") fail(`script-src must be 'self' only, found: ${dir('script-src').join(' ')}`);
    if (dir('style-src').join(' ') !== "'self'") fail(`style-src must be 'self' only, found: ${dir('style-src').join(' ')}`);
    for (const src of dir('connect-src')) {
      if (src !== "'self'" && !/^http:\/\/(127\.0\.0\.1|localhost):\*$/.test(src)) fail(`connect-src allows a non-loopback target: ${src}`);
    }
    if (!dir('frame-ancestors').includes("'none'")) fail("frame-ancestors must be 'none' for pages");
  }
}

if (errors > 0) {
  console.error(`FAILED: ${errors} problem(s) found`);
  process.exit(1);
}
console.log(`checked ${htmlFiles.length} pages, ${checkedLinks} internal links/assets: no problems`);

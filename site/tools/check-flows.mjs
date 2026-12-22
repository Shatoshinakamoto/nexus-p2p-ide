#!/usr/bin/env node
/**
 * File: site/tools/check-flows.mjs
 * Purpose: Command line checker for the Visuals page of the NEXUS P2P IDE site. It confirms that every flow file
 *          is well formed and that every source file and name a flow cites is really in this repository.
 * Usage:   node site/tools/check-flows.mjs [--strict] [--json] [--only <flow id>]
 * Inputs:  site/tools/flows/*.json, site/tools/flows-legacy.json and the cited source files (read only).
 *          Command line arguments are checked against a fixed list; an unknown argument stops the run.
 * Outputs: a report on standard output (text, or JSON with --json). Writes no file.
 * Exit codes: 0 no problem; 1 at least one problem; 2 the command line was wrong.
 * Security: read only and offline. The rules live in flows.mjs (CWE-20 input validation, CWE-22 path
 *           confinement, CWE-79 output escaping); this file only parses arguments with an allow-list (CWE-20)
 *           and prints. NIST SP 800-53 SI-10.
 * Dependencies: Node.js built-in modules only.
 */
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkFlows } from './flows.mjs';

const SITE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_DIR = resolve(SITE_DIR, '..');

/**
 * Parse the command line.
 * @param {string[]} argv arguments after the script name
 * @returns {{strict: boolean, json: boolean, only: string|undefined}} the chosen options
 * @throws {Error} on an unknown argument, a missing value, or --only together with --strict
 * Security: allow-list of flags; the flow id must match the id pattern before it is used (CWE-20).
 */
function parseArgs(argv) {
  const opts = { strict: false, json: false, only: undefined };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--strict') opts.strict = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--only') {
      const v = argv[i + 1];
      if (!v || !/^[a-z0-9][a-z0-9-]{1,59}$/.test(v)) throw new Error('--only needs a flow id (lower-case letters, digits, dashes)');
      opts.only = v;
      i += 1;
    } else throw new Error(`unknown argument: ${a}`);
  }
  // --strict is a statement about the whole page, so it cannot be combined with a single flow.
  if (opts.only && opts.strict) throw new Error('--only cannot be used with --strict');
  return opts;
}

let opts;
try {
  opts = parseArgs(process.argv.slice(2));
} catch (err) {
  console.error(`check-flows: ${err.message}`);
  console.error('usage: node site/tools/check-flows.mjs [--strict] [--json] [--only <flow id>]');
  process.exit(2);
}

const res = checkFlows({ siteDir: SITE_DIR, repoDir: REPO_DIR, strict: opts.strict, only: opts.only });
if (opts.json) {
  console.log(JSON.stringify(res, null, 2));
} else {
  for (const p of res.problems) console.error(`flow ${p.id}: ${p.msg}`);
  console.log(`check-flows: ${res.checked.length} flow(s) checked against the code, ${res.legacy.length} older illustration(s) left, ${res.problems.length} problem(s)`);
}
process.exit(res.problems.length ? 1 : 0);

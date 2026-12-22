// Static audit of the IDE site's visual flows: do the files each stage names exist in the repository?
import fs from 'node:fs'; import path from 'node:path';
const repo = process.argv[2];
const src = fs.readFileSync(path.join(repo, 'site/assets/ide-visuals.js'), 'utf8');
const start = src.indexOf('const FLOWS = ') + 'const FLOWS = '.length;
const end = src.indexOf('\n};', start) + 2;
const FLOWS = JSON.parse(src.slice(start, end));
const pathRe = /(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]*\.(?:rs|tsx?|md|json|toml|ya?ml|py|js|mjs|css|html|sh|ps1)|(?:[A-Za-z0-9_.-]+\/){1,}(?=[\s·,)]|$)/g;
let flows = 0, stages = 0, refs = 0; const missing = []; const trunc = []; const cats = {};
const noRef = [];
for (const [id, f] of Object.entries(FLOWS)) {
  flows++; cats[f.cat] = (cats[f.cat] || 0) + 1;
  if (!f.stages || f.stages.length !== 4) console.log('STAGES != 4', id, f.stages && f.stages.length);
  let flowRefs = 0;
  f.stages.forEach((s, i) => {
    stages++;
    if (String(s.node).length > 20) trunc.push([id, i + 1, 'node', s.node]);
    if (String(s.sub).length > 23) trunc.push([id, i + 1, 'sub', s.sub]);
    for (const field of ['sub', 'meta', 'body']) {
      for (const m of String(s[field] || '').matchAll(pathRe)) {
        let p = m[0].replace(/[.,]$/, '');
        if (/^https?:|^\d+\/\d+|^[A-Z]+-\d+\//.test(p)) continue;
        if (!/[a-z]/.test(p)) continue;
        if (p.split('/').length < 2) continue;
        refs++; flowRefs++;
        const cands = [p, 'app/' + p, 'core/' + p, 'app/src-tauri/' + p];
        if (!cands.some(c => fs.existsSync(path.join(repo, c)))) missing.push([id, i + 1, field, p]);
      }
    }
  });
  if (!flowRefs) noRef.push(id);
}
console.log(JSON.stringify({ flows, stages, refs, missing: missing.length, truncated: trunc.length, cats, flowsWithNoFileRef: noRef.length }, null, 1));
const uniq = [...new Set(missing.map(m => m[3]))].sort();
console.log('MISSING unique paths:', uniq.length); for (const u of uniq) console.log('  ', u, ' <- ', missing.filter(m => m[3] === u).map(m => m[0] + '#' + m[1]).slice(0, 4).join(', '));
console.log('TRUNCATED labels:', trunc.length); for (const t of trunc.slice(0, 200)) console.log('  ', t.join(' | '));

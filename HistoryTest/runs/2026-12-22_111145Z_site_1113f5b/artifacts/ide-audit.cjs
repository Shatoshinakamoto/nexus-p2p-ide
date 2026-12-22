// Browser audit of the IDE site's visuals page: every flow renders, every stage button works, text fits, no page overflow.
const { chromium } = require('playwright');
(async () => {
  const base = process.argv[2]; const out = process.argv[3]; require('fs').mkdirSync(out, { recursive: true });
  const browser = await chromium.launch();
  const report = [];
  for (const [vp, size] of [['desktop', { width: 1366, height: 900 }], ['phone', { width: 390, height: 844 }]]) {
    const ctx = await browser.newContext({ viewport: size, deviceScaleFactor: 1, isMobile: vp === 'phone', hasTouch: vp === 'phone' });
    const page = await ctx.newPage(); const errs = []; const failed = [];
    page.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
    page.on('pageerror', e => errs.push(String(e)));
    page.on('requestfailed', r => failed.push(r.url()));
    await page.goto(base + '/visuals/', { waitUntil: 'networkidle' });
    const res = await page.evaluate(() => {
      const out = { panels: 0, noSvg: [], badNodes: [], textOverflow: [], deadButtons: [], pageOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, smallText: 0, svgWidths: [] };
      const panels = [...document.querySelectorAll('[data-viz-flow]')];
      out.panels = panels.length;
      for (const p of panels) {
        const id = p.getAttribute('data-viz-flow');
        const svg = p.querySelector('svg.viz-svg');
        if (!svg) { out.noSvg.push(id); continue; }
        const groups = [...svg.querySelectorAll('.viz-node-group')];
        if (groups.length !== 4) out.badNodes.push(id + ':' + groups.length);
        const scale = svg.getBoundingClientRect().width / 760;
        out.svgWidths.push(Math.round(svg.getBoundingClientRect().width));
        for (const g of groups) {
          const rect = g.querySelector('rect').getBBox();
          for (const t of g.querySelectorAll('text')) {
            const b = t.getBBox();
            if (b.x + b.width > rect.x + rect.width + 0.5) out.textOverflow.push(id + ': "' + t.textContent + '" +' + Math.round(b.x + b.width - rect.x - rect.width));
            const fs = parseFloat(getComputedStyle(t).fontSize) * scale;
            if (fs < 9) out.smallText++;
          }
        }
        for (const z of svg.querySelectorAll('.viz-zone-label')) {
          const b = z.getBBox();
          const zr = z.previousElementSibling.getBBox();
          if (b.x + b.width > zr.x + zr.width) out.textOverflow.push(id + ': zone "' + z.textContent + '"');
        }
        const btns = [...p.querySelectorAll('.viz-stage-btn')];
        const title = p.querySelector('[data-viz-title]');
        const seen = new Set();
        btns.forEach((b, i) => { b.click(); seen.add(title.textContent + '|' + p.querySelector('[data-viz-body]').textContent); if (b.getAttribute('aria-pressed') !== 'true') out.deadButtons.push(id + '#' + i); });
        if (seen.size !== btns.length) out.deadButtons.push(id + ': ' + seen.size + ' distinct of ' + btns.length);
        btns[0] && btns[0].click();
      }
      const filters = [...document.querySelectorAll('[data-viz-filter]')];
      out.filters = filters.map(f => { f.click(); return f.getAttribute('data-viz-filter') + '=' + panels.filter(p => !p.hidden).length; });
      filters[0] && filters[0].click();
      out.count = (document.querySelector('[data-viz-count]') || {}).textContent;
      return out;
    });
    res.viewport = vp; res.consoleErrors = errs; res.failedRequests = failed;
    await page.screenshot({ path: out + '/ide-visuals-' + vp + '.png', fullPage: false });
    const first = await page.$('[data-viz-flow]'); if (first) await first.screenshot({ path: out + '/ide-visuals-first-' + vp + '.png' });
    report.push(res); await ctx.close();
  }
  await browser.close();
  require('fs').writeFileSync(out + '/report.json', JSON.stringify(report, null, 1));
  for (const r of report) console.log(r.viewport, 'panels', r.panels, 'noSvg', r.noSvg.length, 'badNodes', r.badNodes.length, 'textOverflow', r.textOverflow.length, 'deadButtons', r.deadButtons.length, 'pageOverflow', r.pageOverflow, 'tinyText', r.smallText, 'svgW', [...new Set(r.svgWidths)].join('/'), 'errors', r.consoleErrors.length, 'failed', r.failedRequests.length, 'filters', r.filters.join(' '), '|', r.count, '\n  ', r.textOverflow.slice(0, 6).join('\n   '), r.deadButtons.slice(0,5).join('; '));
})();

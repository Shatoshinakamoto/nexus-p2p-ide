/**
 * File: site/assets/ide-visuals.js
 * Purpose: Page script of the NEXUS P2P IDE site. On every page it runs the light/dark switch and the phone menu.
 *          On the Visuals page it turns each flow's plain list of four steps into a clickable diagram, and runs
 *          the group filter and the text filter.
 * Inputs:  the page's own markup, written by site/tools/build.mjs from the checked flow files (site/tools/flows).
 *          Each flow is a <section data-viz-flow> that holds an <ol data-viz-steps> with one <li> per step. This
 *          script reads the step label, kind and title from that list. It holds no flow text of its own, so the
 *          page reads the same with JavaScript off, and there is one copy of every sentence.
 * Outputs: DOM nodes on the same page. Nothing is sent anywhere and nothing is stored except the theme choice.
 * Trust boundary: the markup is produced at build time from validated, escaped data. This script still treats
 *          what it reads as text only.
 * Security controls:
 *   - CWE-79: text is placed with textContent and nodes are made with createElement / createElementNS; there is
 *     no innerHTML, no eval and no style attribute, so the page keeps `script-src 'self'; style-src 'self'`.
 *   - CWE-20: the step kind read from the page is used only when it is in the fixed KIND_LABELS table.
 *   - CWE-400: one interval timer per flow at most, stopped when the reader presses the button again.
 * Dependencies: none (browser built-ins only).
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Step kinds the page may name, with the short label drawn inside the diagram. Mirrors KINDS in tools/flows.mjs. */
const KIND_LABELS = {
  input: 'You do this',
  check: 'Checks',
  refuse: 'Refuses',
  ask: 'Asks you first',
  store: 'Stores',
  run: 'Runs',
  send: 'Sends',
  show: 'Shows',
};

/** Below this width the diagram is drawn top to bottom so its text stays readable on a phone. */
const NARROW = '(max-width: 640px)';

/**
 * Make one SVG element.
 * @param {string} tag element name
 * @param {Record<string, string|number>} [attrs] attributes to set
 * @returns {SVGElement} the new element
 * Security: createElementNS and setAttribute only; no markup is parsed (CWE-79).
 */
function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

/**
 * Shorten text to fit a diagram label.
 * @param {unknown} s the text
 * @param {number} max most characters to keep
 * @returns {string} the text, ending in an ellipsis when it was cut
 */
function trunc(s, max) {
  const str = String(s || '');
  return str.length > max ? str.slice(0, max - 1) + '…' : str;
}

/**
 * Wire the light/dark switch and the phone menu button. Safe to call on a page that has neither.
 * @returns {void}
 * Security: the only stored value is the word "light" or "dark" (no personal data).
 */
function initThemeAndNav() {
  const toggle = document.querySelector('[data-theme-toggle]');
  if (toggle) {
    toggle.addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', cur);
      try { localStorage.setItem('nexus-theme', cur); } catch { /* ignore */ }
    });
  }
  const navBtn = document.querySelector('.nav-toggle');
  const nav = document.getElementById('primary');
  if (navBtn && nav) {
    navBtn.addEventListener('click', () => {
      const open = nav.classList.toggle('open');
      navBtn.setAttribute('aria-expanded', String(open));
    });
  }
}

/**
 * Read one flow from the page.
 * @param {Element} panel a <section data-viz-flow>
 * @returns {{zones: string[], stages: {node: string, title: string, kind: string, item: Element}[]}|null} the flow,
 *          or null when the section has no step list
 * Security: values are read as text; a kind that is not in KIND_LABELS is dropped (CWE-20).
 */
function readFlow(panel) {
  const list = panel.querySelector('[data-viz-steps]');
  if (!list) return null;
  const items = [...list.children].filter((el) => el.tagName === 'LI');
  if (!items.length) return null;
  const stages = items.map((item) => {
    const titleEl = item.querySelector('.viz-step-title');
    // The heading holds "1. Title" and, after it, the kind pill. Only its first text node is the title.
    const first = titleEl && titleEl.firstChild ? String(titleEl.firstChild.textContent || '') : '';
    const kind = item.getAttribute('data-kind') || '';
    return {
      node: item.getAttribute('data-node') || '',
      title: first.trim(),
      kind: Object.hasOwn(KIND_LABELS, kind) ? kind : '',
      item,
    };
  });
  const zones = ['a', 'b', 'c'].map((k) => list.getAttribute('data-zone-' + k) || '');
  return { zones, stages, list };
}

/**
 * Draw the diagram of one flow: three boundary boxes, one box per step, connecting lines and a moving dot.
 * @param {{zones: string[], stages: object[]}} flow the flow read from the page
 * @param {(idx: number) => void} onSelect called when the reader picks a step
 * @param {boolean} vertical true to stack the steps top to bottom (phone), false for left to right
 * @returns {{svg: SVGElement, setActive: (idx: number) => void}} the drawing and a function that marks a step
 * Security: text enters through textContent only (CWE-79).
 */
function buildSvgStage(flow, onSelect, vertical) {
  const count = flow.stages.length;
  // Boxes: [x, y, width, height] for each step, and for the three boundary zones (step 1, the middle, the last).
  const nodes = [];
  const zones = [];
  let width;
  let height;
  if (vertical) {
    width = 320;
    const nodeH = 54;
    const gap = 10;
    let y = 6;
    const zoneRanges = [[0, 1], [1, count - 1], [count - 1, count]];
    for (const [from, to] of zoneRanges) {
      if (to <= from) { zones.push(null); continue; }
      const top = y;
      y += 22; // room for the zone label
      for (let i = from; i < to; i += 1) {
        nodes[i] = [16, y, 288, nodeH];
        y += nodeH + gap;
      }
      zones.push([6, top, 308, y - top]);
      y += gap;
    }
    height = y;
  } else {
    width = 760;
    height = 154;
    const xs = [22, 214, 396, 580];
    for (let i = 0; i < count; i += 1) nodes[i] = [xs[i] === undefined ? 22 + i * 186 : xs[i], 42, 158, 86];
    zones.push([10, 10, 184, 134], [202, 10, 360, 134], [570, 10, 180, 134]);
  }

  const svg = svgEl('svg', {
    viewBox: '0 0 ' + width + ' ' + height,
    class: vertical ? 'viz-svg is-vertical' : 'viz-svg',
    role: 'img',
    'aria-label': 'Diagram of the ' + count + ' steps. Pick a step to read it.',
  });

  zones.forEach((z, i) => {
    if (!z) return;
    svg.appendChild(svgEl('rect', { x: z[0], y: z[1], width: z[2], height: z[3], rx: 10, class: 'viz-zone-rect' }));
    const zt = svgEl('text', { x: z[0] + 10, y: z[1] + 16, class: 'viz-zone-label' });
    zt.textContent = trunc(flow.zones[i], vertical ? 40 : 28);
    svg.appendChild(zt);
  });

  // Lines between neighbouring steps: left to right, or top to bottom on a phone.
  const edges = [];
  for (let i = 0; i < count - 1; i += 1) {
    const [x, y, w, h] = nodes[i];
    const [nx, ny] = nodes[i + 1];
    const e = vertical
      ? { x1: x + w / 2, y1: y + h, x2: x + w / 2, y2: ny }
      : { x1: x + w, y1: y + h / 2, x2: nx, y2: y + h / 2 };
    const line = svgEl('line', { x1: e.x1, y1: e.y1, x2: e.x2, y2: e.y2, class: 'viz-edge' });
    svg.appendChild(line);
    edges.push({ line, ...e });
  }

  const packet = svgEl('circle', { cx: 0, cy: 0, r: 5, class: 'viz-packet' });

  const nodeGroups = flow.stages.map((st, idx) => {
    const [x, y, w] = nodes[idx];
    const g = svgEl('g', { class: 'viz-node-group', tabindex: '0', role: 'button', 'aria-label': st.title });
    const rect = svgEl('rect', { x, y, width: w, height: nodes[idx][3], rx: 9, class: 'viz-node-rect' });
    const stepTxt = svgEl('text', { x: x + 11, y: y + (vertical ? 17 : 21), class: 'viz-node-step' });
    const titleTxt = svgEl('text', { x: x + 11, y: y + (vertical ? 36 : 45), class: 'viz-node-title' });
    titleTxt.textContent = trunc(st.node, vertical ? 34 : 20);
    g.append(rect, stepTxt, titleTxt);
    if (st.kind) {
      // The kind sits under the label on a wide screen and at the right edge of the box on a phone.
      const sub = svgEl('text', vertical
        ? { x: x + w - 11, y: y + 17, class: 'viz-node-sub', 'text-anchor': 'end' }
        : { x: x + 11, y: y + 66, class: 'viz-node-sub' });
      sub.textContent = KIND_LABELS[st.kind];
      g.appendChild(sub);
    }
    g.addEventListener('click', () => onSelect(idx));
    g.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        onSelect(idx);
      }
    });
    svg.appendChild(g);
    return { g, stepTxt };
  });

  svg.appendChild(packet);

  function setActive(activeIdx) {
    nodeGroups.forEach((n, i) => {
      n.g.setAttribute('class', i === activeIdx
        ? 'viz-node-group viz-node-active'
        : (i < activeIdx ? 'viz-node-group viz-node-done' : 'viz-node-group'));
      n.stepTxt.textContent = 'STEP ' + (i + 1) + (i < activeIdx ? ' ✓' : (i === activeIdx ? ' ●' : ''));
    });
    edges.forEach((e, i) => {
      e.line.setAttribute('class', i < activeIdx
        ? 'viz-edge viz-edge-done'
        : (i === activeIdx ? 'viz-edge viz-edge-active' : 'viz-edge'));
    });
    // The dot rests on the line that leaves the current step, or in the corner of the last step.
    const e = edges[activeIdx];
    const last = nodes[count - 1];
    packet.setAttribute('cx', String(Math.round(e ? (e.x1 + e.x2) / 2 : last[0] + last[2] - 14)));
    packet.setAttribute('cy', String(Math.round(e ? (e.y1 + e.y2) / 2 : last[1] + (vertical ? 36 : 18))));
  }

  return { svg, setActive };
}

/**
 * Turn every flow on the page into a clickable diagram and wire the two filters.
 * @returns {void}
 * Security: reads the page's own markup and writes text with textContent (CWE-79); see the file header.
 */
function initVisualizers() {
  const panels = [...document.querySelectorAll('[data-viz-flow]')];
  if (!panels.length) return;
  const narrow = window.matchMedia(NARROW);

  panels.forEach((panel) => {
    const flow = readFlow(panel);
    if (!flow) return;

    // Diagram, then one button per step, then the step list with a single step shown.
    const svgHost = document.createElement('div');
    svgHost.className = 'viz-svg-host';
    const btnWrap = document.createElement('div');
    btnWrap.className = 'viz-stages';
    flow.list.parentNode.insertBefore(svgHost, flow.list);
    flow.list.parentNode.insertBefore(btnWrap, flow.list);
    flow.list.classList.add('is-enhanced');

    const buttons = [];
    let currentIdx = 0;
    let timer = 0;
    let stageView = null;

    const select = (idx) => {
      currentIdx = idx;
      flow.stages.forEach((st, i) => { st.item.hidden = i !== idx; });
      buttons.forEach((b, i) => b.setAttribute('aria-pressed', String(i === idx)));
      if (stageView) stageView.setActive(idx);
    };

    const draw = () => {
      stageView = buildSvgStage(flow, select, narrow.matches);
      svgHost.replaceChildren(stageView.svg);
      stageView.setActive(currentIdx);
    };
    draw();
    // Redraw when the screen crosses the phone width (for example when a phone is turned).
    narrow.addEventListener('change', draw);

    flow.stages.forEach((s, idx) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'viz-stage-btn';
      b.textContent = s.title;
      b.addEventListener('click', () => select(idx));
      btnWrap.appendChild(b);
      buttons.push(b);
    });

    const autoBtn = document.createElement('button');
    autoBtn.type = 'button';
    autoBtn.className = 'viz-auto-btn';
    autoBtn.setAttribute('aria-pressed', 'false');
    autoBtn.textContent = '▶ Play the steps';
    autoBtn.addEventListener('click', () => {
      if (timer) {
        clearInterval(timer);
        timer = 0;
        autoBtn.setAttribute('aria-pressed', 'false');
        autoBtn.textContent = '▶ Play the steps';
      } else {
        autoBtn.setAttribute('aria-pressed', 'true');
        autoBtn.textContent = '⏸ Stop';
        timer = window.setInterval(() => {
          select((currentIdx + 1) % flow.stages.length);
        }, 2600);
      }
    });
    btnWrap.appendChild(autoBtn);

    select(0);
  });

  // Group filter and text filter.
  const filterBtns = [...document.querySelectorAll('[data-viz-filter]')];
  const searchInput = document.querySelector('[data-viz-search]');
  const countBadge = document.querySelector('[data-viz-count]');
  let activeCat = 'all';

  function applyFilter() {
    const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
    let shown = 0;
    for (const p of panels) {
      const catMatch = activeCat === 'all' || p.getAttribute('data-viz-cat') === activeCat;
      // textContent also covers the steps that are not on screen, so a search finds any step of a flow.
      const textMatch = !q || p.textContent.toLowerCase().includes(q);
      const ok = catMatch && textMatch;
      p.hidden = !ok;
      if (ok) shown += 1;
    }
    if (countBadge) countBadge.textContent = shown + ' / ' + panels.length + ' visuals';
  }

  for (const btn of filterBtns) {
    btn.addEventListener('click', () => {
      activeCat = btn.getAttribute('data-viz-filter') || 'all';
      for (const b of filterBtns) {
        b.setAttribute('aria-pressed', String(b === btn));
      }
      applyFilter();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', applyFilter);
  }
  applyFilter();
}

initThemeAndNav();
initVisualizers();

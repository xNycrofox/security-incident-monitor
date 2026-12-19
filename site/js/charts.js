// Dependency-free SVG charts: stacked columns and horizontal bars, each with a
// hover/focus tooltip and a table view of the same numbers.

const NS = 'http://www.w3.org/2000/svg';
const svgEl = (name, attrs = {}) => {
  const el = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
};
const htmlEl = (name, cls, text) => {
  const el = document.createElement(name);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
};
const fmt = new Intl.NumberFormat('en-US');

const tip = () => document.getElementById('tip');

function showTip(evt, build) {
  const t = tip();
  if (!t) return;
  t.replaceChildren();
  build(t);
  t.hidden = false;
  const pad = 14;
  const rect = t.getBoundingClientRect();
  let x;
  let y;
  if (evt.clientX !== undefined && evt.type !== 'focus') {
    x = evt.clientX + pad;
    y = evt.clientY + pad;
  } else {
    const r = evt.target.getBoundingClientRect();
    x = r.left + r.width / 2 + pad;
    y = r.top + pad;
  }
  if (x + rect.width > window.innerWidth - 8) x = Math.max(8, x - rect.width - pad * 2);
  if (y + rect.height > window.innerHeight - 8) y = Math.max(8, y - rect.height - pad * 2);
  t.style.left = `${x}px`;
  t.style.top = `${y}px`;
}
const hideTip = () => {
  const t = tip();
  if (t) t.hidden = true;
};

function niceMax(v) {
  if (v <= 4) return 4;
  const pow = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 4, 5, 8, 10]) if (v <= m * pow) return m * pow;
  return 10 * pow;
}

function tableView(columns, rows) {
  const wrap = htmlEl('div', 'table-wrap');
  const table = htmlEl('table');
  const thead = htmlEl('thead');
  const hr = htmlEl('tr');
  columns.forEach((c, i) => hr.append(Object.assign(htmlEl('th', i ? 'num' : '', c), { scope: 'col' })));
  thead.append(hr);
  const tbody = htmlEl('tbody');
  for (const r of rows) {
    const tr = htmlEl('tr');
    r.forEach((cell, i) => tr.append(htmlEl('td', i ? 'num' : '', typeof cell === 'number' ? fmt.format(cell) : cell)));
    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  return wrap;
}

function withTableToggle(container, chartNode, makeTable) {
  const tools = htmlEl('div', 'chart-tools');
  const btn = htmlEl('button', 'linkbtn', 'Show as table');
  btn.type = 'button';
  let table = null;
  btn.addEventListener('click', () => {
    if (table) {
      table.remove();
      table = null;
      chartNode.hidden = false;
      btn.textContent = 'Show as table';
    } else {
      table = makeTable();
      chartNode.hidden = true;
      container.insertBefore(table, tools);
      btn.textContent = 'Show as chart';
    }
  });
  tools.append(btn);
  container.append(tools);
}

/**
 * Stacked column chart.
 * @param {HTMLElement} container
 * @param {{rows: object[], x: string, series: {key: string, label: string, color: string}[],
 *          xTick?: (v: string) => string, xTitle?: (v: string) => string, height?: number}} cfg
 */
export function stackedColumns(container, cfg) {
  const { rows, x, series, xTick = (v) => v, xTitle = (v) => v, height = 220 } = cfg;
  container.classList.add('chart');
  container.replaceChildren();
  const totals = rows.map((r) => series.reduce((sum, s) => sum + (r[s.key] || 0), 0));
  if (!rows.length || totals.every((t) => t === 0)) {
    container.append(htmlEl('p', 'empty', cfg.emptyText || 'No data for this period yet.'));
    return;
  }

  if (series.length > 1) {
    const legend = htmlEl('div', 'legend');
    for (const s of series) {
      const item = htmlEl('span');
      const sw = htmlEl('i');
      sw.style.background = s.color;
      item.append(sw, document.createTextNode(s.label));
      legend.append(item);
    }
    container.append(legend);
  }

  const holder = htmlEl('div');
  container.append(holder);
  const yMax = niceMax(Math.max(...totals, 1));

  const draw = () => {
    const width = Math.max(280, holder.clientWidth || container.clientWidth || 600);
    const m = { top: 8, right: 6, bottom: 22, left: 38 };
    const plotW = width - m.left - m.right;
    const plotH = height - m.top - m.bottom;
    const band = plotW / rows.length;
    const barW = Math.max(3, Math.min(24, band - 3));
    const svg = svgEl('svg', { viewBox: `0 0 ${width} ${height}`, width, height, role: 'img' });
    svg.setAttribute('aria-label', cfg.label || 'Chart');

    for (let i = 0; i <= 4; i++) {
      const v = (yMax / 4) * i;
      const yy = m.top + plotH - (v / yMax) * plotH;
      svg.append(svgEl('line', { x1: m.left, x2: width - m.right, y1: yy, y2: yy, class: i === 0 ? 'axisline' : 'gridline' }));
      const label = svgEl('text', { x: m.left - 6, y: yy + 3.5, 'text-anchor': 'end' });
      label.textContent = yMax >= 10000 ? `${v / 1000}K` : fmt.format(v);
      svg.append(label);
    }

    const labelEvery = Math.max(1, Math.ceil(46 / band));
    rows.forEach((r, i) => {
      const g = svgEl('g', { class: 'col' });
      const cx = m.left + band * i + band / 2;
      let acc = 0;
      const present = series.filter((s) => (r[s.key] || 0) > 0);
      present.forEach((s, si) => {
        const v = r[s.key] || 0;
        const y1 = m.top + plotH - ((acc + v) / yMax) * plotH;
        const y0 = m.top + plotH - (acc / yMax) * plotH;
        acc += v;
        // A 2px gap in the surface colour separates stacked segments.
        const h = Math.max(1, y0 - y1 - (si > 0 ? 2 : 0));
        const top = si === present.length - 1;
        const rx = top ? Math.min(4, barW / 2, h) : 0;
        const xx = cx - barW / 2;
        const d = top
          ? `M${xx},${y1 + h}V${y1 + rx}a${rx},${rx} 0 0 1 ${rx},${-rx}h${barW - 2 * rx}a${rx},${rx} 0 0 1 ${rx},${rx}V${y1 + h}Z`
          : `M${xx},${y1 + h}V${y1}h${barW}V${y1 + h}Z`;
        g.append(svgEl('path', { d, fill: s.color, class: 'bar' }));
      });
      if (i % labelEvery === 0 || i === rows.length - 1) {
        // Skip a label that would collide with the always-shown last one.
        if (i === rows.length - 1 || (rows.length - 1 - i) * band > 40) {
          const t = svgEl('text', { x: cx, y: height - 6, 'text-anchor': 'middle' });
          t.textContent = xTick(r[x]);
          svg.append(t);
        }
      }
      const hit = svgEl('rect', { x: m.left + band * i, y: m.top, width: band, height: plotH, class: 'hit', tabindex: 0 });
      hit.setAttribute('aria-label', `${xTitle(r[x])}: ${fmt.format(totals[i])}`);
      const build = (t) => {
        t.append(htmlEl('b', '', xTitle(r[x])));
        for (const s of series.slice().reverse()) {
          if (series.length > 1 && !(r[s.key] > 0)) continue;
          const row = htmlEl('div', 'tip-row');
          const name = htmlEl('span');
          const key = htmlEl('i');
          key.style.background = s.color;
          name.append(key, document.createTextNode(s.label));
          row.append(name, htmlEl('b', '', fmt.format(r[s.key] || 0)));
          t.append(row);
        }
        if (series.length > 1) {
          const row = htmlEl('div', 'tip-row');
          row.append(htmlEl('span', '', 'Total'), htmlEl('b', '', fmt.format(totals[i])));
          t.append(row);
        }
      };
      hit.addEventListener('pointermove', (e) => showTip(e, build));
      hit.addEventListener('pointerleave', hideTip);
      hit.addEventListener('focus', (e) => showTip(e, build));
      hit.addEventListener('blur', hideTip);
      g.append(hit);
      svg.append(g);
    });
    holder.replaceChildren(svg);
  };

  draw();
  if ('ResizeObserver' in window) {
    let last = holder.clientWidth;
    const ro = new ResizeObserver(() => {
      if (!holder.isConnected) return ro.disconnect();
      if (Math.abs(holder.clientWidth - last) > 4) {
        last = holder.clientWidth;
        draw();
      }
    });
    ro.observe(holder);
  }

  withTableToggle(container, holder, () =>
    tableView(
      [cfg.xHeader || 'Date', ...series.map((s) => s.label), ...(series.length > 1 ? ['Total'] : [])],
      rows.map((r, i) => [xTitle(r[x]), ...series.map((s) => r[s.key] || 0), ...(series.length > 1 ? [totals[i]] : [])]),
    ),
  );
}

/**
 * Ranked horizontal bars. Items may carry an `href` to make the label a link.
 * @param {HTMLElement} container
 * @param {{items: {name: string, count: number, href?: string, title?: string}[], color?: string}} cfg
 */
export function hbars(container, cfg) {
  const { items, color = 'var(--s1)' } = cfg;
  container.replaceChildren();
  if (!items.length) {
    container.append(htmlEl('p', 'empty', 'No data for this period yet.'));
    return;
  }
  const max = Math.max(...items.map((i) => i.count), 1);
  for (const item of items) {
    const row = htmlEl('div', 'hbar');
    const label = item.href ? Object.assign(htmlEl('a', 'hbar-label', item.name), { href: item.href }) : htmlEl('span', 'hbar-label', item.name);
    label.title = item.title || item.name;
    const track = htmlEl('div', 'hbar-track');
    const fill = htmlEl('div', 'hbar-fill');
    fill.style.width = `${(item.count / max) * 100}%`;
    fill.style.background = color;
    track.append(fill);
    row.append(label, track, htmlEl('span', 'hbar-value', fmt.format(item.count)));
    container.append(row);
  }
}

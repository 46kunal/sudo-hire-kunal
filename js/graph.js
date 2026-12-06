// Attack-path map. The same BFS blast-radius idea as Aegis V2's
// attack_engine.py, run on two graphs:
//   skills: undirected skills <-> projects graph, force-laid out once
//   aegis:  a small directed lab network with real risk scores and
//           ranked attack chains (simple paths, <= 5 hops) into critical assets
import { $, $$, el, sv, mulberry32, clamp } from './util.js';
import { findingScore, assetScore, band } from './risk.js';

const W = 800, H = 520;

// ------------------------------------------------------------------ skills
const SKILL = {
  py: 'Python', ts: 'TypeScript', cpp: 'C/C++', react: 'React / Next.js', fastapi: 'FastAPI',
  pg: 'PostgreSQL', redis: 'Redis / Celery', aws: 'AWS', nmap: 'Nmap', crypto: 'Signing & hashing',
  llm: 'LLMs & MCP', intel: 'Threat intel', graphs: 'Graph algorithms', pac: 'Policy as code',
  comp: 'CIS · DPDP · CERT-In', test: 'Testing', esp: 'ESP32', mqtt: 'MQTT / IoT', est: 'Kalman · CUSUM · RLS',
  cv: 'YOLOv8 / OpenCV', anom: 'Anomaly detection', mitre: 'MITRE ATT&CK',
};
const PROJECTS = {
  mandatepay: { label: 'MandatePay', href: '#case-mandatepay', skills: ['ts', 'react', 'pg', 'crypto', 'llm', 'test'] },
  aegis: { label: 'Aegis V2', href: '#case-aegis', skills: ['py', 'fastapi', 'redis', 'pg', 'nmap', 'intel', 'graphs', 'react'] },
  policyguard: { label: 'PolicyGuard', href: '#case-policyguard', skills: ['py', 'aws', 'pac', 'comp', 'crypto', 'test'] },
  vfm: { label: 'Flow meter', href: '#case-vfm', skills: ['py', 'cpp', 'esp', 'est', 'test'] },
  threatsense: { label: 'ThreatSense-AI', skills: ['py', 'cv'] },
  aegisir: { label: 'AegisIR', skills: ['py', 'anom', 'mitre', 'llm'] },
  patent: { label: 'IoT patent', skills: ['esp', 'mqtt', 'cpp'] },
  smarthome: { label: 'Smart Home Assistant', skills: ['esp', 'mqtt'] },
};

function buildSkills() {
  const nodes = [], edges = [];
  const seen = new Set();
  for (const [id, p] of Object.entries(PROJECTS)) {
    nodes.push({ id, label: p.label, kind: 'project', href: p.href });
    for (const s of p.skills) {
      if (!seen.has(s)) { seen.add(s); nodes.push({ id: s, label: SKILL[s], kind: 'skill' }); }
      edges.push({ from: id, to: s });
    }
  }
  forceLayout(nodes, edges);
  return { nodes, edges, directed: false };
}

function forceLayout(nodes, edges) {
  const rng = mulberry32(42);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  // Projects on an ellipse, ordered so projects that share skills sit together.
  const ORDER = ['mandatepay', 'policyguard', 'aegis', 'aegisir', 'threatsense', 'vfm', 'patent', 'smarthome'];
  ORDER.forEach((id, i) => {
    const n = byId.get(id);
    const a = (i / ORDER.length) * Math.PI * 2 - Math.PI / 2;
    n.x = W / 2 + Math.cos(a) * 200; n.y = H / 2 + Math.sin(a) * 150;
  });
  // Each skill starts at the centroid of its projects, pushed outward if it
  // belongs to only one, so it lands next to the work that uses it.
  for (const n of nodes) {
    n.vx = 0; n.vy = 0;
    if (n.kind !== 'skill') continue;
    const ps = edges.filter((e) => e.to === n.id).map((e) => byId.get(e.from));
    const cx = ps.reduce((s, p) => s + p.x, 0) / ps.length;
    const cy = ps.reduce((s, p) => s + p.y, 0) / ps.length;
    const push = ps.length === 1 ? 1.45 : ps.length === 2 ? 1.0 : 0.45;
    n.x = W / 2 + (cx - W / 2) * push + (rng() - 0.5) * 30;
    n.y = H / 2 + (cy - H / 2) * push + (rng() - 0.5) * 30;
  }
  const ITER = 300;
  for (let it = 0; it < ITER; it++) {
    const alpha = 1 - it / ITER;
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        const d2 = Math.max(dx * dx + dy * dy, 25);
        const d = Math.sqrt(d2);
        const f = 2600 / d2;
        dx /= d; dy /= d;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
    }
    for (const e of edges) {
      const a = byId.get(e.from), b = byId.get(e.to);
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.hypot(dx, dy) || 1;
      const f = (d - 90) * 0.012;
      // Projects are anchored: only skills move along edges.
      b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
    }
    for (const n of nodes) {
      if (n.kind === 'project') continue;
      n.x = clamp(n.x + n.vx * alpha, 70, W - 70);
      n.y = clamp(n.y + n.vy * alpha, 28, H - 34);
      n.vx *= 0.5; n.vy *= 0.5;
    }
  }
}

// ------------------------------------------------------------------ aegis lab
// Relationship -> stage and technique, as in attack_engine.py.
const REL_STAGE = {
  resolves_names: 'Reconnaissance', connects_to: 'Reconnaissance', exposes_web: 'Initial Access',
  exposes_database: 'Exploitation', exposes_remote: 'Lateral Movement', shares_files: 'Lateral Movement',
  routes_through: 'Lateral Movement', trusts: 'Privilege Escalation',
};
const STAGE_TECH = {
  Reconnaissance: 'T1046', 'Initial Access': 'T1190', Exploitation: 'T1210',
  'Privilege Escalation': 'T1068', 'Lateral Movement': 'T1021', Impact: 'T1485',
};
const ATTACK_RELS = new Set(['exposes_web', 'exposes_database', 'exposes_remote', 'shares_files', 'trusts']);

const ZONES = [
  { label: 'Internet', x: 20, w: 120 },
  { label: 'DMZ', x: 170, w: 160 },
  { label: 'Internal', x: 360, w: 200 },
  { label: 'Restricted', x: 590, w: 190 },
];

// Illustrative assets. Findings are [cvss, epss, kev].
const ASSETS = [
  { id: 'attacker', label: 'attacker', x: 80, y: 260, attacker: true },
  { id: 'web', label: 'web-01', x: 250, y: 120, crit: 'high', exp: 'external', findings: [[9.8, 0.94, true], [5.3, 0.02, false]] },
  { id: 'vpn', label: 'vpn-gw', x: 250, y: 260, crit: 'high', exp: 'external', findings: [[9.8, 0.89, true]] },
  { id: 'mail', label: 'mail-01', x: 250, y: 400, crit: 'medium', exp: 'external', findings: [[6.1, 0.05, false]] },
  { id: 'app', label: 'app-01', x: 460, y: 80, crit: 'high', exp: 'internal', findings: [[8.1, 0.3, false], [5.0, 0.01, false]] },
  { id: 'dns', label: 'dns-01', x: 460, y: 170, crit: 'low', exp: 'internal', findings: [[4.3, 0.01, false]] },
  { id: 'jump', label: 'jump-01', x: 460, y: 260, crit: 'high', exp: 'internal', findings: [[7.5, 0.1, false]] },
  { id: 'wks', label: 'wks-07', x: 460, y: 360, crit: 'low', exp: 'internal', findings: [[7.8, 0.6, true]] },
  { id: 'file', label: 'file-01', x: 460, y: 455, crit: 'medium', exp: 'internal', findings: [[5.4, 0.03, false]] },
  { id: 'db', label: 'db-01', x: 685, y: 110, crit: 'critical', exp: 'segmented', findings: [[7.2, 0.2, false]] },
  { id: 'dc', label: 'ad-dc', x: 685, y: 270, crit: 'critical', exp: 'segmented', findings: [[8.8, 0.7, true], [6.5, 0.08, false]] },
  { id: 'backup', label: 'backup-01', x: 685, y: 430, crit: 'critical', exp: 'isolated', findings: [[6.5, 0.01, false]] },
];
const LINKS = [
  ['attacker', 'web', 'exposes_web'], ['attacker', 'vpn', 'exposes_remote'], ['attacker', 'mail', 'exposes_web'],
  ['web', 'app', 'connects_to'], ['web', 'dns', 'resolves_names'], ['app', 'db', 'exposes_database'],
  ['vpn', 'jump', 'exposes_remote'], ['jump', 'dc', 'exposes_remote'], ['mail', 'wks', 'exposes_web'],
  ['wks', 'file', 'shares_files'], ['wks', 'dc', 'connects_to'], ['dc', 'db', 'trusts'],
  ['dc', 'file', 'trusts'], ['dc', 'app', 'trusts'], ['file', 'backup', 'routes_through'],
];

function buildAegis() {
  const nodes = ASSETS.map((a) => {
    const n = { ...a, kind: a.attacker ? 'attacker' : 'asset' };
    if (!a.attacker) {
      n.scores = a.findings.map(([cvss, epss, kev]) => findingScore({ cvss, epss, kev, crit: a.crit, exp: a.exp }));
      n.risk = assetScore(n.scores);
    }
    return n;
  });
  const edges = LINKS.map(([from, to, rel]) => ({ from, to, rel }));
  return { nodes, edges, directed: true };
}

// ------------------------------------------------------------------ algorithms
function neighbours(g, id) {
  const out = [];
  for (const e of g.edges) {
    if (e.from === id) out.push([e.to, e]);
    else if (!g.directed && e.to === id) out.push([e.from, e]);
  }
  return out;
}

export function bfs(g, start) {
  const dist = new Map([[start, 0]]);
  const q = [start];
  while (q.length) {
    const u = q.shift();
    for (const [v] of neighbours(g, u)) {
      if (!dist.has(v)) { dist.set(v, dist.get(u) + 1); q.push(v); }
    }
  }
  return dist;
}

// All simple paths of <= 5 hops into critical assets, ranked by mean hop
// exploitability (target risk, discounted for reachability-only edges).
function attackChains(g, start) {
  const byId = new Map(g.nodes.map((n) => [n.id, n]));
  const chains = [];
  const walk = (node, path, edges, seen) => {
    if (edges.length > 0 && byId.get(node).crit === 'critical') {
      const hops = edges.map((e) => (byId.get(e.to).risk / 100) * (ATTACK_RELS.has(e.rel) ? 1 : 0.6));
      chains.push({ path: [...path], edges: [...edges], score: hops.reduce((a, b) => a + b, 0) / hops.length });
    }
    if (edges.length >= 5) return;
    for (const [v, e] of neighbours(g, node)) {
      if (seen.has(v)) continue;
      seen.add(v); path.push(v); edges.push(e);
      walk(v, path, edges, seen);
      seen.delete(v); path.pop(); edges.pop();
    }
  };
  walk(start, [start], [], new Set([start]));
  chains.sort((a, b) => b.score - a.score || a.edges.length - b.edges.length);
  return chains.slice(0, 4);
}

// ------------------------------------------------------------------ render
export function initGraph() {
  const host = $('#map-canvas');
  if (!host) return;
  const side = $('#map-side');
  const graphs = { skills: buildSkills(), aegis: buildAegis() };
  let current = 'skills';
  let nodeEls = new Map(), edgeEls = [];

  function render() {
    const g = graphs[current];
    const byId = new Map(g.nodes.map((n) => [n.id, n]));
    const defs = sv('defs', {},
      ...[['arrow', ''], ['arrow-hot', 'hot'], ['arrow-path', 'path']].map(([id]) =>
        sv('marker', { id, class: id, viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' },
          sv('path', { d: 'M 0 0 L 10 5 L 0 10 z' }))));
    const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, class: current === 'aegis' ? 'g-aegis' : 'g-skills', role: 'group', 'aria-label': current === 'skills' ? 'Skills and projects graph' : 'Lab network attack graph' }, defs);

    if (current === 'aegis') {
      for (const z of ZONES) {
        svg.append(sv('rect', { x: z.x, y: 30, width: z.w, height: H - 46, rx: 2, class: 'g-zone' }));
        svg.append(sv('text', { x: z.x + 10, y: 22, class: 'g-zone-label' }, z.label));
      }
    }

    // Nodes are hairline boxes sized to their label.
    const text = (n) => (n.kind === 'asset' ? `${n.label}  ${Math.round(n.risk)}` : n.label);
    const box = (n) => {
      const w = text(n).length * (n.kind === 'project' ? 6.9 : 6.4) + 16;
      return { hw: w / 2, hh: n.kind === 'project' ? 12 : 10 };
    };
    // Point where the line from a to b leaves a's box.
    const exit = (a, b, extra = 0) => {
      const { hw, hh } = box(a);
      const dx = b.x - a.x, dy = b.y - a.y;
      const t = Math.min(dx ? (hw + extra) / Math.abs(dx) : Infinity, dy ? (hh + extra) / Math.abs(dy) : Infinity);
      return [a.x + dx * Math.min(t, 1), a.y + dy * Math.min(t, 1)];
    };
    // Boxes are wider than the old circles: push overlapping ones apart.
    if (!g.boxed) {
      const PAD = 6;
      for (let it = 0; it < 80; it++) {
        let moved = false;
        for (let i = 0; i < g.nodes.length; i++) for (let j = i + 1; j < g.nodes.length; j++) {
          const p = g.nodes[i], q = g.nodes[j], bp = box(p), bq = box(q);
          const ox = bp.hw + bq.hw + PAD - Math.abs(p.x - q.x);
          const oy = bp.hh + bq.hh + PAD - Math.abs(p.y - q.y);
          if (ox <= 0 || oy <= 0) continue;
          moved = true;
          if (oy < ox) { const d = (oy / 2 + 0.5) * (p.y <= q.y ? -1 : 1); p.y += d; q.y -= d; }
          else { const d = (ox / 2 + 0.5) * (p.x <= q.x ? -1 : 1); p.x += d; q.x -= d; }
        }
        for (const n of g.nodes) {
          const { hw, hh } = box(n);
          n.x = Math.min(W - hw - 4, Math.max(hw + 4, n.x));
          n.y = Math.min(H - hh - 4, Math.max(hh + 4, n.y));
        }
        if (!moved) break;
      }
      g.boxed = true;
    }
    edgeEls = g.edges.map((e) => {
      const a = byId.get(e.from), b = byId.get(e.to);
      const [x1, y1] = exit(a, b, 1);
      const [x2, y2] = exit(b, a, g.directed ? 4 : 1);
      const line = sv('line', { x1, y1, x2, y2, class: 'g-edge', 'marker-end': g.directed ? 'url(#arrow)' : null });
      if (g.directed) line.append(sv('title', {}, e.rel));
      svg.append(line);
      return { e, line };
    });

    nodeEls = new Map();
    for (const n of g.nodes) {
      const { hw, hh } = box(n);
      const cls = ['g-node', n.kind, n.crit === 'critical' ? 'crown' : ''].join(' ');
      const label = n.kind === 'asset' ? `${n.label}, risk ${Math.round(n.risk)}` : n.label;
      const grp = sv('g', { class: cls, tabindex: '0', role: 'button', 'aria-label': label, transform: `translate(${n.x} ${n.y})` },
        sv('rect', { x: -hw, y: -hh, width: hw * 2, height: hh * 2, rx: 2 }));
      if (n.kind === 'asset') {
        grp.append(sv('text', { x: -hw + 8, y: 3.5 }, n.label),
          sv('text', { x: hw - 8, y: 3.5, 'text-anchor': 'end', class: 'g-risk' }, String(Math.round(n.risk))));
      } else {
        grp.append(sv('text', { y: 4, 'text-anchor': 'middle' }, n.label));
      }
      grp.addEventListener('click', () => select(n.id));
      grp.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); select(n.id); } });
      svg.append(grp);
      nodeEls.set(n.id, grp);
    }
    host.replaceChildren(svg);

    if (current === 'aegis') select('attacker');
    else intro();
  }

  function intro() {
    side.replaceChildren(
      el('h3', {}, 'Skills ↔ projects'),
      el('p', {}, 'Boxes in sans are projects, the rest are skills. Click one: the map runs a breadth-first search from it, traces what it reaches in gold and dims the rest.'),
      el('p', { class: 'small muted' }, 'Try Python, then ESP32.'));
  }

  function paint(dist, pathEdges = null) {
    for (const [id, grp] of nodeEls) {
      grp.classList.remove('hop0', 'hop1', 'hop2', 'hop3', 'dim', 'on-path');
      if (dist.has(id)) grp.classList.add('hop' + Math.min(dist.get(id), 3));
      else grp.classList.add('dim');
      if (pathEdges && dist.has(id)) grp.classList.add('on-path');
    }
    const g = graphs[current];
    for (const { e, line } of edgeEls) {
      line.classList.remove('hot', 'near', 'path', 'dim');
      const onPath = pathEdges && pathEdges.includes(e);
      const da = dist.get(e.from), db = dist.get(e.to);
      const hot = da !== undefined && db !== undefined && (g.directed ? db === da + 1 : Math.abs(da - db) === 1);
      if (onPath) line.classList.add('path');
      else if (hot && !pathEdges) line.classList.add('hot', ...(Math.min(da, db) === 0 ? ['near'] : []));
      else line.classList.add('dim');
      if (g.directed) line.setAttribute('marker-end', onPath ? 'url(#arrow-path)' : hot && !pathEdges ? 'url(#arrow-hot)' : 'url(#arrow)');
    }
  }

  function select(id) {
    const g = graphs[current];
    const byId = new Map(g.nodes.map((n) => [n.id, n]));
    const n = byId.get(id);
    const dist = bfs(g, id);
    paint(dist);

    const byHop = new Map();
    for (const [nid, d] of dist) if (d > 0) { if (!byHop.has(d)) byHop.set(d, []); byHop.get(d).push(byId.get(nid)); }
    const reach = dist.size - 1;

    if (current === 'skills') {
      const hop1 = (byHop.get(1) || []).map((x) => x.label);
      const hop2 = (byHop.get(2) || []).map((x) => x.label);
      side.replaceChildren(
        el('h3', {}, n.label),
        el('p', { class: 'mono small' }, `${n.kind} · blast radius ${reach} of ${g.nodes.length - 1} nodes`),
        el('h4', {}, n.kind === 'skill' ? 'Used in (1 hop)' : 'Built with (1 hop)'),
        el('p', {}, hop1.join(' · ') || 'nothing'),
        el('h4', {}, n.kind === 'skill' ? 'Related skills (2 hops)' : 'Related projects (2 hops)'),
        el('p', {}, hop2.join(' · ') || 'nothing'),
        ...(n.href ? [el('a', { href: n.href }, 'Read the case file')] : []));
      return;
    }

    const parts = [el('h3', {}, n.label)];
    if (n.kind === 'asset') {
      const [bname] = band(n.risk);
      parts.push(el('p', { class: 'mono small' }, `${n.crit} · ${n.exp} · asset risk `, el('strong', {}, `${n.risk.toFixed(1)} (${bname})`)));
      parts.push(el('table', { class: 'findtab' },
        el('thead', {}, el('tr', {}, el('th', {}, 'CVSS'), el('th', {}, 'EPSS'), el('th', {}, 'KEV'), el('th', {}, 'score'))),
        el('tbody', {}, n.findings.map(([c, e, k], i) => el('tr', {}, el('td', {}, c.toFixed(1)), el('td', {}, e.toFixed(2)), el('td', {}, k ? 'yes' : 'no'), el('td', {}, n.scores[i].toFixed(1)))))));
    } else {
      parts.push(el('p', { class: 'small' }, 'The attacker starts on the internet. Click any asset to treat it as compromised instead.'));
    }
    parts.push(el('h4', {}, `Blast radius · ${reach} assets`));
    parts.push(el('p', { class: 'small' }, [...byHop.entries()].map(([d, arr]) => `${d} hop${d > 1 ? 's' : ''}: ${arr.map((x) => x.label).join(', ')}`).join(' · ') || 'Nothing reachable.'));

    const chains = attackChains(g, id);
    parts.push(el('h4', {}, 'Top attack chains to critical assets'));
    if (!chains.length) parts.push(el('p', { class: 'small muted' }, 'No path to a critical asset from here.'));
    const list = el('ol', { class: 'chain' });
    chains.forEach((c) => {
      const steps = c.edges.map((e, i) => {
        const last = i === c.edges.length - 1;
        const stage = REL_STAGE[e.rel];
        return `${byId.get(e.from).label} → ${byId.get(e.to).label}  ${e.rel} · ${stage} ${STAGE_TECH[stage]}${last ? ' · Impact T1485' : ''}`;
      });
      const btn = el('button', { type: 'button', class: 'chain-item', 'aria-pressed': 'false' },
        el('span', { class: 'score' }, (c.score * 100).toFixed(0)),
        `${c.edges.length} hop${c.edges.length > 1 ? 's' : ''} → ${byId.get(c.path.at(-1)).label}`,
        ...steps.map((s) => [el('br'), '  ' + s]));
      btn.addEventListener('click', () => {
        const on = btn.getAttribute('aria-pressed') !== 'true';
        $$('.chain-item', side).forEach((b) => b.setAttribute('aria-pressed', 'false'));
        btn.setAttribute('aria-pressed', String(on));
        if (on) paint(new Map(c.path.map((p, i) => [p, i])), c.edges);
        else paint(dist);
      });
      list.append(el('li', {}, btn));
    });
    parts.push(list);
    parts.push(el('p', { class: 'small muted' }, 'Illustrative network. Risk scores use the real Aegis formula. Chain score is the mean hop exploitability.'));
    side.replaceChildren(...parts);
  }

  $$('.seg [data-graph]').forEach((b) => b.addEventListener('click', () => setGraph(b.dataset.graph)));
  function setGraph(name) {
    current = name;
    $$('.seg [data-graph]').forEach((x) => x.setAttribute('aria-checked', String(x.dataset.graph === name)));
    render();
  }
  document.addEventListener('click', (e) => {
    const a = e.target.closest('[data-map]');
    if (a) setGraph(a.dataset.map);
  });

  render();
}

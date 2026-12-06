// Lab 04: Aegis V2 contextual risk score.
// Same formula as backend/app/services/risk_engine.py.
import { $, $$, sv, el } from './util.js';

export const CRIT_MULT = { critical: 2.0, high: 1.5, medium: 1.0, low: 0.7 };
export const EXP_MULT = { external: 1.5, internal: 1.0, segmented: 0.7, isolated: 0.3 };
const MAX_RAW = 1.0 * 3.0 * 1.5 * 2.0 * 1.5; // 13.5

export function findingScore({ cvss, epss, kev, crit, exp }) {
  const base = (cvss || 0) / 10;
  if (base <= 0) return 0;
  const e = Math.max(0, Math.min(1, epss || 0));
  const raw = base * (1 + e * 2) * (kev ? 1.5 : 1) * (CRIT_MULT[crit] ?? 1) * (EXP_MULT[exp] ?? 1);
  return Math.round(Math.min((raw / MAX_RAW) * 100, 100) * 100) / 100;
}

export function assetScore(scores) {
  if (!scores.length) return 0;
  const s = [...scores].sort((a, b) => b - a);
  const top5 = s.slice(0, 5);
  const mean5 = top5.reduce((a, b) => a + b, 0) / top5.length;
  const breadth = Math.min((s.length / 20) * 100, 100);
  return Math.round(Math.min(0.6 * s[0] + 0.3 * mean5 + 0.1 * breadth, 100) * 100) / 100;
}

export const band = (s) => (s >= 70 ? ['critical', '--crit'] : s >= 45 ? ['high', '--high'] : s >= 20 ? ['medium', '--med'] : ['low', '--info']);

// EPSS values are approximate and change daily; they’re here to show the formula.
const PRESETS = {
  log4shell: { cvss: 10, epss: 0.94, kev: true, crit: 'high', exp: 'external' },
  lab: { cvss: 10, epss: 0.94, kev: true, crit: 'low', exp: 'isolated' },
  dc: { cvss: 6.5, epss: 0.08, kev: false, crit: 'critical', exp: 'internal' },
};

// The plain-language quiz maps onto the exact inputs.
const QUIZ = {
  sev: { minor: { cvss: 4.0 }, serious: { cvss: 7.5 }, critical: { cvss: 9.8 } },
  threat: { none: { epss: 0.02, kev: false }, some: { epss: 0.3, kev: false }, active: { epss: 0.9, kev: true } },
  exp: { isolated: { exp: 'isolated' }, internal: { exp: 'internal' }, external: { exp: 'external' } },
  crit: { low: { crit: 'low' }, high: { crit: 'high' }, critical: { crit: 'critical' } },
};
const ADVICE = [
  [70, 'Drop everything and fix it today.', 'bad'],
  [45, 'Fix it this week.', 'warn'],
  [20, 'Schedule a fix, no rush.', 'neutral'],
  [0, 'Low priority. Note it and move on.', 'good'],
];

export function initRisk() {
  const form = $('#rk-form');
  if (!form) return;
  const gauge = $('#rk-gauge');
  const factors = $('#rk-factors');
  const verdict = $('#rk-verdict');

  // calibrated 0-100 scale with a needle
  const SW = 400, X0 = 8, X1 = SW - 8, BASE = 22;
  const sx = (v) => X0 + (v / 100) * (X1 - X0);
  const ticks = [];
  for (let v = 0; v <= 100; v += 2) {
    const major = v % 10 === 0;
    ticks.push(sv('line', { x1: sx(v), x2: sx(v), y1: BASE, y2: BASE - (major ? 10 : v % 5 === 0 ? 6 : 3), class: major ? 'tick major' : 'tick' }));
    if (major) ticks.push(sv('text', { x: sx(v), y: BASE + 14, 'text-anchor': 'middle', class: 'tick-label' }, String(v)));
  }
  const needle = sv('line', { x1: 0, x2: 0, y1: BASE - 18, y2: BASE + 3, class: 'needle' });
  const num = el('span', { class: 'scale-num' }, '0');
  const label = el('span', { class: 'scale-band' });
  gauge.className = 'scale';
  gauge.append(
    el('div', { class: 'scale-read' }, num, label),
    sv('svg', { viewBox: `0 0 ${SW} 44`, 'aria-hidden': 'true' },
      sv('line', { x1: X0, x2: X1, y1: BASE + 0.5, y2: BASE + 0.5, class: 'base' }), ...ticks, needle));

  const read = () => ({
    cvss: Number(form.cvss.value),
    epss: Number(form.epss.value),
    kev: form.kev.checked,
    crit: form.crit.value,
    exp: form.exp.value,
  });

  function update() {
    const p = read();
    $('#rk-cvss-o').textContent = p.cvss.toFixed(1);
    $('#rk-epss-o').textContent = p.epss.toFixed(2);
    const score = findingScore(p);
    const [name] = band(score);
    needle.style.transform = `translateX(${sx(score)}px)`;
    num.textContent = score.toFixed(1);
    label.className = 'scale-band b-' + name;
    label.textContent = `${name} risk · out of 100`;
    const [, advice, tone] = ADVICE.find(([min]) => score >= min);
    verdict.dataset.tone = tone;
    verdict.textContent = advice + explain(p);
    syncQuiz(p);

    const rows = [
      ['CVSS', p.cvss / 10, 1],
      ['EPSS', 1 + 2 * p.epss, 3],
      ['KEV', p.kev ? 1.5 : 1, 1.5],
      ['Asset', CRIT_MULT[p.crit], 2],
      ['Exposure', EXP_MULT[p.exp], 1.5],
    ];
    factors.replaceChildren(...rows.map(([n, v, max]) => {
      const fill = el('i');
      fill.style.width = `${(v / max) * 100}%`;
      return el('li', {}, el('span', { class: 'seg-bar' }, fill), el('span', { class: 'seg-name' }, n), el('span', { class: 'seg-val' }, `×${v.toFixed(2)}`));
    }));
  }

  function explain(p) {
    const bits = [];
    if (p.exp === 'external') bits.push('anyone online can reach it');
    if (p.exp === 'isolated') bits.push('almost nobody can reach it');
    if (p.kev || p.epss >= 0.5) bits.push('attackers are already using it');
    if (p.crit === 'critical') bits.push('the machine matters a lot');
    if (p.crit === 'low') bits.push('the machine doesn’t matter much');
    if (!bits.length) return '';
    const list = bits.length > 1 ? bits.slice(0, -1).join(', ') + ' and ' + bits.at(-1) : bits[0];
    return ` Mainly because ${list}.`;
  }

  // Highlight the quiz answers that match the current exact inputs.
  function syncQuiz(p) {
    for (const group of $$('[data-q]')) {
      const opts = QUIZ[group.dataset.q];
      for (const b of $$('button', group)) {
        const want = opts[b.dataset.v];
        const on = Object.entries(want).every(([k, v]) => (k === 'cvss' || k === 'epss' ? Math.abs(p[k] - v) < 1e-9 : p[k] === v));
        b.setAttribute('aria-checked', String(on));
      }
    }
  }

  $$('[data-q]').forEach((group) => group.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    for (const [k, v] of Object.entries(QUIZ[group.dataset.q][b.dataset.v])) {
      if (k === 'kev') form.kev.checked = v; else form[k].value = v;
    }
    $$('[data-risk]').forEach((x) => x.setAttribute('aria-pressed', 'false'));
    update();
  }));

  form.addEventListener('input', update);
  form.addEventListener('change', update);
  form.addEventListener('submit', (e) => e.preventDefault());
  $$('[data-risk]').forEach((b) => b.addEventListener('click', () => {
    const p = PRESETS[b.dataset.risk];
    form.cvss.value = p.cvss;
    form.epss.value = p.epss;
    form.kev.checked = p.kev;
    form.crit.value = p.crit;
    form.exp.value = p.exp;
    $$('[data-risk]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    update();
  }));
  update();
}

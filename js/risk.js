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

// EPSS values are approximate and change daily; they're here to show the formula.
const PRESETS = {
  log4shell: { cvss: 10, epss: 0.94, kev: true, crit: 'high', exp: 'external' },
  lab: { cvss: 10, epss: 0.94, kev: true, crit: 'low', exp: 'isolated' },
  dc: { cvss: 6.5, epss: 0.08, kev: false, crit: 'critical', exp: 'internal' },
};

export function initRisk() {
  const form = $('#rk-form');
  if (!form) return;
  const gauge = $('#rk-gauge');
  const factors = $('#rk-factors');

  // gauge: half circle
  const R = 60, CX = 75, CY = 78;
  const arc = `M ${CX - R} ${CY} A ${R} ${R} 0 0 1 ${CX + R} ${CY}`;
  const len = Math.PI * R;
  const val = sv('path', { d: arc, class: 'val', 'stroke-dasharray': len, 'stroke-dashoffset': len });
  const num = sv('text', { x: CX, y: CY - 8, 'text-anchor': 'middle', class: 'num' }, '0');
  const label = el('div', { class: 'gauge-label' });
  gauge.append(sv('svg', { viewBox: '0 0 150 90', 'aria-hidden': 'true' }, sv('path', { d: arc, class: 'track' }), val, num), label);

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
    const [name, color] = band(score);
    val.style.strokeDashoffset = String(len * (1 - score / 100));
    val.style.stroke = `var(${color})`;
    num.textContent = Math.round(score);
    label.replaceChildren(el('strong', {}, `${name} risk`), `${score.toFixed(2)} / 100`);

    const rows = [
      ['cvss / 10', p.cvss / 10, 1],
      ['epss boost', 1 + 2 * p.epss, 3],
      ['kev boost', p.kev ? 1.5 : 1, 1.5],
      ['criticality', CRIT_MULT[p.crit], 2],
      ['exposure', EXP_MULT[p.exp], 1.5],
    ];
    factors.replaceChildren(...rows.map(([n, v, max]) => {
      const bar = el('i');
      bar.style.width = `${(v / max) * 100}%`;
      return el('li', {}, el('span', {}, n), el('span', { class: 'bar' }, bar), el('span', {}, `×${v.toFixed(2)}`));
    }));
  }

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

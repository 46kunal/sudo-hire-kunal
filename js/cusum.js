// Lab 03: two-sided CUSUM drift detection, same update rule as
// vfm/slowloop.py (class Cusum). Residuals are simulated with a seeded RNG;
// pump wear adds a slow negative bias from t = 10 s.
import { $, $$, el, mulberry32, gauss, cssVar, reducedMotion } from './util.js';

const N = 300;      // samples
const HZ = 10;      // fast loop rate
const ONSET = 100;  // wear starts at 10 s

export class Cusum {
  constructor(k, h) { this.k = k; this.h = h; this.reset(); }
  reset() { this.sp = 0; this.sm = 0; this.alarm = 0; }
  update(z) {
    this.sp = Math.max(0, this.sp + z - this.k);
    this.sm = Math.max(0, this.sm - z - this.k);
    if (this.sp > this.h) this.alarm = +1;
    else if (this.sm > this.h) this.alarm = -1;
    return this.alarm;
  }
}

function simulate({ wear, k, h, seed }) {
  const rng = mulberry32(seed);
  const z = [], bias = [], sp = [], sm = [];
  const c = new Cusum(k, h);
  let alarmAt = -1, dir = 0;
  for (let t = 0; t < N; t++) {
    const b = t < ONSET ? 0 : -wear * 1.4 * Math.min(1, (t - ONSET) / 40);
    const zt = gauss(rng) + b;
    const a = c.update(zt);
    z.push(zt); bias.push(b); sp.push(c.sp); sm.push(c.sm);
    if (a !== 0 && alarmAt < 0) { alarmAt = t; dir = a; }
  }
  return { z, bias, sp, sm, alarmAt, dir };
}

export function initCusum() {
  const canvas = $('#cu-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const inputs = { wear: $('#cu-wear'), k: $('#cu-k'), h: $('#cu-h') };
  const outs = { wear: $('#cu-wear-o'), k: $('#cu-k-o'), h: $('#cu-h-o') };
  const stats = $('#cu-stats');
  const outcome = $('#cu-outcome');
  const steps = $$('#cu-pipe li');
  let seed = 12; // healthy run stays quiet; slight wear is caught late, bad wear fast
  let sim;
  let anim = null;

  const params = () => ({
    wear: Number(inputs.wear.value) / 100,
    k: Number(inputs.k.value),
    h: Number(inputs.h.value),
    seed,
  });

  function colors() {
    return {
      line: cssVar('--rule'), edge: cssVar('--edge'), muted: cssVar('--muted'), ink: cssVar('--ink'), ink2: cssVar('--ink-2'),
      gold: cssVar('--gold'), fail: cssVar('--fail'), pass: cssVar('--pass'),
    };
  }

  function draw(upto = N) {
    const dpr = window.devicePixelRatio || 1;
    const W = canvas.clientWidth, H = canvas.clientHeight;
    if (!W || !H) return;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const C = colors();
    const p = params();
    const padL = 38, padR = 12, gap = 26;
    const topH = (H - gap - 28) * 0.48, botH = (H - gap - 28) * 0.52;
    const top0 = 14, bot0 = top0 + topH + gap;
    const x = (t) => padL + (t / (N - 1)) * (W - padL - padR);
    const yTop = (v) => top0 + topH / 2 - (v / 4) * (topH / 2);
    const sMax = Math.max(p.h * 1.6, 4);
    const yBot = (v) => bot0 + botH - (Math.min(v, sMax) / sMax) * botH;

    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.lineWidth = 1;
    const right = W - padR;

    // axes: a baseline per plot and short ticks, no frames or grid
    ctx.strokeStyle = C.line;
    ctx.beginPath();
    ctx.moveTo(padL, top0 + topH + 0.5); ctx.lineTo(right, top0 + topH + 0.5);
    ctx.moveTo(padL, bot0 + botH + 0.5); ctx.lineTo(right, bot0 + botH + 0.5);
    ctx.moveTo(padL - 0.5, top0); ctx.lineTo(padL - 0.5, top0 + topH);
    ctx.moveTo(padL - 0.5, bot0); ctx.lineTo(padL - 0.5, bot0 + botH);
    for (let s = 0; s <= 30; s += 5) { const tx = Math.round(x(s * HZ)) + 0.5; ctx.moveTo(tx, bot0 + botH); ctx.lineTo(tx, bot0 + botH + 4); }
    for (const v of [4, 0, -4]) { const ty = Math.round(yTop(v)) + 0.5; ctx.moveTo(padL - 4, ty); ctx.lineTo(padL, ty); }
    ctx.stroke();
    ctx.fillStyle = C.muted;
    ctx.fillText('how far off the estimate is', padL + 6, top0 + 10);
    ctx.fillText('suspicion building up', padL + 6, bot0 + 10);
    ctx.fillText('+4', 8, yTop(4) + 4);
    ctx.fillText(' 0', 8, yTop(0) + 4);
    ctx.fillText('−4', 8, yTop(-4) + 4);
    ctx.fillText('alarm', 4, yBot(p.h) + 4);
    for (let s = 0; s <= 30; s += 5) ctx.fillText(`${s}s`, x(s * HZ) - 8, H - 6);

    // zero line, wear onset, threshold
    ctx.setLineDash([2, 4]);
    ctx.strokeStyle = C.line;
    ctx.beginPath(); ctx.moveTo(padL, yTop(0)); ctx.lineTo(right, yTop(0)); ctx.stroke();
    if (p.wear > 0) {
      ctx.strokeStyle = C.edge;
      ctx.beginPath(); ctx.moveTo(x(ONSET), top0); ctx.lineTo(x(ONSET), bot0 + botH); ctx.stroke();
      ctx.fillStyle = C.muted;
      ctx.fillText('wear begins', x(ONSET) + 4, top0 + topH - 6);
    }
    ctx.setLineDash([4, 4]);
    ctx.globalAlpha = 0.7;
    ctx.strokeStyle = C.gold;
    ctx.beginPath(); ctx.moveTo(padL, yBot(p.h)); ctx.lineTo(right, yBot(p.h)); ctx.stroke();
    ctx.globalAlpha = 1;
    ctx.setLineDash([]);

    // residual samples, then the signal trace
    ctx.fillStyle = C.muted;
    ctx.globalAlpha = 0.6;
    for (let t = 0; t < upto; t++) {
      const v = Math.max(-4, Math.min(4, sim.z[t]));
      ctx.fillRect(x(t) - 0.75, yTop(v) - 0.75, 1.5, 1.5);
    }
    ctx.globalAlpha = 1;
    const trace = (arr, y, color, width) => {
      ctx.strokeStyle = color; ctx.lineWidth = width; ctx.beginPath();
      for (let t = 0; t < upto; t++) (t ? ctx.lineTo : ctx.moveTo).call(ctx, x(t), y(arr[t]));
      ctx.stroke();
    };
    trace(sim.bias, yTop, C.ink, 1.5);
    trace(sim.sm, yBot, C.ink2, 1);
    trace(sim.sp, yBot, C.ink, 1.5);

    // alarm: one hairline and one dot
    if (sim.alarmAt >= 0 && sim.alarmAt < upto) {
      const ax = Math.round(x(sim.alarmAt)) + 0.5;
      ctx.strokeStyle = C.fail; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(ax, top0); ctx.lineTo(ax, bot0 + botH); ctx.stroke();
      ctx.fillStyle = C.fail;
      ctx.beginPath(); ctx.arc(ax, yBot(p.h), 3, 0, Math.PI * 2); ctx.fill();
      const label = `alarm at ${(sim.alarmAt / HZ).toFixed(1)} s`;
      const tw = ctx.measureText(label).width;
      ctx.fillText(label, Math.min(ax + 6, right - tw - 2), top0 + 22);
    }
  }

  function updateText() {
    const p = params();
    outs.wear.textContent = `${Math.round(p.wear * 100)}%`;
    outs.k.textContent = p.k.toFixed(2);
    outs.h.textContent = p.h.toFixed(1);

    const a = sim.alarmAt;
    const falseAlarm = a >= 0 && (a < ONSET || p.wear === 0);
    const rows = [];
    if (a < 0) {
      rows.push(['alarm', 'none', p.wear > 0.15 ? 'bad' : 'good']);
      rows.push(['status', p.wear > 0.15 ? 'missed drift: lower h or k' : 'monitoring, residuals within slack', p.wear > 0.15 ? 'bad' : '']);
    } else {
      rows.push(['alarm', `${sim.dir > 0 ? '+1 head reads high' : '−1 head reads low'}`, falseAlarm ? 'bad' : 'good']);
      rows.push(['fired at', `${(a / HZ).toFixed(1)} s`, '']);
      rows.push(falseAlarm
        ? ['verdict', 'false alarm: no real drift yet', 'bad']
        : ['delay', `${((a - ONSET) / HZ).toFixed(1)} s after wear began`, 'good']);
    }
    let tone, text;
    const secs = (n) => `${(n / HZ).toFixed(1)} seconds`;
    if (a < 0 && p.wear === 0) { tone = 'good'; text = 'Correct: the pump is fine and the alarm stayed quiet for all 30 seconds.'; }
    else if (a < 0) { tone = 'bad'; text = 'Missed. The wear was too small to stand out from normal noise in 30 seconds. Try "Badly worn", or make the alarm more sensitive in the technical details.'; }
    else if (falseAlarm) { tone = 'bad'; text = `False alarm after ${secs(a)}: nothing had changed yet. The software tests the new model before using it, so it would throw it away and keep the old one.`; }
    else { tone = 'good'; text = `Caught it ${secs(a - ONSET)} after the wear began. The software then retrains its model of the pump, checks the new model is better, and switches to it.`; }
    outcome.dataset.tone = tone;
    outcome.textContent = text;
    $$('[data-wear]').forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.wear) === Math.round(p.wear * 100))));

    stats.replaceChildren(...rows.flatMap(([k, v, cls]) => [el('dt', {}, k), el('dd', { class: cls }, v)]));

    steps.forEach((li) => li.classList.remove('on', 'reject'));
    if (a >= 0) {
      steps.slice(0, 3).forEach((li) => li.classList.add('on'));
      if (falseAlarm) {
        steps[3].classList.add('reject');
        steps[3].textContent = 'Candidate checks: no gain → rollback';
        steps[4].textContent = 'Old model kept';
      } else {
        steps[3].classList.add('on');
        steps[4].classList.add('on');
        steps[3].textContent = 'Candidate checks';
        steps[4].textContent = 'Model live';
      }
    } else {
      steps[3].textContent = 'Candidate checks';
      steps[4].textContent = 'Model live';
    }
  }

  function run() {
    if (anim) { cancelAnimationFrame(anim); anim = null; }
    sim = simulate(params());
    draw();
    updateText();
  }

  function play() {
    if (anim) cancelAnimationFrame(anim);
    if (reducedMotion()) { draw(); return; }
    const start = performance.now();
    const dur = 3200;
    const frame = (now) => {
      const upto = Math.min(N, Math.ceil(((now - start) / dur) * N));
      draw(upto);
      anim = upto < N ? requestAnimationFrame(frame) : null;
    };
    anim = requestAnimationFrame(frame);
  }

  Object.values(inputs).forEach((i) => i.addEventListener('input', run));
  $('#cu-seed').addEventListener('click', () => { seed = (seed * 7919 + 13) % 100000; run(); });
  $('#cu-play').addEventListener('click', play);
  $$('[data-wear]').forEach((b) => b.addEventListener('click', () => {
    inputs.wear.value = b.dataset.wear;
    run();
    play();
  }));

  // Canvas has no size while its tab is hidden; redraw when it appears.
  new ResizeObserver(() => { if (!anim) draw(); }).observe(canvas);
  run();
}

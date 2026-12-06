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
  const steps = $$('#cu-pipe li');
  let seed = 7;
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
      line: cssVar('--line'), muted: cssVar('--muted'), ink: cssVar('--ink-2'),
      gold: cssVar('--gold'), blue: cssVar('--escalate'), fail: cssVar('--fail'), pass: cssVar('--pass'),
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

    // frames
    ctx.strokeStyle = C.line;
    ctx.strokeRect(padL, top0, W - padL - padR, topH);
    ctx.strokeRect(padL, bot0, W - padL - padR, botH);
    ctx.fillStyle = C.muted;
    ctx.fillText('residual z', padL + 6, top0 + 12);
    ctx.fillText('CUSUM S+ / S−', padL + 6, bot0 + 12);
    ctx.fillText('+4', 8, yTop(4) + 4);
    ctx.fillText(' 0', 8, yTop(0) + 4);
    ctx.fillText('−4', 8, yTop(-4) + 4);
    ctx.fillText('h', 20, yBot(p.h) + 4);
    for (let s = 0; s <= 30; s += 5) ctx.fillText(`${s}s`, x(s * HZ) - 8, H - 6);

    // zero line + onset
    ctx.setLineDash([3, 4]);
    ctx.strokeStyle = C.line;
    ctx.beginPath(); ctx.moveTo(padL, yTop(0)); ctx.lineTo(W - padR, yTop(0)); ctx.stroke();
    if (p.wear > 0) {
      ctx.strokeStyle = C.muted;
      ctx.beginPath(); ctx.moveTo(x(ONSET), top0); ctx.lineTo(x(ONSET), bot0 + botH); ctx.stroke();
      ctx.fillStyle = C.muted;
      ctx.fillText('wear starts', x(ONSET) + 4, top0 + topH - 6);
    }
    // threshold
    ctx.strokeStyle = C.fail;
    ctx.beginPath(); ctx.moveTo(padL, yBot(p.h)); ctx.lineTo(W - padR, yBot(p.h)); ctx.stroke();
    ctx.setLineDash([]);

    // residual dots + bias line
    ctx.fillStyle = C.ink;
    for (let t = 0; t < upto; t++) {
      const v = Math.max(-4, Math.min(4, sim.z[t]));
      ctx.globalAlpha = 0.55;
      ctx.fillRect(x(t) - 1, yTop(v) - 1, 2, 2);
    }
    ctx.globalAlpha = 1;
    ctx.strokeStyle = C.gold;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    for (let t = 0; t < upto; t++) (t ? ctx.lineTo : ctx.moveTo).call(ctx, x(t), yTop(sim.bias[t]));
    ctx.stroke();

    // S+ and S−
    const line = (arr, color) => {
      ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.beginPath();
      for (let t = 0; t < upto; t++) (t ? ctx.lineTo : ctx.moveTo).call(ctx, x(t), yBot(arr[t]));
      ctx.stroke();
    };
    line(sim.sp, C.gold);
    line(sim.sm, C.blue);
    ctx.fillStyle = C.gold; ctx.fillText('S+', W - padR - 40, bot0 + 12);
    ctx.fillStyle = C.blue; ctx.fillText('S−', W - padR - 20, bot0 + 12);

    // alarm
    if (sim.alarmAt >= 0 && sim.alarmAt < upto) {
      const ax = x(sim.alarmAt);
      ctx.strokeStyle = C.fail; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(ax, top0); ctx.lineTo(ax, bot0 + botH); ctx.stroke();
      ctx.fillStyle = C.fail;
      const label = `ALARM ${sim.dir > 0 ? '+1' : '−1'} @ ${(sim.alarmAt / HZ).toFixed(1)}s`;
      const tw = ctx.measureText(label).width;
      ctx.fillText(label, Math.min(ax + 5, W - padR - tw - 2), top0 + 24);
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

  // Canvas has no size while its tab is hidden; redraw when it appears.
  new ResizeObserver(() => { if (!anim) draw(); }).observe(canvas);
  run();
}

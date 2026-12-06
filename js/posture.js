// Site security posture: header self-audit, XSS sandbox, build log.
import { $, $$, el, short } from './util.js';
import { verifyChain } from './hashchain.js';

// ------------------------------------------------------------ header audit
const CHECKS = [
  { h: 'content-security-policy', name: 'Content-Security-Policy', core: true,
    test: (v) => !!v && !/unsafe-inline|unsafe-eval/.test(directive(v, 'script-src') || directive(v, 'default-src') || '') },
  { h: 'strict-transport-security', name: 'Strict-Transport-Security', core: true, test: (v) => /max-age=\d{7,}/.test(v || '') },
  { h: 'x-content-type-options', name: 'X-Content-Type-Options', core: true, test: (v) => (v || '').toLowerCase() === 'nosniff' },
  { h: 'x-frame-options', name: 'X-Frame-Options / frame-ancestors', core: true,
    test: (v, all) => /deny|sameorigin/i.test(v || '') || /frame-ancestors/.test(all.get('content-security-policy') || '') },
  { h: 'referrer-policy', name: 'Referrer-Policy', core: true, test: (v) => !!v && !/unsafe-url/.test(v) },
  { h: 'permissions-policy', name: 'Permissions-Policy', core: true, test: (v) => !!v },
  { h: 'cross-origin-opener-policy', name: 'Cross-Origin-Opener-Policy', core: false, test: (v) => !!v },
  { h: 'cross-origin-resource-policy', name: 'Cross-Origin-Resource-Policy', core: false, test: (v) => !!v },
];

function directive(csp, name) {
  const part = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(name + ' '));
  return part || null;
}

async function auditHeaders() {
  const gradeEl = $('#hdr-grade');
  const list = $('#hdr-list');
  const note = $('#hdr-note');
  if (!gradeEl) return;
  let res;
  try {
    res = await fetch(location.pathname, { method: 'HEAD', cache: 'no-store' });
  } catch {
    gradeEl.textContent = '?';
    note.textContent = 'Could not fetch this page (are you opening it as a local file?).';
    return;
  }
  const all = res.headers;
  let core = 0;
  const strictCsp = CHECKS[0].test(all.get('content-security-policy'), all);
  list.replaceChildren(...CHECKS.map((c) => {
    const v = all.get(c.h);
    const ok = c.test(v, all);
    if (ok && c.core) core++;
    const shown = v ? short(v, 90) : c.h === 'x-frame-options' && ok ? '(via CSP frame-ancestors)' : '(missing)';
    return el('li', {},
      el('span', {}, el('span', { class: 'key' }, `${c.h}: `), el('span', { class: 'val' }, shown)),
      el('span', { class: 'st ' + (ok ? 'ok' : 'no') }, ok ? 'pass' : 'fail'));
  }));
  const nav = performance.getEntriesByType('navigation')[0];
  const proto = { h2: 'HTTP/2', h3: 'HTTP/3', 'http/1.1': 'HTTP/1.1' }[nav?.nextHopProtocol] || 'HTTP/1.1';
  const line = $('#hdr-line');
  if (line) line.textContent = `${proto} ${res.status} ${res.statusText || (res.ok ? 'OK' : '')}`.trim();
  const grade = core === 6 ? (strictCsp ? 'A+' : 'A') : ['F', 'F', 'E', 'D', 'C', 'B'][core];
  gradeEl.textContent = grade;
  gradeEl.className = 'grade ' + (grade.startsWith('A') ? 'g-a' : grade === 'B' || grade === 'C' ? 'g-b' : 'g-f');
  const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  const notes = [];
  if (location.protocol !== 'https:') notes.push('Served over plain HTTP, so browsers ignore HSTS here. On the live site it applies.');
  if (!all.get('content-security-policy') && meta) notes.push('No CSP header on this host, but the page still enforces its fallback <meta> CSP.');
  notes.push('Grading is my own approximation of securityheaders.com.');
  note.textContent = notes.join(' ');
}

// ------------------------------------------------------------ XSS sandbox
function initXss() {
  const input = $('#xss-in');
  const out = $('#xss-out');
  const log = $('#xss-log');
  if (!input) return;

  const empty = () => log.replaceChildren(el('li', { class: 'empty' }, 'No violations yet. Inject something.'));
  empty();

  // The header CSP and the fallback <meta> CSP both report the same block,
  // so collapse identical reports that arrive together.
  let lastKey = '', lastAt = 0;
  document.addEventListener('securitypolicyviolation', (e) => {
    const key = `${e.effectiveDirective}|${e.blockedURI}|${e.sample}`;
    const now = performance.now();
    if (key === lastKey && now - lastAt < 250) return;
    lastKey = key; lastAt = now;
    log.querySelector('.empty')?.remove();
    log.prepend(el('li', {},
      el('b', {}, `blocked · ${e.effectiveDirective || e.violatedDirective}`),
      el('span', {}, `blocked: ${e.blockedURI || 'inline'}${e.sample ? ` · sample: ${e.sample.slice(0, 60)}` : ''}`),
      el('span', {}, new Date().toLocaleTimeString())));
  });

  const inject = () => {
    // Deliberately unsafe: the payload goes in with innerHTML so the CSP
    // has something to stop. Meta and base tags are stripped so a payload
    // can't redirect your tab.
    const tpl = document.createElement('template');
    tpl.innerHTML = input.value;
    tpl.content.querySelectorAll('meta, base').forEach((n) => n.remove());
    out.replaceChildren(tpl.content);
    if (!out.childNodes.length) out.textContent = '(nothing rendered)';
  };
  $('#xss-go').addEventListener('click', inject);
  $('#xss-clear').addEventListener('click', empty);
  $$('[data-xss]').forEach((b) => b.addEventListener('click', () => { input.value = b.dataset.xss; inject(); }));
}

// ------------------------------------------------------------ build log
async function buildLog() {
  const status = $('#bl-status');
  const list = $('#bl-list');
  if (!list) return;
  let entries;
  try {
    const res = await fetch('build-log.json', { cache: 'no-store' });
    entries = await res.json();
  } catch {
    status.textContent = 'build log unavailable';
    return;
  }
  const res = await verifyChain(entries);
  const allOk = res.every((r) => r.status === 'ok');
  status.textContent = allOk
    ? `✓ ${entries.length} ${entries.length === 1 ? 'entry' : 'entries'} verified · head ${short(entries.at(-1).entry_hash, 12)}`
    : `✗ chain broken at entry #${res.findIndex((r) => r.status !== 'ok') + 1}`;
  status.className = 'mono small ' + (allOk ? 'gold' : '');
  list.replaceChildren(...entries.map((e, i) => {
    const ok = res[i].status === 'ok';
    return el('li', {},
      el('span', { class: ok ? 'ok' : 'no' }, ok ? '✓' : '✗'),
      el('time', { datetime: e.timestamp }, e.timestamp.slice(0, 16).replace('T', ' ')),
      el('span', { class: 'msg' }, e.details.message,
        el('span', { class: 'hash' }, `${e.event_type} · hash ${short(e.entry_hash, 20)}${e.details.site_digest ? ` · site ${short(e.details.site_digest, 16)}` : ''}`)));
  }).reverse());
}

export function initPosture() {
  auditHeaders();
  initXss();
  buildLog();
}

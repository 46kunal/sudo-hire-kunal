// Terminal mode. Optional: everything here is also on the page.
import { $, el, sleep, sha256hex, reducedMotion } from './util.js';
import { toggleRecruiter } from './main.js';

const PROJECTS = [
  ['mandatepay', 'MandatePay', 'AI shopping on PayPal: Ed25519-signed mandates + deterministic cart guard', '#case-mandatepay', 'https://github.com/46kunal/MandatePAY'],
  ['aegis', 'Aegis V2', 'Digital-twin security platform: nmap, NVD/EPSS/KEV, attack paths', '#case-aegis', 'https://github.com/46kunal/Aegis-V2'],
  ['policyguard', 'PolicyGuard', 'AWS compliance auditor: 19 rules, fail-closed fixes, hash-chained audit', '#case-policyguard', 'https://github.com/46kunal/cloud-compliance-guard'],
  ['vfm', 'Flow meter', 'Sensorless pump flow: Kalman fusion, CUSUM drift, self-calibration on ESP32', '#case-vfm', 'https://github.com/46kunal/vfm-pump'],
];

const LINKS = {
  github: 'https://github.com/46kunal',
  linkedin: 'https://www.linkedin.com/in/kunal-yawatkar-7465a9329/',
  email: 'mailto:kunal461yawatkar@gmail.com',
  cv: 'cv/Kunal_Yawatkar_CV.pdf',
};

const FILES = {
  'about.txt': [
    'Kunal Yawatkar. CS undergrad at VIT Pune (CGPA 8.5, graduating Jun 2028).',
    'Intern, AI & IoT engineering at SCOI Technologies since Oct 2026.',
    'I like problems where a mistake is expensive: payments, cloud config,',
    'networks, and hardware that has to keep telling the truth.',
  ],
  'patent.txt': [
    'IoT system for integrated health, safety and wellness monitoring in smart homes',
    'South Africa patent No. 2026/02024, granted 28 Oct 2026',
    'First-named of 7 inventors. Patentee: VIT Pune.',
  ],
  'skills.txt': [
    'languages   Python, C/C++, JavaScript, TypeScript',
    'web/backend React, Next.js, FastAPI, Flask, Node.js, PostgreSQL, Redis',
    'cloud       AWS, Docker, Linux, Git',
    'security    Nmap, penetration testing, cloud compliance, signing (Ed25519/JWS)',
    'ai/ml       YOLOv8, OpenCV, LLM APIs, MCP',
    'iot         ESP32, MQTT, Embedded C',
  ],
  'certs.txt': [
    'Google Cybersecurity Professional Certificate',
    'Cisco CCNA (2x)',
    'ISC2 Student Member',
    '2nd place, HackArena 2025 (30+ teams)',
  ],
  'contact.txt': [
    'email     kunal461yawatkar@gmail.com',
    'linkedin  linkedin.com/in/kunal-yawatkar-7465a9329',
    'github    github.com/46kunal',
  ],
  '.part2': ['CTF part 2 of 3 (hex): 6275745f'],
};

const HELP = [
  ['help', 'this list'],
  ['whoami', 'short intro'],
  ['ls [-a]', 'list files'],
  ['cat <file>', 'print a file'],
  ['projects', 'list featured projects'],
  ['open <name>', 'open a project, cv, github, linkedin or email'],
  ['verify cv', 'check my CV signature (Ed25519)'],
  ['sha256 <text>', 'hash some text'],
  ['nmap kunal', 'scan me'],
  ['recruiter', 'toggle recruiter mode'],
  ['sudo hire kunal', 'you know what this does'],
  ['clear · history · exit', ''],
];

export function initTerminal() {
  const wrap = $('#term');
  if (!wrap) return;
  const out = $('#term-out');
  const form = $('#term-form');
  const input = $('#term-input');
  const history = [];
  let hIdx = 0;
  let lastFocus = null;
  let busy = false;

  const print = (text = '', cls = '') => { out.append(el('div', { class: cls }, text)); out.scrollTop = out.scrollHeight; };
  const printNode = (node) => { out.append(el('div', {}, node)); out.scrollTop = out.scrollHeight; };

  function banner() {
    print('kunal@portfolio · type "help" to start, "exit" or Esc to leave', 'hi');
    print('Everything here is also on the page. This is just faster.', 'dim');
    print('');
  }

  function open() {
    lastFocus = document.activeElement;
    wrap.hidden = false;
    if (!out.childElementCount) banner();
    input.focus();
  }
  function close() {
    wrap.hidden = true;
    lastFocus?.focus?.();
  }
  function goTo(hash) {
    close();
    const t = document.querySelector(hash);
    if (t) t.scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth' });
  }

  const COMMANDS = {
    help() {
      for (const [c, d] of HELP) print(c.padEnd(24) + d);
    },
    whoami() { FILES['about.txt'].forEach((l) => print(l)); },
    ls(args) {
      const all = args.some((a) => a.startsWith('-') && a.includes('a'));
      const names = Object.keys(FILES).filter((f) => all || !f.startsWith('.'));
      print([...(all ? ['.', '..'] : []), 'projects/', 'cv.pdf', ...names].join('  '));
    },
    cat(args) {
      const f = (args[0] || '').replace(/^\.\//, '');
      if (!f) return print('cat: missing file operand', 'err');
      if (f === 'cv.pdf') return print('binary file. try "open cv" or "verify cv"', 'dim');
      if (f === 'projects' || f === 'projects/') return print('cat: projects: Is a directory', 'err');
      if (!FILES[f]) return print(`cat: ${f}: No such file or directory`, 'err');
      FILES[f].forEach((l) => print(l, f === '.part2' ? 'hi' : ''));
    },
    projects() {
      for (const [slug, name, one] of PROJECTS) print(`${slug.padEnd(13)}${name}: ${one}`);
      print('');
      print('open <name> to jump to one', 'dim');
    },
    open(args) {
      const t = (args[0] || '').toLowerCase();
      const p = PROJECTS.find((x) => x[0] === t);
      if (p) { print(`opening ${p[1]}…`, 'ok'); return setTimeout(() => goTo(p[3]), 250); }
      if (LINKS[t]) {
        print(`opening ${t}…`, 'ok');
        if (t === 'email') location.href = LINKS[t];
        else window.open(LINKS[t], '_blank', 'noopener,noreferrer');
        return;
      }
      print(`open: unknown target "${t}". try: ${PROJECTS.map((x) => x[0]).join(', ')}, cv, github, linkedin, email`, 'err');
    },
    cd() { print('cd: permission denied. This is the best directory anyway.', 'dim'); },
    pwd() { print('/home/kunal/portfolio'); },
    date() { print(new Date().toString()); },
    echo(args) { print(args.join(' ')); },
    history() { history.forEach((h, i) => print(`${String(i + 1).padStart(4)}  ${h}`)); },
    clear() { out.replaceChildren(); },
    exit() { close(); },
    recruiter() { const on = toggleRecruiter(); print(`recruiter mode ${on ? 'on' : 'off'}`, 'ok'); },
    async sha256(args, raw) {
      const text = raw.replace(/^\s*sha256\s?/, '');
      print(await sha256hex(text));
    },
    async verify(args) {
      if ((args[0] || 'cv') !== 'cv') return print('usage: verify cv', 'err');
      print('fetching cv/Kunal_Yawatkar_CV.pdf, .sig and signing-key.json…', 'dim');
      const { verifyCvFromServer } = await import('./verify-cv.js');
      const r = await verifyCvFromServer();
      if (r.ok) {
        print('✓ signature VALID (Ed25519)', 'ok');
        print(`sha256  ${r.sha256}`);
        print(`key     ${r.fingerprint}`);
      } else {
        print(`✗ ${r.error}`, 'err');
      }
    },
    async nmap(args) {
      const target = args.filter((a) => !a.startsWith('-'))[0] || 'kunal';
      if (!/^(kunal|localhost|127\.0\.0\.1|me)$/i.test(target)) {
        return print(`I only scan things I'm authorised to scan. Try: nmap kunal`, 'err');
      }
      print(`Starting Nmap 7.95 ( https://nmap.org ) against ${target}`);
      await sleep(reducedMotion() ? 0 : 450);
      print('PORT      STATE  SERVICE        VERSION');
      const rows = [
        ['22/tcp', 'python', 'Python 3, FastAPI, NumPy'],
        ['80/tcp', 'web', 'React, Next.js, TypeScript'],
        ['443/tcp', 'crypto', 'Ed25519, JWS, SHA-256 chains'],
        ['1883/tcp', 'mqtt', 'ESP32, MQTT, Embedded C'],
        ['5432/tcp', 'postgresql', 'PostgreSQL, Redis, Celery'],
        ['8080/tcp', 'aws', 'Lambda, EventBridge, KMS, S3'],
        ['31337/tcp', 'curiosity', 'unpatched, always on'],
      ];
      for (const [port, svc, ver] of rows) {
        await sleep(reducedMotion() ? 0 : 90);
        print(`${port.padEnd(10)}open   ${svc.padEnd(15)}${ver}`, port === '31337/tcp' ? 'hi' : '');
      }
      print('');
      print('Host is up. 1 recommended action: sudo hire kunal', 'ok');
    },
    async sudo(args) {
      const rest = args.join(' ').toLowerCase();
      if (rest !== 'hire kunal') {
        print(`visitor is not in the sudoers file. This incident will be reported.`, 'err');
        return;
      }
      const line = el('div', {}, '[sudo] password for recruiter: ');
      printNode(line);
      for (let i = 0; i < 8; i++) { await sleep(reducedMotion() ? 0 : 70); line.append('•'); }
      await sleep(reducedMotion() ? 0 : 250);
      print('just kidding, no password needed. Privileges escalated.', 'ok');
      print('opening contact channel → #contact', 'dim');
      await sleep(reducedMotion() ? 0 : 700);
      goTo('#contact');
      const c = $('#contact .contact');
      if (c) { c.classList.remove('flash'); void c.offsetWidth; c.classList.add('flash'); }
    },
    rm(args) {
      if (args.join(' ').includes('-rf')) print('rm: nice try. This is a static site and the CSP says no.', 'err');
      else print('rm: read-only file system', 'err');
    },
    flag() { print('A flag is hidden in 3 parts. Start with /robots.txt. Part 2 is in this terminal (hint: ls -a).', 'hi'); },
    whois() { COMMANDS.whoami(); },
    man() { print('No manual entry. Try "help".', 'dim'); },
    uname() { print('KunalOS 2026.12 x86_64 · curious'); },
    exitall() { close(); },
  };
  COMMANDS.ctf = COMMANDS.flag;
  COMMANDS.dir = COMMANDS.ls;

  const NAMES = Object.keys(COMMANDS).filter((c) => !['exitall', 'whois', 'dir'].includes(c));

  async function run(raw) {
    const line = raw.trim();
    printNode(el('span', { class: 'cmd' }, el('span', { class: 'ps' }, 'visitor@portfolio:~$ '), line));
    if (!line) return;
    history.push(line);
    hIdx = history.length;
    const [cmd, ...args] = line.split(/\s+/);
    const fn = COMMANDS[cmd.toLowerCase()];
    if (!fn) {
      const guess = NAMES.find((n) => n.startsWith(cmd.toLowerCase().slice(0, 2)));
      print(`${cmd}: command not found${guess ? `. Did you mean "${guess}"?` : ''}`, 'err');
      return;
    }
    busy = true;
    try { await fn(args, raw); } catch (err) { print(String(err), 'err'); }
    busy = false;
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (busy) return;
    const v = input.value;
    input.value = '';
    run(v);
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowUp') { e.preventDefault(); if (hIdx > 0) input.value = history[--hIdx]; }
    else if (e.key === 'ArrowDown') { e.preventDefault(); hIdx = Math.min(history.length, hIdx + 1); input.value = history[hIdx] || ''; }
    else if (e.key === 'Tab') {
      e.preventDefault();
      const parts = input.value.split(' ');
      const last = parts.at(-1);
      const pool = parts.length === 1 ? NAMES : [...Object.keys(FILES), ...PROJECTS.map((p) => p[0]), ...Object.keys(LINKS), 'cv', 'kunal'];
      const hits = [...new Set(pool.filter((n) => n.startsWith(last)))];
      if (hits.length === 1) { parts[parts.length - 1] = hits[0]; input.value = parts.join(' ') + ' '; }
      else if (hits.length > 1) print(hits.join('  '), 'dim');
    } else if (e.key === 'l' && e.ctrlKey) { e.preventDefault(); out.replaceChildren(); }
  });

  wrap.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') close();
    if (e.key === 'Tab' && document.activeElement !== input) { e.preventDefault(); input.focus(); }
  });
  wrap.addEventListener('click', (e) => { if (e.target === wrap) close(); });
  $('#term-close').addEventListener('click', close);
  out.addEventListener('click', () => input.focus());

  $('#open-term').addEventListener('click', open);
  document.addEventListener('click', (e) => {
    const t = e.target.closest('[data-action]');
    if (!t) return;
    if (t.dataset.action === 'open-term') { e.preventDefault(); open(); }
    if (t.dataset.action === 'sudo-hire') { e.preventDefault(); open(); run('sudo hire kunal'); }
  });

  document.addEventListener('keydown', (e) => {
    const typing = e.target.closest?.('input, textarea, select, [contenteditable="true"]');
    if (e.key === '`' && !typing && wrap.hidden) { e.preventDefault(); open(); }
  });
}

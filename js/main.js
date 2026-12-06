import { $, $$, store, reducedMotion } from './util.js';

document.documentElement.classList.add('js');

// ---------------------------------------------------------------- console
console.log(
  '%c kunal@sec:~$ %c hello, fellow source reader.',
  'color:#a3a9b8',
  'color:#eef0f5'
);
console.log('%cCTF part 3 of 3 (rot13): irevsl}', 'color:#d6a84e');
console.log('Got all three? Submit the flag at /vault/ and email me how you found it.');

// ---------------------------------------------------------------- tabs
// One accessible tab implementation for case files and the lab.
export function selectTab(tab) {
  const list = tab.closest('[role="tablist"]');
  if (!list) return;
  for (const t of $$('[role="tab"]', list)) {
    const on = t === tab;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    const panel = document.getElementById(t.getAttribute('aria-controls'));
    if (panel) panel.hidden = !on;
  }
  tab.dispatchEvent(new CustomEvent('tabshown', { bubbles: true }));
}

function initTabs() {
  for (const list of $$('[role="tablist"]')) {
    const tabs = $$('[role="tab"]', list);
    list.addEventListener('click', (e) => {
      const t = e.target.closest('[role="tab"]');
      if (t) selectTab(t);
    });
    list.addEventListener('keydown', (e) => {
      const i = tabs.indexOf(document.activeElement);
      if (i < 0) return;
      let j = null;
      if (e.key === 'ArrowRight') j = (i + 1) % tabs.length;
      if (e.key === 'ArrowLeft') j = (i - 1 + tabs.length) % tabs.length;
      if (e.key === 'Home') j = 0;
      if (e.key === 'End') j = tabs.length - 1;
      if (j === null) return;
      e.preventDefault();
      tabs[j].focus();
      selectTab(tabs[j]);
    });
  }
  // "Try the demo" links inside case files open the right lab tab.
  document.addEventListener('click', (e) => {
    const a = e.target.closest('[data-lab]');
    if (!a) return;
    const tab = document.getElementById(a.dataset.lab);
    if (tab) selectTab(tab);
  });
}

// ---------------------------------------------------------------- recruiter mode
function setRecruiter(on) {
  document.documentElement.classList.toggle('recruiter', on);
  $('#recruiter-toggle').setAttribute('aria-pressed', String(on));
  store.set('recruiter', on ? '1' : '0');
}
export function toggleRecruiter() {
  const on = !document.documentElement.classList.contains('recruiter');
  setRecruiter(on);
  if (on) $('#tldr').scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth' });
  return on;
}
function initRecruiter() {
  const params = new URLSearchParams(location.search);
  const want = params.has('recruiter') || store.get('recruiter') === '1';
  setRecruiter(want);
  $('#recruiter-toggle').addEventListener('click', toggleRecruiter);
}

// ---------------------------------------------------------------- nav
function initNav() {
  const links = $$('.nav a');
  const map = new Map(links.map((a) => [a.getAttribute('href').slice(1), a]));
  const io = new IntersectionObserver((entries) => {
    for (const en of entries) {
      if (!en.isIntersecting) continue;
      links.forEach((a) => a.classList.remove('active'));
      map.get(en.target.id)?.classList.add('active');
    }
  }, { rootMargin: '-45% 0px -50% 0px' });
  for (const id of map.keys()) {
    const s = document.getElementById(id);
    if (s) io.observe(s);
  }
}

// ---------------------------------------------------------------- boot
// Each feature loads on its own, so one failure can't take the page down.
const modules = [
  ['./hashchain.js', 'initHashChain'],
  ['./cartguard.js', 'initCartGuard'],
  ['./cusum.js', 'initCusum'],
  ['./risk.js', 'initRisk'],
  ['./graph.js', 'initGraph'],
  ['./posture.js', 'initPosture'],
  ['./verify-cv.js', 'initVerifyCv'],
  ['./terminal.js', 'initTerminal'],
];

function boot() {
  initTabs();
  initRecruiter();
  initNav();
  for (const [path, fn] of modules) {
    import(path)
      .then((m) => m[fn]())
      .catch((err) => console.error(`[${path}]`, err));
  }
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();

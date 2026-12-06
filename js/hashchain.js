// Lab 01: tamper-evident audit log, same format as PolicyGuard’s
// lambdas/audit_logger/hash_chain.py:
//   entry_hash = sha256(json.dumps(entry_without_hash, sort_keys=True) + previous_hash)
import { $, el, sha256hex, pyJsonDumps, short } from './util.js';

export const GENESIS = 'GENESIS';

export const computeHash = (body, prev) => sha256hex(pyJsonDumps(body) + prev);

// Mirrors verify_chain(), but reports a status per entry instead of one bool.
export async function verifyChain(entries) {
  let expected = GENESIS;
  let broken = false;
  const out = [];
  for (const e of entries) {
    const { entry_hash, ...body } = e;
    const computed = await computeHash(body, e.previous_hash);
    if (broken) out.push({ status: 'downstream', computed });
    else if (e.previous_hash !== expected) { out.push({ status: 'link', computed }); broken = true; }
    else if (computed !== entry_hash) { out.push({ status: 'tampered', computed }); broken = true; }
    else out.push({ status: 'ok', computed });
    expected = entry_hash;
  }
  return out;
}

const SEED = [
  ['scan.completed', { account: 'demo-prod', findings: 3, rules_evaluated: 19 }],
  ['finding.raised', { resource: 's3://invoices-archive', rule: 'S3_PUBLIC_ACCESS', severity: 'CRITICAL' }],
  ['remediation.dry_run', { action: 'put_public_access_block', applied: false, rule: 'S3_PUBLIC_ACCESS' }],
  ['remediation.applied', { allowlisted: true, resource: 'sg-0a12f3', rule: 'SG_OPEN_ADMIN_PORT' }],
  ['alert.sent', { channel: 'sns:policyguard-alerts', findings: 3 }],
];

async function buildSeed() {
  const entries = [];
  let prev = GENESIS;
  for (let i = 0; i < SEED.length; i++) {
    const [event_type, details] = SEED[i];
    const entry = {
      id: `0b7c${i}e2a-4f1d-4c3e-9a51-6d2e8f1a0c${String(i).padStart(2, '0')}`,
      timestamp: `2026-11-18T09:${String(12 + i * 3).padStart(2, '0')}:04+00:00`,
      event_type,
      details: { ...details },
      previous_hash: prev,
    };
    entry.entry_hash = await computeHash(entry, prev);
    prev = entry.entry_hash;
    entries.push(entry);
  }
  return entries;
}

// Plain-English version of each entry, with edited values marked.
function sentence(e, seed) {
  const d = e.details, o = seed.details;
  const v = (k, fmt = String) => (String(d[k]) === String(o[k]) ? fmt(d[k]) : el('mark', {}, fmt(d[k])));
  switch (e.event_type) {
    case 'scan.completed': return ['Checked the ', v('account'), ' cloud account: ', v('findings'), ' problems found'];
    case 'finding.raised': return ['Problem: ', v('resource'), ' is open to the public'];
    case 'remediation.dry_run': return ['Fix for the open storage prepared, ', v('applied', (x) => (String(x) === 'true' ? 'and applied' : 'not applied yet'))];
    case 'remediation.applied': return ['Firewall fixed on ', v('resource')];
    case 'alert.sent': return ['Security team alerted about ', v('findings'), ' problems'];
    default: return [e.event_type];
  }
}

const STORY_STATUS = {
  ok: ['seal matches', 'ok'],
  tampered: ['seal broken', 'bad'],
  link: ['seal broken', 'bad'],
  downstream: ['can’t be trusted', 'bad'],
};

const STATUS_LABEL = {
  ok: ['verified', 'pill-pass'],
  tampered: ['hash mismatch', 'pill-fail'],
  link: ['broken link', 'pill-fail'],
  downstream: ['untrusted', 'pill-fail'],
};

export async function initHashChain() {
  const list = $('#hc-chain');
  if (!list) return;
  const verdict = $('#hc-verdict');
  const anchorBox = $('#hc-anchor');
  const story = $('#hc-story');
  const outcome = $('#hc-outcome');
  const step1 = $('#hc-step1');
  const step2 = $('#hc-attack');
  let seed = [];

  let entries = await buildSeed();
  seed = structuredClone(entries);
  let anchorHead = entries.at(-1).entry_hash;
  let rewritten = false;
  let refs = [];
  let token = 0;

  function coerce(original, raw) {
    if (typeof original === 'number') { const n = Number(raw); return raw.trim() !== '' && Number.isInteger(n) ? n : raw; }
    if (typeof original === 'boolean') return raw === 'true' ? true : raw === 'false' ? false : raw;
    return raw;
  }

  function render() {
    list.replaceChildren();
    refs = entries.map((e, i) => {
      const pill = el('span', { class: 'pill' });
      const prevDd = el('dd');
      const hashDd = el('dd');
      const calcDd = el('dd');
      const originals = { ...e.details };
      const fields = Object.keys(e.details).sort().map((k) =>
        el('label', {}, k,
          el('input', {
            type: 'text',
            value: String(e.details[k]),
            spellcheck: 'false',
            'aria-label': `Entry ${i + 1} ${k}`,
            oninput: (ev) => { e.details[k] = coerce(originals[k], ev.target.value); rewritten = false; refresh(); },
          }))
      );
      const li = el('li', { class: 'hc-block' },
        el('div', { class: 'hc-top mono' },
          el('span', { class: 'muted' }, `#${i + 1}`),
          el('span', { class: 'hc-type' }, e.event_type),
          el('span', { class: 'muted' }, e.timestamp.slice(11, 19) + 'Z'),
          pill),
        el('div', { class: 'hc-fields' }, fields),
        el('dl', { class: 'hc-hashes' },
          el('dt', {}, 'previous_hash'), prevDd,
          el('dt', {}, 'entry_hash'), hashDd,
          el('dt', {}, 'recomputed'), calcDd));
      list.append(li);
      return { li, pill, prevDd, hashDd, calcDd };
    });
  }

  async function refresh() {
    const my = ++token;
    const res = await verifyChain(entries);
    if (my !== token) return;
    let firstBad = -1;
    res.forEach((r, i) => {
      const ref = refs[i];
      const e = entries[i];
      ref.li.dataset.status = r.status;
      const [label, cls] = STATUS_LABEL[r.status];
      ref.pill.className = 'pill ' + cls;
      ref.pill.textContent = label;
      ref.prevDd.textContent = e.previous_hash === GENESIS ? GENESIS : short(e.previous_hash, 24);
      ref.hashDd.textContent = short(e.entry_hash, 24);
      ref.calcDd.textContent = short(r.computed, 24);
      ref.calcDd.className = r.computed === e.entry_hash ? '' : 'bad';
      if (firstBad < 0 && r.status !== 'ok') firstBad = i;
    });

    const head = entries.at(-1).entry_hash;
    const anchorOk = head === anchorHead;
    anchorBox.classList.toggle('mismatch', !anchorOk);
    anchorBox.replaceChildren(
      el('p', { class: 'anchor-title' }, 'Head receipt ', el('span', {}, '· KMS-signed, Object Lock')),
      el('dl', {},
        el('dt', {}, 'Pinned'), el('dd', {}, short(anchorHead, 40)),
        el('dt', {}, 'Computed'), el('dd', { class: 'computed' }, short(head, 40))));
    list.classList.toggle('rewritten', firstBad < 0 && !anchorOk);

    verdict.className = 'hc-verdict';
    if (firstBad >= 0) {
      verdict.classList.add('bad');
      verdict.replaceChildren(el('strong', {}, 'Tampering detected'),
        `Entry #${firstBad + 1} no longer matches its hash, so every later entry is untrusted too. An attacker would now recompute the hashes. Try the red button.`);
    } else if (!anchorOk) {
      verdict.classList.add('bad');
      verdict.replaceChildren(el('strong', {}, 'Rewrite detected'),
        'Every hash checks out, but the head no longer matches the receipt signed by KMS and stored in Object-Locked S3. The attacker can recompute hashes but can\'t change the anchor. That\'s why PolicyGuard anchors.');
    } else {
      verdict.classList.add('ok');
      verdict.replaceChildren(el('strong', {}, 'Chain intact'),
        rewritten ? 'You recomputed an unmodified chain, so nothing changed.' : 'All 5 entries verify and the head matches the anchored receipt. Now edit any field.');
    }

    // plain view
    story.replaceChildren(...entries.map((e, i) => {
      const [label, tone] = STORY_STATUS[res[i].status];
      return el('li', { class: 'story-line ' + tone },
        el('span', { class: 'story-text' }, ...sentence(e, seed[i])),
        el('span', { class: 'seal mono' }, `seal ${e.entry_hash.slice(0, 6)}`, el('b', {}, label)));
    }));
    const changed = entries.some((e, i) => JSON.stringify(e.details) !== JSON.stringify(seed[i].details));
    let tone, text;
    if (firstBad >= 0) {
      tone = 'bad';
      text = `Caught. Line ${firstBad + 1} no longer matches its seal, and because every seal includes the one above it, all the lines after it can’t be trusted either. Now try step 2.`;
    } else if (!anchorOk) {
      tone = 'bad';
      text = 'Still caught. Every seal looks right now, but a copy of the last seal was locked away when the diary was written, somewhere you can’t edit. It no longer matches. That locked copy is why this works.';
    } else if (rewritten && !changed) {
      tone = 'neutral';
      text = 'You re-sealed a diary you hadn’t changed, so the seals came out exactly the same. Try step 1 first.';
    } else {
      tone = 'neutral';
      text = 'Every seal matches. Start with step 1, or edit any value in the technical details below.';
    }
    outcome.dataset.tone = tone;
    outcome.textContent = text;
    step1.disabled = changed;
    step2.disabled = !(changed || firstBad >= 0) || (firstBad < 0 && !anchorOk);
  }

  $('#hc-attack').addEventListener('click', async () => {
    let prev = GENESIS;
    for (const e of entries) {
      e.previous_hash = prev;
      const { entry_hash, ...body } = e;
      e.entry_hash = await computeHash(body, prev);
      prev = e.entry_hash;
    }
    rewritten = true;
    refresh();
  });

  step1.addEventListener('click', () => {
    entries[0].details.findings = 0;
    rewritten = false;
    render();
    refresh();
  });

  $('#hc-reset').addEventListener('click', async () => {
    entries = await buildSeed();
    seed = structuredClone(entries);
    anchorHead = entries.at(-1).entry_hash;
    rewritten = false;
    render();
    refresh();
  });

  render();
  refresh();
}

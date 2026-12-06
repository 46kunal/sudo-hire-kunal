// Verifies the CV's detached Ed25519 signature in the browser.
// Files are produced by tools/sign-cv.mjs.
import { $, el, sha256hex, b64urlDecode, groupHex } from './util.js';

const PDF = 'cv/Kunal_Yawatkar_CV.pdf';
const SIG = 'cv/Kunal_Yawatkar_CV.pdf.sig';
const KEY = 'cv/signing-key.json';

let keyInfo;
async function loadKey() {
  if (keyInfo) return keyInfo;
  const res = await fetch(KEY, { cache: 'no-store' });
  if (!res.ok) throw new Error('signing key not published yet');
  const info = await res.json();
  const key = await crypto.subtle.importKey('jwk', { kty: info.kty, crv: info.crv, x: info.x }, { name: 'Ed25519' }, false, ['verify']);
  keyInfo = { info, key, fingerprint: groupHex(info.fingerprint) };
  return keyInfo;
}

async function fetchBytes(url) {
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

export async function verifyBytes(bytes) {
  try {
    const { key, fingerprint, info } = await loadKey();
    const sig = await fetchBytes(SIG);
    const ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, bytes);
    return { ok, error: ok ? null : 'signature INVALID: this file is not the one I signed', sha256: await sha256hex(bytes), fingerprint, signedAt: info.signed_at };
  } catch (err) {
    const msg = /Ed25519|algorithm|NotSupported/i.test(String(err))
      ? 'your browser has no Ed25519 in WebCrypto. Use the OpenSSL steps below.'
      : String(err.message || err);
    return { ok: false, error: msg };
  }
}

export async function verifyCvFromServer(flip = false) {
  try {
    const bytes = await fetchBytes(PDF);
    let flipped = null;
    if (flip) {
      const at = Math.floor(bytes.length / 2);
      const before = bytes[at];
      bytes[at] ^= 0x01;
      flipped = { at, before, after: bytes[at] };
    }
    return { ...(await verifyBytes(bytes)), size: bytes.length, flipped };
  } catch (err) {
    return { ok: false, error: String(err.message || err) };
  }
}

function show(out, r, label) {
  const box = el('div', { class: 'res ' + (r.ok ? 'ok' : 'bad') },
    el('b', {}, r.ok ? 'Signature valid' : 'Verification failed'),
    label,
    el('dl', {},
      r.sha256 ? [el('dt', {}, 'sha256'), el('dd', {}, r.sha256)] : null,
      r.fingerprint ? [el('dt', {}, 'key'), el('dd', {}, r.fingerprint)] : null,
      r.signedAt ? [el('dt', {}, 'signed'), el('dd', {}, r.signedAt)] : null,
      r.error ? [el('dt', {}, 'reason'), el('dd', {}, r.error)] : null));
  out.replaceChildren(box);
}

// The hero receipt: runs once on load, then on demand.
const hex2 = (n) => n.toString(16).padStart(2, '0');

function flippedByte({ at, before, after }) {
  // Show the byte before and after, with only the changed hex digit marked.
  const b = hex2(before), a = hex2(after);
  const digits = [...a].map((c, i) => (c === b[i] ? c : el('span', { class: 'bit' }, c)));
  return [`byte ${at.toLocaleString('en')} · 0x${b} → 0x`, ...digits];
}

async function runReceipt(flip) {
  const status = $('#rc-status');
  if (!status) return;
  const sha = $('#rc-sha');
  const flipRow = $('#rc-flip-row');
  $('#cv-flip')?.setAttribute('aria-pressed', String(flip));
  status.className = 'mono rc-status';
  status.textContent = 'verifying';
  const t0 = performance.now();
  const r = await verifyCvFromServer(flip);
  const ms = Math.max(1, Math.round(performance.now() - t0));
  $('#rc-time').textContent = `${ms} ms`;
  if (r.size) $('#rc-size').textContent = `· ${r.size.toLocaleString('en')} B`;
  if (r.sha256) sha.textContent = r.sha256;
  sha.classList.toggle('changed', !!r.flipped);
  flipRow.hidden = !r.flipped;
  if (r.flipped) $('#rc-flip').replaceChildren(...flippedByte(r.flipped));
  if (r.ok) {
    status.classList.add('ok');
    status.textContent = `Valid · signed ${r.signedAt}`;
  } else if (r.flipped && r.sha256) {
    status.classList.add('bad');
    status.replaceChildren(el('s', {}, 'Valid'), 'Signature mismatch');
  } else {
    status.classList.add('bad');
    status.textContent = `Could not verify: ${r.error}`;
  }
}

export async function initVerifyCv() {
  // Fill in fingerprints and the origin in the OpenSSL snippet.
  for (const code of document.querySelectorAll('pre code')) {
    if (code.textContent.includes('{origin}')) code.textContent = code.textContent.replaceAll('{origin}', location.origin);
  }
  loadKey()
    .then(({ fingerprint }) => document.querySelectorAll('[data-fp]').forEach((n) => { n.textContent = fingerprint; }))
    .catch(() => document.querySelectorAll('[data-fp]').forEach((n) => { n.textContent = 'not published yet'; }));

  $('#cv-verify')?.addEventListener('click', () => runReceipt(false));
  $('#cv-flip')?.addEventListener('click', () => runReceipt(true));
  runReceipt(false);

  const out = $('#cv-out');
  if (!out) return;
  const drop = $('#cv-drop');
  const file = $('#cv-file');
  const check = async (f) => {
    if (!f) return;
    out.textContent = 'verifying…';
    const bytes = new Uint8Array(await f.arrayBuffer());
    show(out, await verifyBytes(bytes), `Your file: ${f.name} (${bytes.length.toLocaleString()} bytes). It never leaves your browser.`);
  };
  file.addEventListener('change', () => check(file.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); check(e.dataTransfer.files[0]); });
}

#!/usr/bin/env node
// Sign the CV with Ed25519 and publish the public key.
//
//   node tools/sign-cv.mjs path/to/cv.pdf
//
// The private key lives in .keys/cv-ed25519-private.pem (git-ignored,
// vercel-ignored). It is created on first run. Back it up somewhere safe:
// if you lose it you'll need a new key and a new fingerprint.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { copyFile, mkdir, readFile, writeFile, access } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const keyPath = path.join(root, '.keys', 'cv-ed25519-private.pem');
const outDir = path.join(root, 'cv');
const pdfOut = path.join(outDir, 'Kunal_Yawatkar_CV.pdf');

const src = process.argv[2];
if (!src) {
  console.error('usage: node tools/sign-cv.mjs path/to/cv.pdf');
  process.exit(1);
}

const exists = (p) => access(p).then(() => true, () => false);

let privateKey;
if (await exists(keyPath)) {
  privateKey = createPrivateKey(await readFile(keyPath));
  console.log('using existing key', path.relative(root, keyPath));
} else {
  await mkdir(path.dirname(keyPath), { recursive: true });
  ({ privateKey } = generateKeyPairSync('ed25519'));
  await writeFile(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  console.log('created new key', path.relative(root, keyPath), '(back this up, never commit it)');
}
const publicKey = createPublicKey(privateKey);

await mkdir(outDir, { recursive: true });
if (path.resolve(src) !== pdfOut) await copyFile(src, pdfOut);
const pdf = await readFile(pdfOut);
const sig = sign(null, pdf, privateKey);

const jwk = publicKey.export({ format: 'jwk' });
const rawPub = Buffer.from(jwk.x, 'base64url');
const fingerprint = createHash('sha256').update(rawPub).digest('hex');

await writeFile(pdfOut + '.sig', sig);
await writeFile(path.join(outDir, 'signing-key.pem'), publicKey.export({ type: 'spki', format: 'pem' }));
await writeFile(path.join(outDir, 'signing-key.json'), JSON.stringify({
  kty: jwk.kty,
  crv: jwk.crv,
  x: jwk.x,
  alg: 'EdDSA',
  fingerprint,
  file: 'Kunal_Yawatkar_CV.pdf',
  sha256: createHash('sha256').update(pdf).digest('hex'),
  signed_at: new Date().toISOString().slice(0, 10),
}, null, 2) + '\n');

console.log('signed  ', path.relative(root, pdfOut), `(${pdf.length} bytes)`);
console.log('key fp  ', fingerprint.match(/.{4}/g).join(' '));
console.log('publish this fingerprint on your GitHub profile README too.');

#!/usr/bin/env node
// Append an entry to build-log.json, PolicyGuard-style:
//   entry_hash = sha256(json.dumps(entry_without_hash, sort_keys=True) + previous_hash)
//
//   node tools/log-build.mjs "what changed"
//
// details.site_digest is a SHA-256 over every published file (path + hash),
// so anyone can check that the site they see matches a log entry.
import { createHash, randomUUID } from 'node:crypto';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const logPath = path.join(root, 'build-log.json');
const SKIP = new Set(['.git', '.keys', '.claude', 'node_modules', 'tools', 'build-log.json', 'README.md', '.gitignore', '.vercelignore', '.gitattributes']);

const message = process.argv.slice(2).join(' ').trim();
if (!message) {
  console.error('usage: node tools/log-build.mjs "what changed"');
  process.exit(1);
}

// Python json.dumps(sort_keys=True) with default separators and ensure_ascii.
function pyDumps(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return String(v);
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new Error('floats not supported');
    return String(v);
  }
  if (typeof v === 'string') return JSON.stringify(v).replace(/[\u007f-￿]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
  if (Array.isArray(v)) return '[' + v.map(pyDumps).join(', ') + ']';
  return '{' + Object.keys(v).sort().map((k) => pyDumps(k) + ': ' + pyDumps(v[k])).join(', ') + '}';
}
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

async function walk(dir) {
  const out = [];
  for (const d of await readdir(dir, { withFileTypes: true })) {
    if (SKIP.has(d.name)) continue;
    const p = path.join(dir, d.name);
    if (d.isDirectory()) out.push(...(await walk(p)));
    else out.push(p);
  }
  return out;
}

const files = (await walk(root)).sort();
const lines = [];
for (const f of files) {
  // Normalise line endings so Windows and Linux checkouts hash the same.
  const buf = await readFile(f);
  const text = /\.(html|css|js|mjs|json|txt|svg|md|pem)$/.test(f) ? Buffer.from(buf.toString('utf8').replace(/\r\n/g, '\n')) : buf;
  lines.push(`${path.relative(root, f).split(path.sep).join('/')} ${createHash('sha256').update(text).digest('hex')}`);
}
const siteDigest = sha256(lines.join('\n'));

let log = [];
try { log = JSON.parse(await readFile(logPath, 'utf8')); } catch { /* first entry */ }
const previous_hash = log.length ? log.at(-1).entry_hash : 'GENESIS';

const entry = {
  id: randomUUID(),
  timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00'),
  event_type: log.length ? 'site.updated' : 'site.created',
  details: { files: files.length, message, site_digest: siteDigest },
  previous_hash,
};
entry.entry_hash = sha256(pyDumps(entry) + previous_hash);
log.push(entry);
await writeFile(logPath, JSON.stringify(log, null, 2) + '\n');
console.log(`#${log.length} ${entry.event_type}: ${message}`);
console.log(`   site ${siteDigest.slice(0, 16)}…  hash ${entry.entry_hash.slice(0, 16)}…`);

#!/usr/bin/env node
// Local preview server that sends the same headers as vercel.json,
// so the header self-audit shows the real grade before you deploy.
//
//   node tools/serve.mjs        (PORT=8080 by default)
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const port = Number(process.env.PORT) || 8080;
const config = JSON.parse(await readFile(path.join(root, 'vercel.json'), 'utf8'));

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml', '.pdf': 'application/pdf', '.sig': 'application/octet-stream', '.pem': 'text/plain; charset=utf-8',
  '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
};

// Vercel "source" patterns used here are literal paths plus "(.*)".
const rules = (config.headers || []).map((r) => ({
  re: new RegExp('^' + r.source.split('(.*)').map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('(.*)') + '$'),
  headers: r.headers,
}));
const headersFor = (p) => Object.fromEntries(rules.filter((r) => r.re.test(p)).flatMap((r) => r.headers.map((h) => [h.key, h.value])));

const BLOCKED = /(^|\/)(\.keys|\.git|tools|node_modules|\.claude)(\/|$)/;

async function resolveFile(urlPath) {
  const clean = path.normalize(decodeURIComponent(urlPath)).replace(/^([/\\])+/, '');
  const full = path.join(root, clean);
  if (!full.startsWith(root) || BLOCKED.test(clean.split(path.sep).join('/'))) return null;
  for (const cand of [full, path.join(full, 'index.html'), full + '.html']) {
    try { if ((await stat(cand)).isFile()) return cand; } catch { /* next */ }
  }
  return null;
}

http.createServer(async (req, res) => {
  const urlPath = new URL(req.url, 'http://x').pathname;
  let file = await resolveFile(urlPath);
  let status = 200;
  if (!file) { file = path.join(root, '404.html'); status = 404; }
  const body = await readFile(file);
  const headers = {
    ...headersFor(urlPath),
    'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  };
  res.writeHead(status, headers);
  res.end(req.method === 'HEAD' ? undefined : body);
  console.log(status, req.method, urlPath);
}).listen(port, () => console.log(`serving ${root} on http://localhost:${port}`));

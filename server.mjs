// Tiny dependency-free static server (for Render, Railway or local use).
// The app itself is fully client-side; the server only serves files.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('.', import.meta.url));
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png' };
const allowed = /^\/(index\.html|app\.js|style\.css|src\/[a-z0-9_-]+\.js|vendor\/qrcode\.mjs)$/;

http.createServer(async (req, res) => {
  let path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (path === '/') path = '/index.html';
  if (path === '/healthz') { res.writeHead(200).end('ok'); return; }
  if (!allowed.test(path)) { res.writeHead(404).end('not found'); return; }
  try {
    const body = await readFile(join(root, normalize(path)));
    res.writeHead(200, { 'content-type': types[extname(path)] || 'application/octet-stream', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-cache' });
    res.end(body);
  } catch { res.writeHead(404).end('not found'); }
}).listen(process.env.PORT || 8080, () => console.log('ZecPass on http://localhost:' + (process.env.PORT || 8080)));

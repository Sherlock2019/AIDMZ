// Zero-dependency static server for the SPARTA AI Bastion DMZ simulator.
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = +process.env.SPARTA_PORT || 8960;
const HOST = process.env.SPARTA_HOST || '127.0.0.1';
const ROOT = path.join(__dirname, 'public');
const STORE = path.join(__dirname, 'data', 'security-store.json');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

http.createServer((req, res) => {
  const url = decodeURIComponent((req.url || '/').split('?')[0]);
  if (url === '/health') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"ok":true}'); }
  // What the DMZ learned (blocks, proposed rules / policy changes, SOC alerts) - saved to data/security-store.json.
  // Local demo only: no authentication on this endpoint; synthetic data only.
  if (url === '/api/security-store') {
    const json = (code, body) => { res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(body); };
    if (req.method === 'GET') return fs.readFile(STORE, 'utf8', (err, d) => json(200, err ? '{}' : d));
    if (req.method === 'POST') {
      let body = ''; let big = false;
      req.on('data', (c) => { body += c; if (body.length > 256 * 1024) { big = true; req.destroy(); } });
      req.on('end', () => {
        if (big) return json(413, '{"error":"too large"}');
        let d; try { d = JSON.parse(body); } catch (e) { return json(400, '{"error":"bad json"}'); }
        if (!d || typeof d !== 'object' || !['blocks', 'rules', 'policyRequests', 'socAlerts'].every((k) => Array.isArray(d[k]))) return json(400, '{"error":"bad shape"}');
        fs.mkdirSync(path.dirname(STORE), { recursive: true });
        const tmp = STORE + '.tmp';
        fs.writeFile(tmp, JSON.stringify(d, null, 1), (err) => { if (err) return json(500, '{"error":"write failed"}'); fs.rename(tmp, STORE, () => json(200, '{"ok":true}')); });
      });
      return;
    }
    return json(405, '{"error":"method"}');
  }
  const file = path.normalize(path.join(ROOT, url === '/' ? 'index.html' : url));
  if (!file.startsWith(ROOT + path.sep)) { res.writeHead(403); return res.end('forbidden'); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store, must-revalidate', 'x-content-type-options': 'nosniff' });
    res.end(data);
  });
}).listen(PORT, HOST, () => console.log(`SPARTA AI Bastion DMZ simulator → http://${HOST}:${PORT}`));

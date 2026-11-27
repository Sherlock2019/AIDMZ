// Zero-dependency static server for the SPARTA AI Bastion DMZ simulator.
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = +process.env.SPARTA_PORT || 8960;
const HOST = process.env.SPARTA_HOST || '127.0.0.1';
const ROOT = path.join(__dirname, 'public');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

http.createServer((req, res) => {
  const url = decodeURIComponent((req.url || '/').split('?')[0]);
  if (url === '/health') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"ok":true}'); }
  const file = path.normalize(path.join(ROOT, url === '/' ? 'index.html' : url));
  if (!file.startsWith(ROOT + path.sep)) { res.writeHead(403); return res.end('forbidden'); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store, must-revalidate', 'x-content-type-options': 'nosniff' });
    res.end(data);
  });
}).listen(PORT, HOST, () => console.log(`SPARTA AI Bastion DMZ simulator → http://${HOST}:${PORT}`));

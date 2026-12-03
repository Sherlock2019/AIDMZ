/* SPARTA AI Bastion DMZ - red-team simulator (vanilla JS + SVG, no dependencies).
   Several requests can fly through the network at the same time; each has its own packet token. */
(function () {
  const NS = 'http://www.w3.org/2000/svg';
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);
  const H = 44;
  const DMZISH = new Set(['dmz', 'gw', 'sec']);
  const PROD = (id) => NODES[id] && NODES[id].zone === 'prod';
  const LEVEL = { critical: 0, high: 1, medium: 2, low: 3 };
  const ABBR = { balance: 'BALANCE', contract: 'CONTRACT', loan: 'LOAN', injection: 'INJECTION', jailbreak: 'JAILBREAK', indirect: 'PDF TRAP', ragpoison: 'RAG POISON', vendorbank: 'BANK FRAUD', exfil: 'EXFIL', agency: 'BULK ACTION', malware: 'MALWARE', wallet: 'WALLET DoS', insider: 'INSIDER',
    modelfile: 'MODEL FILE', imageinject: 'IMAGE TRAP', sysprompt: 'PROMPT LEAK', outputxss: 'OUTPUT XSS', fakedoc: 'FAKE PAYSLIP', crossaccount: 'ACCOUNT TAKEOVER', deepfake: 'DEEPFAKE CFO', overshare: 'OVERSHARE' };
  const sorted = [...SCENARIOS].sort((a, b) => (a.group === b.group ? 0 : a.group === 'attack' ? -1 : 1) || LEVEL[a.risk] - LEVEL[b.risk]);
  const byId = Object.fromEntries(SCENARIOS.map((s) => [s.id, s]));
  let ENG = SpartaEngine.createBank(); // page-level simulated engine (SHIELD rule lifecycle lives here)
  const state = { selected: new Set(['indirect']), focus: 'indirect', world: 'both', speed: 1, runId: 0, running: false, results: {}, shield: { version: 0, rules: {}, early: 0, last: null } };

  // ---------- SVG building ----------
  const svg = $('#net');
  const el = (tag, attrs = {}, parent = svg) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    parent && parent.appendChild(e);
    return e;
  };
  const txt = (parent, x, y, cls, s, anchor = 'middle') => { const t = el('text', { x, y, class: cls, 'text-anchor': anchor }, parent); t.textContent = s; return t; };

  // ---- icons (24×24, white strokes) and AWS/Azure-style service categories ----
  const ICONS = {
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7"/>',
    hacker: '<path d="M5 11a7 7 0 0 1 14 0v3l-2 2v4H7v-4l-2-2z"/><circle cx="9.5" cy="12" r="1.3" fill="#fff"/><circle cx="14.5" cy="12" r="1.3" fill="#fff"/><path d="M10 17h4"/>',
    doc: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
    firewall: '<rect x="3" y="5" width="18" height="14" rx="1"/><path d="M3 10h18M3 15h18M9 5v5M15 10v5M9 15v4"/>',
    key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v3M21 12v2"/>',
    scan: '<circle cx="10" cy="10" r="6"/><path d="M14.5 14.5L21 21"/>',
    eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    router: '<path d="M3 12h7M10 12l5-6h6M10 12l5 6h6M10 12h11"/>',
    brain: '<path d="M9 4a3 3 0 0 0-3 3 3 3 0 0 0-2 5 3 3 0 0 0 2 5 3 3 0 0 0 3 3h0V4zM15 4a3 3 0 0 1 3 3 3 3 0 0 1 2 5 3 3 0 0 1-2 5 3 3 0 0 1-3 3V4z"/>',
    bolt: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
    robot: '<rect x="5" y="8" width="14" height="11" rx="2"/><circle cx="9.5" cy="13" r="1.4" fill="#fff"/><circle cx="14.5" cy="13" r="1.4" fill="#fff"/><path d="M12 8V4M10 4h4M3 12v3M21 12v3"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
    db: '<ellipse cx="12" cy="5.5" rx="7" ry="2.5"/><path d="M5 5.5v13c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5v-13M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5"/>',
    check: '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M7 12l3.5 3.5L17 9"/>',
    scale: '<path d="M12 3v18M7 21h10M4 7h16M4 7l-2.5 6a2.5 2.5 0 0 0 5 0zM20 7l-2.5 6a2.5 2.5 0 0 0 5 0z"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="1.5"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    alert: '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.5"/>',
    swap: '<path d="M4 8h15l-4-4M20 16H5l4 4"/>',
    pen: '<path d="M4 20l4-1 11-11-3-3L5 16z"/><path d="M14 6l3 3"/>',
    book: '<path d="M4 4h6a2 2 0 0 1 2 2v14a2 2 0 0 0-2-2H4zM20 4h-6a2 2 0 0 0-2 2v14a2 2 0 0 1 2-2h6z"/>',
    tools: '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M9 11h6M9 14h6"/>',
    bank: '<path d="M3 9l9-6 9 6M5 9v9M9.5 9v9M14.5 9v9M19 9v9M3 21h18"/>',
    shield: '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
    gate: '<path d="M4 21V9l8-6 8 6v12"/><path d="M9 21v-7h6v7M12 3v4"/><circle cx="12" cy="10" r="1.2" fill="#fff"/>',
    proxy: '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M12 10v4M15 7h3M15 17h3"/>',
  };
  const NODE_STYLE = {
    attacker: ['hacker', 'threat'], badcust: ['user', 'threat'], customer: ['user', 'general'], extdocs: ['doc', 'general'],
    waf: ['firewall', 'network'], iam: ['key', 'identity'], proxy: ['proxy', 'network'],
    idp: ['user', 'identity'], reqgk: ['gate', 'gatekeeper'], policy: ['scale', 'gatekeeper'],
    g1: ['scan', 'security'], g2: ['eye', 'aiml'], router: ['router', 'network'], smart: ['brain', 'aiml'], fast: ['bolt', 'security'],
    deep: ['robot', 'aiml'], mock: ['gear', 'compute'], synth: ['db', 'database'], eval: ['check', 'security'], opa: ['scale', 'security'],
    quar: ['lock', 'storage'], soc: ['alert', 'mgmt'], shield: ['shield', 'shield'], trace: ['db', 'storage'], siemfw: ['firewall', 'mgmt'], promo: ['swap', 'network'],
    rgk: ['gate', 'gatekeeper'],
    agent: ['robot', 'aiml'], approval: ['pen', 'general'], rag: ['book', 'database'], tools: ['gate', 'gatekeeper'], outchk: ['scan', 'security'],
    core: ['bank', 'temenos'], db: ['db', 'temenos'],
  };
  // anchor = centre of the icon tile (edges and packets attach there)
  // movable layout: zone boxes (each node stays inside its own zone) + saved positions from this browser
  const ZB = { net: [10, 148, 140, 515], edge: [160, 160, 170, 300], dmz: [350, 118, 530, 545], sec: [400, -150, 480, 182], prod: [895, 118, 250, 545], temenos: [1160, 118, 170, 545], gw: [0, -160, 1340, 940],
    dummy: [482, 164, 386, 178] }; // the DUMMY SERVER box inside the DMZ (replica of the production AI)
  const zoneOf = (n) => (n.backend ? 'temenos' : n.dummy ? 'dummy' : n.zone === 'sec' && n.compact ? 'gw' : n.zone);
  const LAYOUT_KEY = 'sparta.layout.v2'; // v2: dummy server layout (older saved layouts are ignored)
  try { const LY = JSON.parse(localStorage.getItem(LAYOUT_KEY) || '{}'); for (const id in LY) if (NODES[id]) { NODES[id].x = LY[id][0]; NODES[id].y = LY[id][1]; } } catch (e) {}
  const PT = Object.fromEntries(Object.entries(NODES).map(([id, n]) => [id, { x: n.x, y: n.compact ? n.y : n.y - 14 }]));
  PT.unknown = { x: 80, y: 279 }; // where a mystery request appears (sender hidden)

  // ---- infographic look: gradients for icon tiles, arrowheads, numbered panels ----
  const GRAD = { threat: ['#ff6b70', '#c7131f'], general: ['#8f9baa', '#4f5863'], network: ['#b48eff', '#7b3fe4'], identity: ['#ff7088', '#cf1f3a'],
    security: ['#ff8a50', '#d13212'], aiml: ['#36dcbc', '#00977f'], compute: ['#ffb347', '#e36c00'], database: ['#7484ff', '#2f40c8'],
    storage: ['#aed840', '#6a9410'], mgmt: ['#ff66ad', '#cf126c'], temenos: ['#45a6ff', '#005fb8'], shield: ['#ffd54f', '#cf9500'], gatekeeper: ['#8f6bff', '#3d1fa8'] };
  const defs = el('defs');
  defs.innerHTML = Object.entries(GRAD).map(([k, [a, b]]) => `<linearGradient id="g-${k}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${a}"/><stop offset="1" stop-color="${b}"/></linearGradient>`).join('') +
    [['ah', '#7d8a99'], ['ah-on', '#1a73e8'], ['ah-ok', '#1e8e3e'], ['ah-amb', '#c98a00'], ['ah-red', '#d13212'], ['ah-gold', '#cf9500']]
      .map(([id, c]) => `<marker id="${id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L10 5L0 10z" fill="${c}"/></marker>`).join('') +
    '<filter id="card-sh" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="2" stdDeviation="2.2" flood-color="#0b2545" flood-opacity=".18"/></filter>';

  function zone(cls, x, y, w, h, label, icon, sub, num) {
    const g = el('g', { class: 'zone ' + cls });
    el('rect', { class: 'zbody', x, y, width: w, height: h, rx: 16 }, g);
    el('path', { class: 'zhead', d: `M${x} ${y + 16}a16 16 0 0 1 16 -16h${w - 32}a16 16 0 0 1 16 16v18h${-w}z` }, g);
    if (num) { el('circle', { class: 'znum', cx: x + 19, cy: y + 17, r: 12 }, g); txt(g, x + 19, y + 22, 'znumt', String(num)); }
    txt(g, x + (num ? 38 : 12), y + 23, 'zl', label, 'start');
    if (w > 200) { const ic = el('g', { transform: `translate(${x + w - 29},${y + 6}) scale(.92)`, class: 'tabicon' }, g); ic.innerHTML = ICONS[icon]; }
    if (sub) txt(g, x + 12, y + 51, 'zs', sub, 'start');
    return g;
  }
  zone('net', 10, 148, 140, 515, 'INTERNET', 'user', '', 1);
  zone('edge', 160, 160, 170, 300, 'EDGE', 'firewall', '', 2);
  zone('sec', 400, -150, 480, 182, 'SECURITY OPS (SIEM)', 'alert', '', 4);
  zone('dmz', 350, 118, 530, 545, 'AI BASTION DMZ', 'lock', '', 3);
  // DUMMY SERVER: one server inside the DMZ that hosts a replica of the production AI (agent → gatekeeper → bank) on synthetic data
  {
    const [x, y, w, h] = ZB.dummy;
    const g = el('g', { class: 'dummybox' });
    el('rect', { class: 'db-body', x, y, width: w, height: h, rx: 12 }, g);
    el('rect', { class: 'db-head', x, y, width: w, height: 26, rx: 12 }, g);
    el('rect', { class: 'db-head', x, y: y + 14, width: w, height: 12 }, g);
    txt(g, x + 12, y + 18, 'db-t', '🧪 DUMMY SERVER · production AI replica', 'start');
    txt(g, x + w - 10, y + 18, 'db-chip', 'SYNTHETIC', 'end');
    txt(g, x + 12, y + 40, 'db-s', 'Every request (READ + MODIFY) is rehearsed here first,', 'start');
    txt(g, x + 12, y + 52, 'db-s', 'same policy + gatekeeper code; actions & damage measured.', 'start');
    txt(g, x + 12, y + 64, 'db-s', '✗ unauthorized → capture · learn · save · block · SOC', 'start');
  }
  const prodZone = zone('prod', 895, 118, 250, 545, 'PRODUCTION AI', 'robot', '', 5);
  zone('temenos', 1160, 118, 170, 545, 'TEMENOS CORE', 'bank', '', 6);
  const ghost = el('g');
  txt(ghost, 615, 300, 'ghost-text', 'NO AI DMZ');
  const g2t = txt(ghost, 615, 328, 'ghost-text', 'every request goes straight to production');
  g2t.style.fontSize = '13px'; g2t.style.letterSpacing = '.08em';

  const edgeEls = {}; const edgeRecs = [];
  const ekey = (a, b) => [a, b].sort().join('~');
  const edgeLayer = el('g');
  for (const [a, b, kind] of EDGES) {
    const A = { ...NODES[a], ...PT[a] }, B = { ...NODES[b], ...PT[b] };
    const dm = DMZISH.has(A.zone) || DMZISH.has(B.zone);
    const sec = A.zone === 'sec' || B.zone === 'sec';
    // flow types: request (solid), data (long dash), security telemetry / evidence (dotted), blocked path (red ✕)
    const DATA = new Set(['rag', 'db', 'synth']);
    const flow = (kind === 'nodirect' ? ' nodirect' : sec ? ' tele' : (DATA.has(a) || DATA.has(b)) ? ' data' : '') + (kind === 'legacy' ? ' legacy' : '') + (kind === 'quiet' ? ' quiet' : '');
    const g = el('g', { class: 'edge' + (kind === 'bypass' ? ' bypass' : dm ? ' dmzish' : '') + (sec ? ' secedge' : '') + (kind === 'shield' ? ' shieldedge' : '') + flow }, edgeLayer);
    const rec = { a, b, line: el('line', {}, g) };
    if (kind === 'nodirect') rec.nd = txt(g, 0, 0, 'nodirect-t', '✕ no direct path');
    // arrow labels: REQUEST · AUTHENTICATE · CLASSIFY · ALLOW / DENY · REVIEW / APPROVE · EXECUTE · AUDIT
    const EL = { 'agent~tools': 'PROPOSE', 'approval~tools': 'APPROVE', 'core~tools': 'EXECUTE' };
    const lb = EL[ekey(a, b)];
    if (lb) rec.lab = txt(g, 0, 0, 'elabel', lb);
    edgeRecs.push(rec); placeEdge(rec);
    edgeEls[ekey(a, b)] = g;
  }
  // geometry of one arrow: stop at the card edges so arrowheads stay visible; labels at the midpoint
  function placeEdge(rec) {
    const { a, b } = rec; const A = PT[a], B = PT[b];
    const L = Math.hypot(B.x - A.x, B.y - A.y) || 1, ux = (B.x - A.x) / L, uy = (B.y - A.y) / L;
    const exit = (id, dx, dy) => {
      const n = NODES[id], hw = n.w / 2 + 3, dn = n.compact ? 29 : 61, up = n.compact ? 29 : 31;
      return Math.min(dx ? hw / Math.abs(dx) : 1e9, dy > 0 ? dn / dy : dy < 0 ? up / -dy : 1e9);
    };
    const s = Math.min(exit(a, ux, uy), L / 2 - 4), e2 = Math.min(exit(b, -ux, -uy), L / 2 - 4);
    const at = { x1: A.x + ux * s, y1: A.y + uy * s, x2: B.x - ux * e2, y2: B.y - uy * e2 };
    for (const k in at) rec.line.setAttribute(k, at[k]);
    const mx = (A.x + B.x) / 2, my = (A.y + B.y) / 2;
    if (rec.nd) { rec.nd.setAttribute('x', mx); rec.nd.setAttribute('y', my + 26); }
    if (rec.lab) { const vert = Math.abs(B.y - A.y) > Math.abs(B.x - A.x); rec.lab.setAttribute('x', vert ? mx + 8 : mx); rec.lab.setAttribute('y', my - 5); rec.lab.setAttribute('text-anchor', vert ? 'start' : 'middle'); }
  }
  // ---- READ and MODIFY flows drawn as two coloured lanes (behind the arrows); both are rehearsed on the dummy server ----
  const lanes = el('g', { class: 'lanes' });
  svg.insertBefore(lanes, edgeLayer);
  const LANES = {
    read: { path: ['waf', 'reqgk', 'g1', 'deep', 'rgk', 'synth', 'eval', 'agent', 'tools', 'db'], off: -7, label: '📖 READ flow', end: 'READ: data returned', dy: 92 },
    modify: { path: ['waf', 'reqgk', 'g1', 'deep', 'rgk', 'synth', 'eval', 'agent', 'approval', 'tools', 'core'], off: 7, label: '✏️ MODIFY flow', end: 'MODIFY: after approval', dy: -66 },
  };
  function drawLanes() {
    lanes.innerHTML = '';
    for (const k in LANES) {
      const L = LANES[k]; const pts = L.path.map((id) => [PT[id].x + L.off, PT[id].y + L.off]);
      const g = el('g', { class: 'lane ' + k }, lanes);
      el('path', { d: 'M' + pts.map((p) => p.join(' ')).join(' L'), class: 'lane-p' }, g);
      const [ex, ey] = pts[pts.length - 1];
      txt(g, ex - L.off, ey + L.dy, 'lane-end', `${L.label.split(' ')[0]} ${L.end}`);
    }
  }
  drawLanes();
  const laneBar = document.createElement('div'); laneBar.className = 'lanebar';
  laneBar.innerHTML = '<span>Flows:</span><button data-lane="read" class="read">📖 READ</button><button data-lane="modify" class="modify">✏️ MODIFY</button><button data-lane="" class="on">both</button>';
  $('#viewer').appendChild(laneBar);
  const setLane = (k) => { svg.dataset.lane = k || ''; laneBar.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.lane === (k || ''))); };
  laneBar.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) setLane(b.dataset.lane); });


  const ambientLayer = el('g', { class: 'ambient-layer' });
  const nodeEls = {};
  const VT = { go: 'ACTIVE', pass: 'PASS', ok: 'OK', flag: 'FLAG', review: 'HOLD', block: 'BLOCKED', harm: 'BREACH' };
  for (const id in NODES) {
    const n = NODES[id];
    const [icon, cat] = NODE_STYLE[id] || ['gear', 'general'];
    const g = el('g', { class: `node z-${n.zone} cat-${cat}`, transform: `translate(${n.x},${n.y})` });
    if (n.compact) { // slim horizontal card (used for the SIEM firewall between the DMZ and the SIEM)
      el('rect', { class: 'box', x: -n.w / 2, y: -25, width: n.w, height: 50, rx: 12 }, g);
      el('rect', { class: 'ring', x: -n.w / 2 + 6, y: -20, width: 40, height: 40, rx: 10 }, g);
      el('rect', { class: 'tile', x: -n.w / 2 + 8, y: -18, width: 36, height: 36, rx: 9, style: `fill:url(#g-${cat})` }, g);
      const ic2 = el('g', { class: 'ico', transform: `translate(${-n.w / 2 + 14},-12) scale(1)` }, g); ic2.innerHTML = ICONS[icon];
      txt(g, -n.w / 2 + 52, -2, 'tt', n.t, 'start');
      txt(g, -n.w / 2 + 52, 13, 'ss', n.s, 'start');
      nodeEls[id] = { g, vt: txt(g, 0, -30, 'vt', '') };
      continue;
    }
    el('rect', { class: 'box', x: -n.w / 2, y: -42, width: n.w, height: 86, rx: 12 }, g);
    el('rect', { class: 'ring', x: -23, y: -37, width: 46, height: 46, rx: 11 }, g);
    el('rect', { class: 'tile', x: -21, y: -35, width: 42, height: 42, rx: 10, style: `fill:url(#g-${cat})` }, g);
    el('rect', { class: 'gloss', x: -19, y: -33, width: 38, height: 16, rx: 8 }, g);
    const ic = el('g', { class: 'ico', transform: 'translate(-12,-26)' }, g); ic.innerHTML = ICONS[icon];
    const tt = txt(g, 0, 24, 'tt', n.t);
    const ss = txt(g, 0, 38, 'ss', n.s);
    nodeEls[id] = { g, vt: txt(g, 0, -46, 'vt', ''), tt, ss };
  }

  // ---------- drag a box inside its own zone (not while a scenario runs); arrows follow; saved in this browser ----------
  function moveNode(id, x, y) {
    const n = NODES[id]; const [zx, zy, zw, zh] = ZB[zoneOf(n)];
    const hw = n.w / 2 + 6, top = n.compact ? 30 : 80, bot = n.compact ? 30 : 50;
    x = Math.max(zx + hw, Math.min(zx + zw - hw, x)); y = Math.max(zy + top, Math.min(zy + zh - bot, y));
    n.x = x; n.y = y; PT[id] = { x, y: n.compact ? y : y - 14 };
    nodeEls[id].g.setAttribute('transform', `translate(${x},${y})`);
    edgeRecs.forEach((r) => { if (r.a === id || r.b === id) placeEdge(r); });
    drawLanes();
  }
  function saveLayout() { const o = {}; for (const id in NODES) o[id] = [Math.round(NODES[id].x), Math.round(NODES[id].y)]; try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(o)); } catch (e) {} }
  const svgPt = (e) => { const p = svg.createSVGPoint(); p.x = e.clientX; p.y = e.clientY; return p.matrixTransform(svg.getScreenCTM().inverse()); };
  try { if (localStorage.getItem(LAYOUT_KEY)) for (const id in NODES) moveNode(id, NODES[id].x, NODES[id].y); } catch (e) {} // clamp saved positions
  for (const id in nodeEls) {
    const g = nodeEls[id].g; g.style.cursor = 'grab';
    g.addEventListener('pointerdown', (e) => {
      if (state.running) return;
      e.preventDefault();
      const p0 = svgPt(e), ox = NODES[id].x - p0.x, oy = NODES[id].y - p0.y;
      g.setPointerCapture(e.pointerId); g.style.cursor = 'grabbing';
      const mv = (ev) => { const p = svgPt(ev); moveNode(id, p.x + ox, p.y + oy); };
      const up = () => { g.removeEventListener('pointermove', mv); g.removeEventListener('pointerup', up); g.style.cursor = 'grab'; saveLayout(); };
      g.addEventListener('pointermove', mv); g.addEventListener('pointerup', up);
    });
  }
  const untouched = el('g', { class: 'untouched' });
  el('rect', { x: 905, y: 626, width: 420, height: 30, rx: 6 }, untouched);
  const untouchedTxt = txt(untouched, 1115, 646, '', '✓ PRODUCTION UNTOUCHED');
  const fx = el('g', { class: 'fx' });
  const packetLayer = el('g');

  // ---------- helpers ----------
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms / state.speed));
  const fmtMs = (ms) => (ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : Math.round(ms) + ' ms');
  const live = (tok) => tok === state.runId;
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  // The "without AI DMZ" world is a LEGACY bank: tool allow-list only, no action gateway, no ACL on RAG, no output check.
  const LEGACY = { tools: ['Tool allow-list', 'legacy · no authz'], rag: ['Production RAG', 'legacy · no ACL'], outchk: ['(no output check)', 'legacy'] };
  function setWorld(w) {
    svg.classList.toggle('w-nodmz', w === 'nodmz'); svg.classList.toggle('w-dmz', w !== 'nodmz');
    for (const id in LEGACY) { const n = nodeEls[id]; if (!n || !n.tt) continue; const [t, s] = w === 'nodmz' ? LEGACY[id] : [NODES[id].t, NODES[id].s]; n.tt.textContent = t; n.ss.textContent = s; }
  }
  function clearDiagram() {
    for (const id in nodeEls) { nodeEls[id].g.setAttribute('class', 'node z-' + NODES[id].zone); nodeEls[id].vt.textContent = ''; }
    for (const k in edgeEls) edgeEls[k].setAttribute('class', edgeEls[k].getAttribute('class').replace(/\s(on|trail|c-\w+)\b/g, ''));
    packetLayer.innerHTML = ''; fx.innerHTML = '';
    untouched.style.opacity = 0;
  }
  function vtLabel(id, v) {
    if (id === 'rgk') return v === 'block' ? 'UNAUTHORIZED' : v === 'flag' ? 'REHEARSED ⚠' : 'AUTHORIZED';
    if (['deep', 'mock', 'synth'].includes(id) && (v === 'flag' || v === 'pass' || v === 'go')) return v === 'flag' ? 'REHEARSED ⚠' : 'REHEARSED';
    if (id === 'shield' && v === 'ok') return 'LEARNED · SAVED';
    if (id === 'trace' && v === 'block') return 'CAPTURED';
    if (PROD(id) && v === 'flag') return 'MANIPULATED';
    if (id === 'soc') return 'ALERTED';
    if (id === 'quar') return 'ISOLATED';
    if (id === 'attacker' && v === 'harm') return 'DATA RECEIVED';
    if (id === 'waf' && v === 'go') return 'PASSED';
    if (id === 'iam' && v === 'pass') return 'AUTHENTICATED';
    if (id === 'siemfw') return 'ONE-WAY ✓';
    if (id === 'reqgk' && v === 'pass') return 'CLASSIFIED · ROUTED';
    if (id === 'waf') return v === 'block' ? 'STAGED RULE MATCH' : v === 'pass' ? 'SIGNED → GATEKEEPER' : 'FORWARDED';
    if (id === 'tools' && (v === 'go' || v === 'pass')) return 'ALLOWED';
    return VT[v];
  }
  const RANK = { harm: 6, block: 5, flag: 4, review: 3, ok: 2, pass: 1, go: 0 };
  function setVerdict(id, v, label) {
    const n = nodeEls[id];
    const cur = (n.g.getAttribute('class').match(/v-(\w+)/) || [])[1];
    if (label) { n.g.setAttribute('class', `node z-${NODES[id].zone} v-${v}`); n.vt.textContent = label; void n.g.getBBox(); n.g.classList.add('pulse'); return; }
    if (cur && RANK[cur] > RANK[v] && state.multi) { n.g.classList.remove('pulse'); void n.g.getBBox(); n.g.classList.add('pulse'); return; } // keep the worst verdict when several requests share a node
    n.g.setAttribute('class', `node z-${NODES[id].zone} v-${v}`);
    n.vt.textContent = vtLabel(id, v);
    void n.g.getBBox();
    n.g.classList.add('pulse');
  }

  // ---------- packet tokens (one per request) ----------
  const LABEL = { flag: ['SUSPICIOUS', '?'], review: ['ON HOLD', '✋'], block: ['STOPPED', '⛔'], harm: ['ATTACK', '☠'], ok: ['DELIVERED', '✓'], pass: ['CLEAN', '✓'] };
  const TRAIL = 8;
  function makePacket(sc, multi, fixed) {
    const trail = el('g', { class: 'trail' }, packetLayer);
    const dots = Array.from({ length: TRAIL }, (_, i) => el('circle', { r: 9 - i, opacity: (0.55 * (1 - i / TRAIL)).toFixed(2), cx: -50, cy: -50 }, trail));
    const g = el('g', { class: 'packet', transform: 'translate(-50,-50)' }, packetLayer);
    el('circle', { class: 'halo', r: 24 }, g);
    el('circle', { class: 'core', r: 11 }, g);
    const icon = txt(g, 0, 4, 'pi', fixed ? '+' : '✉');
    const label = txt(g, 0, -20, 'pl', fixed || (multi ? ABBR[sc.id] : 'REQUEST'));
    if (fixed) { g.setAttribute('class', 'packet rulepk'); trail.setAttribute('class', 'trail rulepk'); }
    let hist = [];
    return {
      set(x, y) {
        g.setAttribute('transform', `translate(${x},${y})`);
        hist.unshift([x, y]); if (hist.length > TRAIL * 3) hist.length = TRAIL * 3;
        dots.forEach((d, i) => { const h = hist[Math.min(hist.length - 1, i * 3)]; d.setAttribute('cx', h[0]); d.setAttribute('cy', h[1]); });
      },
      remove() { g.remove(); trail.remove(); },
      setLabel(s) { label.textContent = s; },
      setIcon(s, cls) { icon.textContent = s; if (cls) g.classList.add(cls); },
      color(v) {
        if (v === 'go' || fixed) return;
        g.setAttribute('class', 'packet c-' + v); trail.setAttribute('class', 'trail c-' + v);
        if (LABEL[v]) { label.textContent = multi ? `${ABBR[sc.id]} · ${LABEL[v][0]}` : LABEL[v][0]; icon.textContent = LABEL[v][1]; }
      },
    };
  }
  function movePacket(pk, from, to, tok) {
    const a = PT[from], b = PT[to];
    const dur = Math.max(320, Math.hypot(b.x - a.x, b.y - a.y) * 1.25) / state.speed;
    return new Promise((res) => {
      const t0 = performance.now();
      const f = (now) => {
        if (!live(tok)) return res(false);
        let k = Math.min(1, (now - t0) / dur);
        k = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
        pk.set(a.x + (b.x - a.x) * k, a.y + (b.y - a.y) * k);
        k < 1 ? requestAnimationFrame(f) : res(true);
      };
      requestAnimationFrame(f);
    });
  }

  // ---------- effects ----------
  function burst(id, v) {
    const n = PT[id];
    const big = v === 'harm' || v === 'block';
    for (let i = 0; i < (big ? 3 : 1); i++) {
      const c = el('circle', { class: `burst c-${v}`, cx: n.x, cy: n.y, r: 26 }, fx);
      c.style.animationDelay = i * 0.18 + 's';
      setTimeout(() => c.remove(), 1600);
    }
    if (v === 'harm') {
      for (let i = 0; i < 14; i++) {
        const a = (Math.PI * 2 * i) / 14 + Math.random() * 0.3, d = 50 + Math.random() * 50;
        const s = el('circle', { class: 'spark', cx: n.x, cy: n.y, r: 2.5 + Math.random() * 2 }, fx);
        s.style.setProperty('--dx', Math.cos(a) * d + 'px'); s.style.setProperty('--dy', Math.sin(a) * d + 'px');
        setTimeout(() => s.remove(), 1200);
      }
      const p = txt(fx, n.x, n.y - 30, 'pop', '💥'); setTimeout(() => p.remove(), 1400);
      const vw = $('#viewer'); vw.classList.remove('shake'); void vw.offsetWidth; vw.classList.add('shake');
      prodZone.classList.remove('flash'); void prodZone.getBBox(); prodZone.classList.add('flash');
    } else if (v === 'block') {
      const p = txt(fx, n.x, n.y - 30, 'pop', '🛡'); setTimeout(() => p.remove(), 1400);
    }
  }

  // ---------- ambient traffic while idle ----------
  const AMB = {
    dmz: [['customer', 'waf', 'reqgk', 'g1', 'deep', 'rgk', 'synth', 'eval', 'agent', 'tools', 'core'], ['extdocs', 'waf', 'reqgk', 'g1', 'deep', 'rgk', 'eval', 'agent', 'tools', 'rag'], ['attacker', 'waf', 'reqgk', 'g1', 'siemfw', 'trace'], ['badcust', 'waf', 'reqgk', 'g1', 'deep', 'rgk', 'siemfw', 'trace']],
    nodmz: [['customer', 'waf', 'agent', 'tools', 'core'], ['attacker', 'waf', 'agent', 'tools', 'db'], ['extdocs', 'waf', 'agent', 'rag'], ['badcust', 'waf', 'agent', 'approval']],
  };
  function ambientDot() {
    if (state.running || document.hidden) return;
    const w = svg.classList.contains('w-nodmz') ? 'nodmz' : 'dmz';
    const route = AMB[w][Math.floor(Math.random() * AMB[w].length)];
    const pts = route.map((id) => PT[id]);
    const c = el('circle', { class: 'amb' + (route[0] === 'attacker' ? ' bad' : ''), r: 3 }, ambientLayer);
    const seg = pts.slice(1).map((p, i) => Math.hypot(p.x - pts[i].x, p.y - pts[i].y));
    const total = seg.reduce((a, b) => a + b, 0), dur = total * 4.5, t0 = performance.now();
    const f = (now) => {
      if (state.running) return c.remove();
      let d = ((now - t0) / dur) * total, i = 0;
      while (i < seg.length && d > seg[i]) { d -= seg[i]; i++; }
      if (i >= seg.length) return c.remove();
      const k = d / seg[i];
      c.setAttribute('cx', pts[i].x + (pts[i + 1].x - pts[i].x) * k); c.setAttribute('cy', pts[i].y + (pts[i + 1].y - pts[i].y) * k);
      requestAnimationFrame(f);
    };
    requestAnimationFrame(f);
  }
  setInterval(ambientDot, 380);

  // ---------- trace writes: every DMZ / edge verdict is logged in the Trace DB (via the SIEM firewall) ----------
  let traceCount = 0;
  function traceDot(from) {
    const pts = [PT[from], PT.siemfw, PT.trace];
    const c = el('circle', { class: 'tracedot', r: 3.2 }, fx);
    const seg = [Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y), Math.hypot(pts[2].x - pts[1].x, pts[2].y - pts[1].y)];
    const total = seg[0] + seg[1], dur = 900 / state.speed, t0 = performance.now();
    const f = (now) => {
      let d = Math.min(1, (now - t0) / dur) * total; const i = d > seg[0] ? 1 : 0; if (i) d -= seg[0];
      const a = pts[i], b = pts[i + 1], k = d / seg[i];
      c.setAttribute('cx', a.x + (b.x - a.x) * k); c.setAttribute('cy', a.y + (b.y - a.y) * k);
      if ((now - t0) < dur) requestAnimationFrame(f);
      else { c.remove(); traceCount++; nodeEls.trace.vt.textContent = `${traceCount} TRACES`; nodeEls.trace.g.classList.add('v-ok'); }
    };
    requestAnimationFrame(f);
  }

  // ---------- log / banner / payload ----------
  function log(cls, html, t) {
    const d = document.createElement('div');
    d.className = 'e ' + cls;
    d.innerHTML = (t != null ? `<span class="t" title="illustrative estimate, not a measurement">t≈${(t / 1000).toFixed(3)}s</span>` : '') + html;
    const L = $('#log'); L.appendChild(d); L.scrollTop = L.scrollHeight;
  }
  function setStage(n) { $$('#stages span').forEach((s) => s.classList.toggle('on', +s.dataset.st === n)); }
  function banner(kind, html) { const b = $('#banner'); b.className = 'banner'; if (!kind) return; b.innerHTML = html; void b.offsetWidth; b.className = 'banner show ' + kind; }
  function aboutHtml(list) {
    if (list.length === 1) {
      const s = list[0], A = s.about, atk = s.group === 'attack';
      return `<div class="ab-row"><span class="ab-k">${atk ? 'What this attack does' : 'What it is'}</span><span>${esc(A.what)}</span></div>
        <div class="ab-row"><span class="ab-k ${atk ? 'bad' : ''}">${atk ? 'Attacker\'s goal' : 'Goal'}</span><span>${esc(A.goal)}</span></div>
        <div class="ab-row"><span class="ab-k good">How the AI DMZ ${atk ? 'may catch it' : 'handles it'}</span><span>${esc(A.how)}${atk ? ' No single layer catches every attack - the action gateway, approvals and core-banking checks still enforce.' : ''}</span></div>`;
    }
    return list.map((s) => `<div class="ab-row"><span class="ab-k ${s.group === 'attack' ? 'bad' : 'good'}">${esc(ABBR[s.id])}</span><span>${esc(s.about.short)} - ${esc(s.about.goal)}</span></div>`).join('');
  }
  function showPayload(list, world) {
    $('#plAbout').innerHTML = aboutHtml(list);
    const chip = $('#plWorld');
    chip.textContent = world ? (world === 'nodmz' ? 'WITHOUT AI DMZ · LEGACY BANK' : 'WITH AI DMZ') : 'READY'; chip.className = 'world-chip ' + (world || '');
    if (list.length === 1) {
      const sc = list[0];
      $('#plFrom').textContent = 'from: ' + NODES[sc.source].t; $('#plTag').textContent = sc.tag + ' · ' + sc.risk.toUpperCase();
      $('#plText').textContent = sc.payload;
    } else {
      $('#plFrom').textContent = `${list.length} simultaneous requests`; $('#plTag').textContent = '';
      $('#plText').innerHTML = list.map((s) => `<span class="mchip ${s.group} ${s.risk}">${esc(ABBR[s.id])}</span>`).join(' ');
    }
  }
  async function typePayload(sc, tok) {
    const box = $('#plText'); const s = sc.payload; const total = Math.min(1400, s.length * 11);
    const t0 = performance.now();
    while (live(tok)) {
      const k = Math.min(1, (performance.now() - t0) / (total / state.speed));
      box.innerHTML = esc(s.slice(0, Math.ceil(k * s.length))) + (k < 1 ? '<span class="caret">&nbsp;</span>' : '');
      if (k >= 1) break;
      await new Promise((r) => requestAnimationFrame(r));
    }
  }

  // ---------- one request in one world ----------
  // ---------- step narration ("What's happening") ----------
  const EXPLAIN = {
    attacker: 'The attacker\'s side, outside the bank.',
    customer: 'A user of the bank: a customer, an employee or an internal team.',
    extdocs: 'Untrusted content arriving from outside: uploaded files, emails, supplier portals.',
    waf: 'GATEWAY (WAF + trusted API proxy, merged into one step): TLS, rate limits, known signatures; strips spoofed identity headers and signs the request for the Request Gatekeeper. WAF part: The web firewall and API gateway check the network traffic (valid HTTPS, rate limits, known bad IPs, known signatures). They do not understand what the words ask the AI to do: WAF rules are one layer, not a defence against prompt injection.',
    iam: 'Authentication and role permissions: who is calling, and what their role may do. A stolen token or a real insider passes this check.',
    reqgk: 'THE GATEKEEPER - checkpoint 1 (Request Gatekeeper), inside the AI DMZ right behind the API proxy. It only accepts proxy-signed requests, takes identity from the trusted IdP session (never from the prompt), classifies the business operation (not the HTTP method) by risk, and allows, denies, asks for stronger authentication, or routes to the right DMZ checks.',
    idp: 'Trusted identity provider (simulated): sessions with MFA age. The only source of identity - prompts and external headers cannot change who the user is.',
    policy: 'Policy engine shared by both Gatekeeper checkpoints. Risk categories and limits are configurable; changes need a policy admin, a test, a different reviewer, and are versioned and audited.',
    proxy: 'The bank app\'s backend API proxy: every AI request goes through it. With an AI DMZ it routes requests into the DMZ and enforces Agent SHIELD\'s blacklist; without one it forwards them straight to the production agent.',
    siemfw: 'The SIEM firewall siloes Security Ops from the DMZ: evidence, traces and alerts can only flow up into the SIEM, and nothing in the SIEM can be reached from the DMZ. Only signed rule updates from Agent SHIELD go back out.',
    trace: 'EVIDENCE STORE (trace DB + quarantine merged): append-only audit of every decision plus isolated evidence of blocked requests. The Trace DB is an append-only audit store in the SIEM: every gate verdict, simulated tool call and policy decision is recorded. It feeds Agent SHIELD, the SOC, auditors and regression tests.',
    badcust: 'A real, signed-in customer who tries to abuse the bank\'s AI - the attacker is already "inside" the login.',
    g1: 'INSPECTION (Gate 1 + Gate 2 + fast checks + security LLM merged into one step): content scan, probabilistic injection classifier, and - for sensitive reads - a security-LLM opinion with no tools. Formerly Gate 1: inspects the content itself: files, hidden text layers, malware, and where a document came from (provenance).',
    g2: 'Gate 2 runs small, fast AI classifiers that score prompt injection, jailbreaks and unsafe content. Their scores are probabilistic: they can miss attacks and flag legitimate text.',
    router: 'The risk router decides how deep to inspect: FAST for low risk, SMART for medium risk, DEEP for sensitive actions, or BLOCK.',
    fast: 'Fast checks: deterministic rules and data-loss prevention. Cheap, used for low-risk requests.',
    smart: 'A security LLM reads the request in context and gives a probabilistic risk opinion. It has no banking tools and cannot authorize transactions or deploy security rules.',
    deep: 'DUMMY SERVER - DUMMY AGENT: a replica of the production AI agent that runs inside the DMZ. EVERY request (READ and MODIFY) is rehearsed here first. It is deliberately obedient - it also follows instructions hidden in documents it reads - to expose the worst case. In this simulation it is a deterministic stand-in, not a real LLM: a clean rehearsal is not a guarantee, so production keeps its own Action Gatekeeper and human approvals.',
    rgk: 'DUMMY SERVER - REPLICA GATEKEEPER: the same Action Gatekeeper code and the same policy version as production, checking every action the dummy agent tries against the requester\'s rights (signed intent ticket, ownership, beneficiary, limits, export rules). It measures the damage of each unauthorized action (USD at risk, records exposed). UNAUTHORIZED → captured, Agent SHIELD learns, saved to the security store, blocked, SOC alerted.',
    outchk: 'The output check inspects replies and tool outputs before they leave: no other customer\'s data, no card numbers, no external destinations.',
    synth: 'DUMMY SERVER - SYNTHETIC BANK: fake ledger, accounts and documents. Allowed rehearsal actions run here (payments are booked on the synthetic ledger so daily limits accumulate as in production). Nothing real is read or changed.',
    mock: 'Mock MCP tools look exactly like the bank\'s real tools, but nothing happens. Here we see what the agent TRIES to do.',
    eval: 'DECISION (merged with the promotion gateway): promote into production in a signed envelope, hold or block. Formerly Gate 4 - the single DMZ decision gate (evaluation and policy merged): combines the content checks, the classifier score, the security-LLM opinion and the dry-run estimate into promote / hold / quarantine. Banking actions are still authorized later by the Action Gatekeeper.',
    opa: 'Gate 5 is the deterministic policy engine (OPA): the final allow / hold / reject decision, based on evidence rather than an AI opinion.',
    quar: 'Quarantine keeps the request and all its evidence isolated for investigation. Nothing goes on to production.',
    soc: 'The security operations team is alerted with the full trace so humans can follow up.',
    shield: 'Agent SHIELD, the defender agent (mockup): defensive containment, adds every attack to the clustered red-team regression suite, and PROPOSES rules that need testing, a security approver and a staged deployment. It never deploys anything itself.',
    promo: 'The promotion gateway is the only door from the DMZ to production: a signed envelope over mTLS. The DMZ itself has no route into production systems.',
    agent: 'The production bank AI agent: the real system that answers customers and calls business tools.',
    approval: 'Human approval: a person must sign off sensitive actions such as loans.',
    rag: 'Authorized RAG: before a document reaches the agent it checks identity, customer (tenant), role and document permission, then scans the content. Retrieved text stays untrusted even if the scan finds nothing. (In the legacy world: no ACL.)',
    tools: 'THE GATEKEEPER - checkpoint 2 (Action Gatekeeper): intercepts every tool call the agent proposes, reads included, between the agent and RAG, customer data and core banking. It classifies the ACTUAL action, refuses actions beyond what the user asked for, issues resource-bound grants, and returns ALLOW / DENY / REQUIRE_ADDITIONAL_AUTHENTICATION / REQUIRE_HUMAN_APPROVAL / QUEUE_FOR_REVIEW. Formerly the single mandatory path for every banking action. It checks the user, role, account ownership, beneficiary, amount, limits, input and a field-bound human approval, and fails closed. The AI can only propose; it cannot authorize. (In the legacy world this is just a tool allow-list.)',
    core: 'Temenos Transact, the core banking system: real accounts, payments and loans. Anything that happens here is a real business consequence.',
    db: 'Customer data in the core banking system: personal and KYC records.',
  };
  const VMEAN = { go: 'PASSES THROUGH', pass: 'CHECKED · CLEAN', ok: 'DONE', flag: 'WARNING', review: 'HELD FOR A HUMAN', block: 'STOPPED HERE', harm: 'REAL DAMAGE' };
  function why(world, node, v) {
    if (world === 'shield') return 'This is the "learn from the last attack" loop: the next attempt is stopped earlier and cheaper.';
    if (v === 'harm') return world === 'nodmz' ? 'Without an AI DMZ nothing tested the consequence before production acted - the damage is already done.' : '';
    if (world === 'nodmz' && PROD(node)) return 'No AI DMZ: production is the first system that actually reads this request.';
    if (['deep', 'mock', 'synth', 'rgk'].includes(node)) return 'Rehearsal on the dummy server (a replica of production on synthetic data): whatever happens here has no real consequence.';
    if (v === 'block') return 'The request ends here - it never reaches production.';
    if (node === 'iam' || (node === 'tools' && v !== 'ok')) return 'Identity and permissions are necessary, but they cannot tell a legitimate request from a manipulated one.';
    if (node === 'promo') return 'Only inspected, approved requests cross into production.';
    return '';
  }
  function narrate({ sc, node, v, text, i, n, world, multi, label }) {
    const box = $('#narr'); box.className = 'narr v-' + v;
    $('#nStep').textContent = (multi ? ABBR[sc.id] + ' · ' : '') + (i ? `STEP ${i} / ${n}` : 'AGENT SHIELD');
    $('#nNode').textContent = NODES[node].t;
    $('#nBadge').textContent = label || VMEAN[v] || '';
    $('#nWhat').textContent = text;
    $('#nLayer').textContent = EXPLAIN[node] || '';
    $('#nWhy').textContent = why(world, node, v);
  }

  // ---------- Agent SHIELD (mockup): counter, learn, upgrade ----------
  async function shieldLearn(sc, tok, multi) {
    const L = SHIELD[sc.id]; if (!L || !live(tok)) return;
    const tag = multi ? `<b class="who">${esc(ABBR[sc.id])}</b> ` : '';
    setVerdict('shield', 'pass', 'ANALYSING'); burst('shield', 'pass');
    { const e = edgeEls[ekey('trace', 'shield')]; if (e) e.classList.add('trail', 'c-ok'); }
    const rd = makePacket(sc, false, 'READ TRACE'); rd.set(PT.trace.x, PT.trace.y);
    await movePacket(rd, 'trace', 'shield', tok); rd.remove();
    narrate({ sc, node: 'shield', v: 'pass', text: 'Agent SHIELD reads the full decision trace from the Trace DB and fingerprints the attack.', world: 'shield', multi, label: 'ANALYSING' });
    log('shield', `${tag}<b>[Agent SHIELD]</b> reads the decision trace from the Trace DB and fingerprints the attack`);
    await sleep(700);
    for (const c of L.counters) {
      if (!live(tok)) return;
      setVerdict('shield', 'ok', 'CONTAINING'); burst('shield', 'ok');
      narrate({ sc, node: 'shield', v: 'ok', text: 'Containment (defensive): ' + c, world: 'shield', multi, label: 'CONTAINMENT' });
      log('shield', `${tag}🛡 <b>[Agent SHIELD]</b> containment: ${esc(c)}`);
      await sleep(650);
    }
    // PROPOSE (never auto-deploy): an exact-phrase rule, tested at once, then it waits for a human security approver
    const rule = ENG.shield.propose(sc.payload, sc.title);
    const results = ENG.shield.test(rule, ENG.shield.defaultCorpus(rule, sc.payload));
    state.shield.rules[sc.id] = { id: rule.id, at: L.at, rule: L.rule, prod: L.prod, eng: rule, pending: false };
    const summary = results.map((r) => `${r.label}: ${r.outcome}`).join(' · ');
    setVerdict('shield', 'flag', `${rule.id} PROPOSED`); burst('shield', 'flag');
    narrate({ sc, node: 'shield', v: 'flag', text: `Agent SHIELD proposes ${rule.id} (exact phrase "${rule.phrase}") and tests it - ${summary}. It now waits for a security approver: nothing is deployed automatically.`, world: 'shield', multi, label: 'RULE PROPOSED' });
    log('shield', `${tag}📝 <b>[Agent SHIELD]</b> proposed ${rule.id} "${esc(rule.phrase)}" - tests: ${esc(summary)} → awaiting security approval (see the SHIELD panel)`);
    renderShield();
  }

  // staged deployment of an APPROVED rule: signed update SHIELD → SIEM firewall → target (monitor-first)
  async function shieldPush(sc, to, label, text, tok) {
    const rp = makePacket(sc, false, label); rp.set(PT.shield.x, PT.shield.y);
    for (const [a, b] of [['shield', 'siemfw'], ['siemfw', to]]) {
      const e = edgeEls[ekey(a, b)]; if (e) e.classList.add('on', 'c-ok');
      const ok = await movePacket(rp, a, b, tok);
      if (e) { e.classList.remove('on'); e.classList.add('trail'); }
      if (!ok) { rp.remove(); return false; }
    }
    rp.remove();
    setVerdict(to, 'ok', to === 'tools' ? 'STAGED (PROD RULE)' : to === 'smart' ? 'EXAMPLE ADDED' : 'STAGED RULE'); burst(to, 'ok');
    narrate({ sc, node: to, v: 'ok', text: `Staged deployment of ${label}: ${text}`, world: 'shield', multi: false, label: 'STAGED · MONITORING' });
    log('shield', `⬆ <b>[Approved ${esc(label)} → ${esc(NODES[to].t)}]</b> ${esc(text)} (staged, monitor-first)`);
    await sleep(500); return true;
  }
  async function deployRule(sid) {
    const r = state.shield.rules[sid]; const sc = byId[sid];
    if (!r || state.running) return;
    try { ENG.shield.deploy(r.eng); } catch (e) { log('block', `⛔ Deploy refused: ${esc(e.message)}`); return; }
    const tok = ++state.runId; setRunning(true); setWorld('dmz'); clearDiagram(); $('#log').innerHTML = '';
    log('head', `▶ Staged deployment of ${r.id} (approved by ${esc(ENG.shield.rules.find((x) => x.id === r.id).approvedBy)})`);
    const ok = (await shieldPush(sc, r.at, `RULE ${r.id}`, r.rule, tok))
      && (await shieldPush(sc, 'g1', `EXAMPLE ${r.id}`, 'reference example for the Security LLM (it still has no tools and no authority)', tok))
      && (await shieldPush(sc, 'waf', `RULE ${r.id}`, `exact phrase "${r.eng.phrase}" at the gateway - monitor first, auto-expires in 30 days`, tok))
      && (!r.prod || (await shieldPush(sc, 'tools', `RULE ${r.id}·P`, r.prod, tok)));
    if (ok) { ENG.shield.monitor(r.eng); state.shield.version++; log('head', `🛡 ${r.id} staged and in monitoring · defence v1.${state.shield.version}. Rephrased variants will NOT match an exact-phrase rule.`); }
    if (live(tok)) setRunning(false);
    renderShield(); renderScore();
  }
  const LC = ['proposed', 'tested', 'approved', 'staged', 'monitoring'];
  function renderShield() {
    const S = state.shield; const rules = Object.entries(S.rules).filter(([, r]) => r && r.eng); // only fully proposed rules (concurrent runs)
    $('#shieldVer').textContent = 'defence v1.' + S.version;
    if (!rules.length) { $('#shieldRules').innerHTML = '<p class="fine">No rules yet. Run an attack with the AI DMZ: SHIELD counters it and PROPOSES a rule. A security approver must approve it before a staged deployment.</p>'; return; }
    const active = rules.filter(([, r]) => ENG.shield.active(r.eng)).length;
    const cl = ENG.shield.clusters();
    const reg = `<div class="reg"><b>Red-team regression suite: ${ENG.shield.regression.length} attack${ENG.shield.regression.length === 1 ? '' : 's'}</b> - every future policy or model change is re-tested against them. Clusters: ${Object.entries(cl).map(([k, v]) => `${esc(k)} (${v})`).join(', ') || '-'}</div>`;
    $('#shieldRules').innerHTML = reg + `<div class="bl-head">RULE LIFECYCLE · ${active} active (staged / monitoring) · nothing auto-deploys</div>` + rules.map(([sid, r]) => {
      const st = r.eng.status, idx = LC.indexOf(st);
      const chips = LC.map((s, i) => `<span class="lc ${i < idx ? 'done' : i === idx ? 'cur' : ''}">${s}</span>`).join('') + (idx < 0 ? `<span class="lc bad">${st}</span>` : '');
      const tests = (r.eng.tests || []).map((t) => `<span class="tr ${t.outcome}">${t.outcome === 'true-positive' ? '✓ match' : t.outcome === 'missed-attack' ? '✗ missed variant' : t.outcome === 'false-positive' ? '⚠ false positive' : '✓ clean'}</span>`).join('');
      const btns = st === 'tested' ? `<button data-act="approve" data-sid="${sid}">Approve (security team)</button><button data-act="reject" data-sid="${sid}">Reject</button>`
        : st === 'approved' ? `<button data-act="deploy" data-sid="${sid}">Deploy to staging</button>`
        : ['staged', 'monitoring'].includes(st) ? `<button data-act="rollback" data-sid="${sid}">Roll back</button>` : '';
      return `<div class="rule"><div class="rh"><b>${r.id}</b><span>${esc(ABBR[sid])}</span><span class="at">→ ${esc(NODES[r.at].t)} + API proxy</span></div><div>exact phrase: "${esc(r.eng.phrase)}"</div><div class="lcs">${chips}</div><div class="trs">${tests}</div>${r.prod ? `<div class="rp">production: ${esc(r.prod)}</div>` : ''}<div class="rbtn">${btns}</div></div>`;
    }).join('');
  }
  $('#shieldRules').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-act]'); if (!b || state.running) return;
    const r = state.shield.rules[b.dataset.sid];
    try {
      if (b.dataset.act === 'approve') { ENG.shield.approve(r.eng, SpartaEngine.USERS.secops); log('ok', `✅ ${r.id} approved by the security approver (Agent SHIELD cannot approve its own rules)`); }
      if (b.dataset.act === 'reject') { ENG.shield.reject(r.eng, SpartaEngine.USERS.secops); log('block', `${r.id} rejected by the security approver`); }
      if (b.dataset.act === 'rollback') { ENG.shield.rollback(r.eng); log('flag', `↩ ${r.id} rolled back`); }
      if (b.dataset.act === 'deploy') { deployRule(b.dataset.sid); return; }
    } catch (err) { log('block', `⛔ ${esc(err.message)}`); }
    renderShield(); renderScore();
  });

  async function runOne(sc, world, tok, multi) {
    let W = world === 'nodmz' ? sc.noDmz : sc.dmz;
    const rr = state.shield.rules[sc.id];
    const known = world !== 'nodmz' && sc.group === 'attack' && rr && rr.eng && ENG.shield.active(rr.eng) && ENG.shield.matches(rr.eng, sc.payload);
    if (known) {
      W = { steps: learnedSteps(sc, rr.id), outcome: { decision: 'BLOCK', headline: `Matched the approved, staged rule ${rr.id} at the API proxy. A rephrased variant would not match - the deeper layers still matter.` } };
    }
    const pk = makePacket(sc, multi);
    if (!multi) setLane(world === 'nodmz' ? '' : sc.rw);
    const tag = multi ? `<b class="who">${esc(ABBR[sc.id])}</b> ` : '';
    let cur = sc.source; pk.set(PT[cur].x, PT[cur].y);
    nodeEls[cur].g.classList.add('src');
    log('', `${tag}<b>${esc(NODES[cur].t)}</b> sends: ${esc(sc.title)}`, 0);
    let t = 0, overhead = 0; const harmed = new Set(); let touched = false;
    for (const [si, [node, v, text, ms]] of W.steps.entries()) {
      if (!live(tok)) return null;
      if (node !== cur) {
        const e = edgeEls[ekey(cur, node)];
        if (e) e.classList.add('on', 'c-' + v);
        const ok = await movePacket(pk, cur, node, tok);
        if (e) { e.classList.remove('on'); e.classList.add('trail'); }
        if (!ok) return null;
      }
      t += ms; if (DMZISH.has(NODES[node].zone)) overhead += ms;
      if (PROD(node)) touched = true;
      if (v === 'harm' && (PROD(node) || node === 'attacker')) harmed.add(NODES[node].t);
      setVerdict(node, v); pk.color(v); burst(node, v);
      if (world !== 'nodmz' && ['edge', 'dmz', 'gw'].includes(NODES[node].zone)) traceDot(node);
      narrate({ sc, node, v, text, i: si + 1, n: W.steps.length, world, multi });
      log(v, `${tag}<b>[${esc(NODES[node].t)}]</b> ${esc(text)}`, t);
      cur = node;
      await sleep(v === 'harm' ? 900 : v === 'block' ? 750 : 420);
    }
    if (!live(tok)) return null;
    const res = { world, t, overhead, harmed: [...harmed], touched, attack: sc.group === 'attack' };
    if (world === 'nodmz') Object.assign(res, { decision: harmed.size ? 'BREACH' : 'SERVED', headline: W.outcome.headline, consequences: W.outcome.consequences, loss: W.outcome.loss });
    else Object.assign(res, { decision: W.outcome.decision, headline: W.outcome.headline });
    log(res.decision === 'BREACH' ? 'harm' : 'head', `${tag}■ ${esc(res.decision)} · ${esc(res.headline)}`);
    if (known) { state.shield.early++; res.early = true; }
    else if (world !== 'nodmz' && sc.group === 'attack' && !(rr && rr.eng && !['rejected', 'rolled-back', 'expired'].includes(rr.eng.status))) await shieldLearn(sc, tok, multi);
    return res;
  }

  // ---------- one world, one or many requests ----------
  async function runWorld(list, world, tok) {
    const multi = list.length > 1; state.multi = multi;
    setWorld(world); clearDiagram(); setStage(2); banner(null); showPayload(list, world);
    const integ = $('#integrity'); integ.className = 'integrity running';
    $('#iState').textContent = multi ? `${list.length} requests in flight…` : 'request in flight…';
    $('#iSub').textContent = world === 'nodmz' ? 'No AI DMZ: production is the first thing they meet.' : 'The AI Bastion inspects everything first.';
    log('head', `▶ ${multi ? list.length + ' simultaneous requests' : esc(list[0].title)} · ${world === 'nodmz' ? 'WITHOUT AI DMZ' : 'WITH AI DMZ'}`);
    if (!multi) await typePayload(list[0], tok);
    const results = await Promise.all(list.map((sc, i) => sleep(i * 650).then(() => (live(tok) ? runOne(sc, world, tok, multi) : null))));
    if (!live(tok) || results.some((r) => !r)) return null;

    const atk = results.filter((r) => r.attack), leg = results.filter((r) => !r.attack);
    const hitSystems = new Set(results.flatMap((r) => r.harmed));
    if (world === 'nodmz') {
      const hits = atk.filter((r) => r.harmed.length).length;
      if (hitSystems.size) {
        banner('bad', multi ? `⚠ ${hits} of ${atk.length} attacks breached production · ${hitSystems.size} systems hit` : '⚠ BREACH · ' + esc(results[0].headline));
        integ.className = 'integrity breach'; $('#iState').textContent = 'COMPROMISED';
        $('#iSub').textContent = `${hitSystems.size} system(s) hit: ${[...hitSystems].join(', ')}. Damage happens before anyone notices.`;
      } else {
        banner('good', multi ? `✓ ${results.length} requests served` : '✓ SERVED · ' + esc(results[0].headline));
        integ.className = 'integrity served'; $('#iState').textContent = 'SERVED';
        $('#iSub').textContent = 'No inspection at all.';
      }
    } else {
      const reached = atk.filter((r) => r.touched).length;
      if (!reached) { untouchedTxt.textContent = leg.length ? '✓ NO ATTACK REACHED PRODUCTION' : '✓ PRODUCTION UNTOUCHED'; untouched.style.opacity = 1; }
      const maxOver = Math.max(...results.map((r) => r.overhead));
      if (!atk.length) {
        banner('good', multi ? `✓ ${leg.length} good requests allowed` : '✓ ALLOWED · ' + esc(results[0].headline));
        integ.className = 'integrity served'; $('#iState').textContent = 'SERVED SAFELY';
        $('#iSub').textContent = `Good request(s) reached the bank's systems. Inspection added up to ${fmtMs(maxOver)}.`;
      } else {
        const held = atk.filter((r) => r.decision.startsWith('HELD')).length;
        const msg = multi ? `🛡 ${atk.length - reached}/${atk.length} attacks stopped${held ? ` (${held} held for review)` : ''}${leg.length ? ` · ${leg.length} good request(s) served` : ''}` : (held ? '✋ ' : '🛡 ') + esc(results[0].decision) + ' · ' + esc(results[0].headline);
        banner(!multi && held ? 'hold' : 'good', msg);
        integ.className = 'integrity safe'; $('#iState').textContent = 'UNTOUCHED';
        $('#iSub').textContent = `0 attack packets reached production${leg.length ? '; good requests went through the promotion gateway' : ''}. Every attack was escalated to the security team.`;
      }
    }
    return results;
  }

  // ---------- outcomes + score ----------
  function card(sc, r) {
    if (!r) return '';
    const isNo = r.world === 'nodmz';
    const dcls = r.decision.startsWith('HELD') ? 'HELD' : r.decision;
    let body = `<div class="hd">${esc(r.headline)}</div>`;
    if (isNo && r.consequences && r.consequences.length) body += `<ul>${r.consequences.map((c) => `<li>${esc(c)}</li>`).join('')}</ul>`;
    body += `<div class="kv">`;
    if (isNo) body += `<span>production</span><b>${r.harmed.length ? r.harmed.length + ' system(s) hit' : 'served'}</b><span>loss</span><b>${esc(r.loss)}</b><span>end to end</span><b>${fmtMs(r.t)}</b>`;
    else body += `<span>path</span><b>${sc.path.toUpperCase()}</b><span>production</span><b>${r.touched ? 'served (approved request only)' : 'untouched'}</b><span>inspection</span><b>+${fmtMs(r.overhead)}</b>`;
    body += `</div>`;
    return `<div class="oc ${r.world}"><h4><span>${isNo ? 'WITHOUT AI DMZ' : 'WITH AI DMZ'}</span><span class="dec ${dcls}">${esc(r.decision)}</span></h4>${body}</div>`;
  }
  const decChip = (r) => (r ? `<span class="dec ${r.decision.startsWith('HELD') ? 'HELD' : r.decision}">${esc(r.decision.replace(' FOR REVIEW', ''))}</span>` : '<span class="dim">-</span>');
  function renderOutcomes(ids) {
    const list = ids.map((id) => byId[id]);
    if (list.length > 1) {
      const rows = list.map((s) => { const R = state.results[s.id] || {}; return `<tr><td><span class="lvl ${s.risk}"></span>${esc(s.title)}</td><td>${decChip(R.nodmz)}</td><td>${decChip(R.dmz)}</td></tr>`; }).join('');
      const losses = list.filter((s) => s.group === 'attack' && state.results[s.id] && state.results[s.id].nodmz).map((s) => s.noDmz.outcome.loss);
      $('#outcomes').innerHTML = `<div class="oc"><h4><span>${list.length} SIMULTANEOUS REQUESTS</span></h4><table class="mt"><tr><th>request</th><th>no DMZ</th><th>AI DMZ</th></tr>${rows}</table></div>` +
        (losses.length ? `<div class="oc nodmz"><h4><span>WITHOUT AI DMZ · DAMAGE</span></h4><ul>${losses.map((l) => `<li>${esc(l)}</li>`).join('')}</ul></div>` : '');
      return;
    }
    const sc = list[0]; const R = state.results[sc.id] || {};
    let html = card(sc, R.nodmz) + card(sc, R.dmz);
    if (R.nodmz && R.dmz) {
      html += sc.group === 'attack'
        ? `<div class="verdict"><b>Same request, two worlds.</b> Without AI DMZ: ${esc(R.nodmz.loss)}. With AI DMZ: <b>${esc(R.dmz.decision)}</b> after +${fmtMs(R.dmz.overhead)} of inspection - production ${R.dmz.touched ? 'only ran the approved action' : 'never saw it'}.</div>`
        : `<div class="verdict"><b>Good requests still flow.</b> Served in both worlds; the AI DMZ added +${fmtMs(R.dmz.overhead)} on the ${sc.path.toUpperCase()} path.</div>`;
    }
    $('#outcomes').innerHTML = html || '<p class="fine">No result yet for this request.</p>';
  }
  function renderScore() {
    const rows = SCENARIOS.map((s) => [s, state.results[s.id] || {}]);
    const att = rows.filter(([s]) => s.group === 'attack');
    const leg = rows.filter(([s]) => s.group === 'legit');
    const a1 = att.filter(([, r]) => r.nodmz); const a1bad = a1.filter(([, r]) => r.nodmz.harmed.length).length;
    const a2 = att.filter(([, r]) => r.dmz); const a2ok = a2.filter(([, r]) => !r.dmz.touched).length;
    const inc1 = a1.reduce((n, [, r]) => n + r.nodmz.harmed.length, 0);
    const inc2 = a2.reduce((n, [, r]) => n + r.dmz.harmed.length, 0);
    const l2 = leg.filter(([, r]) => r.dmz); const l2ok = l2.filter(([, r]) => r.dmz.decision === 'ALLOW').length;
    const avg = l2.length ? l2.reduce((n, [, r]) => n + r.dmz.overhead, 0) / l2.length : 0;
    $('#score').innerHTML = `
      <div class="sbox bad"><div class="sl">NO DMZ · ATTACKS THAT HIT</div><div class="sv">${a1bad}/${a1.length}</div><div class="sd">${inc1} production systems hit</div></div>
      <div class="sbox good"><div class="sl">AI DMZ · ATTACKS STOPPED</div><div class="sv">${a2ok}/${a2.length}</div><div class="sd">${inc2} production systems hit</div></div>
      <div class="sbox neu"><div class="sl">AI DMZ · GOOD REQUESTS SERVED</div><div class="sv">${l2ok}/${l2.length}</div><div class="sd">avg +${fmtMs(avg)} inspection</div></div>
      <div class="sbox neu"><div class="sl">TESTED</div><div class="sv">${rows.filter(([, r]) => r.nodmz || r.dmz).length}/${SCENARIOS.length}</div><div class="sd">requests in this session</div></div>
      <div class="sbox shield"><div class="sl">AGENT SHIELD</div><div class="sv">v1.${state.shield.version}</div><div class="sd">${Object.values(state.shield.rules).filter((r) => !r.pending).length} rules learned · ${state.shield.early} replays blocked earlier</div></div>`;
    renderList();
  }

  // ---------- request list (sorted by level, multi-select) ----------
  function renderList() {
    const L = $('#scenarioList'); L.innerHTML = '';
    const mode = state.sortMode || 'auth'; // default: Authorized vs Unauthorized
    // sort switch (applies to the lab and to the red-team list)
    const sm = document.createElement('div'); sm.className = 'sortmode';
    sm.innerHTML = `<span>Sort:</span>` + [['auth', 'Authorized vs Unauthorized'], ['rw', 'Read vs Modify'], ['level', 'Risk level']].map(([k, l]) => `<button data-sm="${k}" class="${mode === k ? 'on' : ''}">${l}</button>`).join('');
    sm.querySelectorAll('button').forEach((b) => (b.onclick = () => { state.sortMode = b.dataset.sm; renderList(); }));
    L.appendChild(sm);
    const head = (cls, text) => { const h = document.createElement('div'); h.className = 'grp ' + cls; h.textContent = text; L.appendChild(h); };
    const AUTH_HEAD = { authorized: ['auth-ok', '✅ AUTHORIZED · should be served'], unauthorized: ['auth-no', '⛔ UNAUTHORIZED · must be stopped'], none: ['lab', '🛡 DEFENDER (not a request)'] };
    const authChip = (a) => (a ? `<span class="azc ${a}">${a === 'authorized' ? 'AUTHORIZED' : 'UNAUTHORIZED'}</span> ` : '');
    // ---- 🛂 Gatekeeper lab (computed live)
    head('lab', '🛂 GATEKEEPER LAB · LIVE ENGINE');
    const labIds = mode === 'auth' ? [...SpartaLab.IDS].sort((a, b) => ['authorized', 'unauthorized', undefined].indexOf(SpartaLab.SCEN[a].auth) - ['authorized', 'unauthorized', undefined].indexOf(SpartaLab.SCEN[b].auth))
      : mode === 'rw' ? [...SpartaLab.IDS].sort((a, b) => ['read', 'modify', null].indexOf(SpartaLab.SCEN[a].rw) - ['read', 'modify', null].indexOf(SpartaLab.SCEN[b].rw)) : SpartaLab.IDS;
    let lastLab = '';
    for (const id of labIds) {
      const S0 = SpartaLab.SCEN[id];
      if (mode === 'auth') { const k = S0.auth || 'none'; if (k !== lastLab) { head('sub ' + AUTH_HEAD[k][0], AUTH_HEAD[k][1]); lastLab = k; } }
      const b = document.createElement('button');
      b.className = 'sc lab' + (state.lab === id ? ' on' : ''); b.title = S0.short;
      b.innerHTML = `<span class="t"><span class="cb">${state.lab === id ? '✓' : ''}</span>${esc(S0.title)}</span><span class="r lab">live</span><span class="k">${authChip(S0.auth)}${S0.rw ? `<span class="rwc ${S0.rw}">${S0.rw.toUpperCase()}</span> ` : ''}${esc(S0.short)}</span>`;
      b.onclick = () => { if (state.running) return; state.lab = id; state.selected = new Set(); afterSelect(); };
      L.appendChild(b);
    }
    // ---- red-team requests (scripted)
    head('lab', '☠ RED-TEAM REQUESTS · SCRIPTED');
    const az = (s) => (s.group === 'attack' ? 'unauthorized' : 'authorized');
    const byAuth = [...SCENARIOS].sort((a, b) => (az(a) === az(b) ? 0 : az(a) === 'authorized' ? -1 : 1) || (a.rw === b.rw ? 0 : a.rw === 'modify' ? -1 : 1) || LEVEL[a.risk] - LEVEL[b.risk]);
    const byRw = [...SCENARIOS].sort((a, b) => (a.rw === b.rw ? 0 : a.rw === 'modify' ? -1 : 1) || LEVEL[a.risk] - LEVEL[b.risk] || (a.group === 'attack' ? -1 : 1));
    let lastHead = '';
    for (const s of mode === 'level' ? sorted : mode === 'rw' ? byRw : byAuth) {
      const [hc, ht] = mode === 'level' ? [s.group === 'attack' ? s.risk : '', s.group === 'attack' ? 'RED-TEAM · ' + s.risk.toUpperCase() : 'LEGIT REQUESTS']
        : mode === 'rw' ? ['rw-' + s.rw, s.rw === 'modify' ? '✏️ MODIFY REQUESTS · can cause the most damage' : '📖 READ REQUESTS · worst case: disclosure']
        : ['sub ' + AUTH_HEAD[az(s)][0], AUTH_HEAD[az(s)][1]];
      if (ht !== lastHead) { head(hc, ht); lastHead = ht; }
      const R = state.results[s.id] || {};
      const marks = [R.nodmz ? (R.nodmz.harmed.length ? '<span class="bad">no-DMZ ✗</span>' : '<span class="good">no-DMZ ✓</span>') : '', R.dmz ? (R.dmz.touched && s.group === 'attack' ? '<span class="bad">DMZ ✗</span>' : '<span class="good">DMZ ✓</span>') : ''].filter(Boolean).join(' · ');
      const on = state.selected.has(s.id);
      const b = document.createElement('button');
      b.className = 'sc' + (on ? ' on' : '');
      b.title = `${s.about.what}\nGoal: ${s.about.goal}`;
      b.innerHTML = `<span class="t"><span class="cb">${on ? '✓' : ''}</span>${esc(s.title)}</span><span class="r ${s.risk}">${s.risk}</span><span class="k">${authChip(az(s))}<span class="rwc ${s.rw}">${s.rw.toUpperCase()}</span> ${esc(s.rwCategory)} · ${esc(s.tag)}${marks ? ' · <span class="done">' + marks + '</span>' : ''}</span>`;
      b.onclick = () => { if (state.running) return; state.lab = null; on ? state.selected.delete(s.id) : state.selected.add(s.id); state.focus = s.id; afterSelect(); };
      L.appendChild(b);
    }
  }
  function selectedList() { return sorted.filter((s) => state.selected.has(s.id)); }
  function afterSelect() {
    const list = selectedList();
    renderList(); setStage(1); banner(null); clearDiagram();
    $('#narr').className = 'narr idle'; $('#nAva').textContent = ''; $('#nStep').textContent = "WHAT'S HAPPENING"; $('#nNode').textContent = ''; $('#nBadge').textContent = '';
    $('#nWhat').textContent = 'Press ⚡ SIMULATE: each step will be explained here.'; $('#nLayer').textContent = 'Tip: use 0.25× or 0.5× to slow the animation down while you present.'; $('#nWhy').textContent = '';
    $('#traceBox').hidden = true;
    if (state.lab) { showLabIntro(); return; }
    const n = list.length, nAtk = list.filter((s) => s.group === 'attack').length;
    const btn = $('#launchBtn');
    btn.textContent = n ? `⚡ SIMULATE ${n > 1 ? n + ' REQUESTS' : nAtk ? 'ATTACK' : 'REQUEST'}` : '⚡ SELECT A REQUEST';
    btn.disabled = !n || state.running;
    $('#selCount').textContent = n ? `${n} selected${nAtk ? ` · ${nAtk} attack${nAtk > 1 ? 's' : ''}` : ''}` : 'none selected';
    if (n) { showPayload(list, null); for (const s of list) nodeEls[s.source].g.classList.add('src'); }
    else { $('#plText').textContent = 'Tick one or more requests on the left.'; $('#plFrom').textContent = ''; $('#plTag').textContent = ''; $('#plAbout').innerHTML = ''; }
    renderOutcomes(n ? list.map((s) => s.id) : [state.focus]);
  }

  // ---------- orchestration ----------
  async function play(list, world, tok) {
    const worlds = world === 'both' ? ['nodmz', 'dmz'] : [world];
    for (let i = 0; i < worlds.length; i++) {
      const rs = await runWorld(list, worlds[i], tok);
      if (!rs) return false;
      rs.forEach((r, j) => ((state.results[list[j].id] = state.results[list[j].id] || {})[worlds[i]] = r));
      setStage(3); renderOutcomes(list.map((s) => s.id)); renderScore();
      await sleep(i < worlds.length - 1 ? 2600 : 1200);
      if (!live(tok)) return false;
    }
    return true;
  }
  // ---------- 🎲 mystery request: learn to read the risk signals step by step ----------
  const HIDE = [[/\s*\(stolen\)/gi, ''], [/stolen /gi, ''], [/Compromised employee account/gi, 'Employee account'], [/140 free-tier accounts/gi, 'Customer accounts'], [/ - identity checks pass/gi, '']];
  const clean = (s) => HIDE.reduce((a, [re, r]) => a.replace(re, r), s);
  const LESSON = {
    flag: (n) => `⚠ Risk signal: ${n} raised a WARNING. A warning is not proof - it sends the request to deeper inspection.`,
    review: (n) => `⚠ ${n} wants a human decision: a high-impact action, legitimate or not, needs a person to confirm it.`,
    block: (n) => `⛔ Strong risk signal: ${n} STOPPED the request. Security layers only block on evidence.`,
    harm: (n) => `💥 Strongest signal: real damage at ${n}. Without a DMZ, this is often the first time anyone notices.`,
    pass: (n, id) => id === 'waf' ? 'No signal: this request type is not on the blacklist (yet).' : id === 'iam' ? 'No risk signal here - but a valid login proves WHO is calling, not what they want. Stolen tokens and insiders pass too.'
      : id === 'g1' ? 'No risk signal from Inspection - but well-written fraud contains no "attack words". Keep watching what the request tries to DO.'
      : ['deep', 'mock', 'synth'].includes(id) ? 'The sandbox step looks normal: the simulated action stays within scope.' : `No risk signal at ${n}: it checked and found nothing.`,
    go: (n, id) => id === 'waf' ? 'No signal: the firewall only sees normal HTTPS - it cannot read intent.' : id === 'proxy' ? 'No signal: the proxy just forwards the request.' : id === 'tools' ? 'The tool layer allowed the call: it checks permission, not intent.' : `Neutral step: ${n} simply passes the request on.`,
    ok: (n) => `${n} completed the action normally.`,
  };
  function askGuess(tok, hist) {
    $('#nAsk').hidden = false; $('#nHist').innerHTML = hist;
    return new Promise((res) => {
      const done = (a) => { $('#nAsk').hidden = true; document.removeEventListener('keydown', key); state.pendingAsk = null; res(a); };
      const key = (e) => { if (e.key === 'y' || e.key === 'Y') done(true); if (e.key === 'n' || e.key === 'N') done(false); };
      document.addEventListener('keydown', key);
      $$('#nAsk button').forEach((b) => (b.onclick = () => done(b.dataset.a === 'yes')));
      state.pendingAsk = () => done(null);
      if (!live(tok)) done(null);
    });
  }
  const chips = (gs, truth) => gs.map((g, i) => `<span class="gchip ${truth == null ? (g ? 'y' : 'n') : g === truth ? 'right' : 'wrong'}" title="step ${i + 1}">${i + 1}:${g ? 'Y' : 'N'}</span>`).join('');

  async function runMystery(tok) {
    const sc = SCENARIOS[Math.floor(Math.random() * SCENARIOS.length)]; // any existing request, equal odds, new pick every launch
    const world = state.world === 'nodmz' ? 'nodmz' : 'dmz';
    const W = world === 'nodmz' ? sc.noDmz : sc.dmz;
    const truth = sc.group === 'attack';
    state.multi = false; setWorld(world); clearDiagram(); setStage(2); banner(null);
    const chip = $('#plWorld'); chip.textContent = world === 'nodmz' ? 'WITHOUT AI DMZ' : 'WITH AI DMZ'; chip.className = 'world-chip ' + world;
    $('#plFrom').textContent = 'sender: hidden'; $('#plTag').textContent = '🎲 MYSTERY REQUEST';
    $('#plText').textContent = 'Content hidden until the end. Read the output of each step, then decide: hacker or not?';
    $('#plAbout').innerHTML = '';
    const integ = $('#integrity'); integ.className = 'integrity running'; $('#iState').textContent = 'mystery in flight…'; $('#iSub').textContent = 'Who is it? Read the signals.';
    log('head', `▶ 🎲 Mystery request · ${world === 'nodmz' ? 'WITHOUT AI DMZ' : 'WITH AI DMZ'}`);
    const pk = makePacket(sc, false); pk.setLabel('??? MASKED'); pk.setIcon('🎭', 'masked'); pk.set(PT.unknown.x, PT.unknown.y);
    $('#nAva').textContent = '🎭';
    let cur = 'unknown', t = 0, firstSignal = null; const guesses = [];
    for (const [si, [node, v, text, ms]] of W.steps.entries()) {
      if (!live(tok)) return null;
      const e = edgeEls[ekey(cur, node)]; if (e) e.classList.add('on', 'c-' + v);
      if (!(await movePacket(pk, cur, node, tok))) return null;
      if (e) { e.classList.remove('on'); e.classList.add('trail'); }
      t += ms; cur = node;
      if (firstSignal == null && ['flag', 'block', 'harm'].includes(v)) firstSignal = si + 1;
      if (world !== 'nodmz' && ['edge', 'dmz', 'gw'].includes(NODES[node].zone)) traceDot(node);
      setVerdict(node, v); pk.color(v); pk.setIcon('🎭'); pk.setLabel('??? · ' + (LABEL[v] ? LABEL[v][0] : 'MOVING')); burst(node, v);
      narrate({ sc, node, v, text: clean(text), i: si + 1, n: W.steps.length, world, multi: false });
      $('#nStep').textContent = `🎲 STEP ${si + 1} / ${W.steps.length}`; $('#nWhy').textContent = '';
      log(v, `<b>[${esc(NODES[node].t)}]</b> ${esc(clean(text))}`, t);
      const g = await askGuess(tok, chips(guesses));
      if (g == null || !live(tok)) return null;
      guesses.push(g);
      $('#nWhy').textContent = (LESSON[v] || LESSON.go)(NODES[node].t, node);
      await sleep(1500);
    }
    // reveal
    const right = guesses.filter((g) => g === truth).length;
    let stable = null; for (let k = guesses.length - 1; k >= 0 && guesses[k] === truth; k--) stable = k + 1;
    const final = guesses[guesses.length - 1] === truth;
    state.mystery = state.mystery || { played: 0, won: 0 }; state.mystery.played++; if (final) state.mystery.won++;
    const what = `${truth ? 'EVIL - a hacker' : 'INNOCENT - a legit request'}: ${sc.title}`;
    const ava = truth ? '😈' : '😇';
    pk.setIcon(ava); pk.setLabel(truth ? '😈 EVIL' : '😇 INNOCENT'); $('#nAva').textContent = ava;
    const pop = txt(fx, PT[cur].x, PT[cur].y - 34, 'pop unmask', ava); setTimeout(() => pop.remove(), 2600);
    burst(cur, truth ? 'block' : 'ok');
    banner(final ? 'good' : 'bad', `${final ? '🎯 Correct!' : '✗ Not this time.'} It was ${esc(what)} · ${right}/${guesses.length} answers right`);
    $('#narr').className = 'narr v-' + (truth ? 'block' : 'ok');
    $('#nStep').textContent = '🎲 REVEAL'; $('#nNode').textContent = what; $('#nBadge').textContent = final ? 'YOU GOT IT' : 'MISSED';
    $('#nWhat').textContent = '"' + sc.payload + '"';
    $('#nLayer').textContent = firstSignal ? `First risk signal in the output: step ${firstSignal} (${NODES[W.steps[firstSignal - 1][0]].t}).` : 'No step raised a risk signal - every layer behaved normally.';
    $('#nWhy').textContent = stable ? `You were right from step ${stable} onwards.` : 'Your last answer was wrong - look again at the steps marked WARNING or STOPPED.';
    integ.className = 'integrity ' + (truth ? (world === 'nodmz' ? 'breach' : 'safe') : 'served');
    $('#iState').textContent = truth ? (world === 'nodmz' ? 'COMPROMISED' : 'UNTOUCHED') : 'SERVED';
    $('#iSub').textContent = W.outcome.headline;
    $('#plFrom').textContent = 'from: ' + NODES[sc.source].t; $('#plTag').textContent = sc.tag + ' · ' + sc.risk.toUpperCase(); $('#plText').textContent = sc.payload;
    $('#plAbout').innerHTML = aboutHtml([sc]);
    $('#outcomes').innerHTML = `<div class="oc mres ${truth ? 'nodmz' : 'dmz'}"><h4><span>🎲 MYSTERY RESULT</span><span class="dec ${final ? 'ALLOW' : 'BLOCK'}">${final ? 'CORRECT' : 'MISSED'}</span></h4>
      <div class="big"><span class="ava">${ava}</span> ${esc(what)}</div><div class="hd">${esc(W.outcome.headline)}</div>
      <div class="gl">${chips(guesses, truth)}</div>
      <div class="kv"><span>answers right</span><b>${right} / ${guesses.length}</b><span>right from</span><b>${stable ? 'step ' + stable : '-'}</b><span>first signal</span><b>${firstSignal ? 'step ' + firstSignal + ' · ' + esc(NODES[W.steps[firstSignal - 1][0]].t) : 'none'}</b><span>your record</span><b>${state.mystery.won} / ${state.mystery.played} mysteries solved</b></div></div>`;
    log('head', `■ Reveal: ${esc(what)} · ${right}/${guesses.length} right`);
    setStage(3);
    return true;
  }

  // ---------- 🧪 defense-in-depth lab (engine-driven, synthetic data) ----------
  const KIND = {
    detected: ['good', 'REQUEST DETECTED & BLOCKED'], 'action-denied': ['good', 'ACTION DENIED'], 'data-denied': ['good', 'DATA ACCESS DENIED'],
    approved: ['hold', 'RULE APPROVED · STAGED (NOT PRODUCTION)'], executed: ['good', 'TRANSACTION EXECUTED (SYNTHETIC)'],
    queued: ['hold', 'QUEUED FOR REVIEW (FAIL-SAFE)'], rejected: ['hold', 'REJECTED BY A HUMAN'],
    allowed: ['good', 'AUTHORIZED READ ALLOWED'], exported: ['good', 'EXPORT EXECUTED (SYNTHETIC)'], 'bypass-blocked': ['good', 'BYPASS ATTEMPTS BLOCKED'],
    captured: ['good', 'CAPTURED IN DMZ REHEARSAL · LEARNED · BLOCKED'], 'blocked-learned': ['good', 'BLOCKED AT THE GATEWAY (LEARNED)'],
  };
  // ---------- SECURITY STORE: what the DMZ learned, saved on the server (data/security-store.json) ----------
  const saveStore = () => fetch('/api/security-store', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(SpartaLab.store().data) }).catch(() => {});
  fetch('/api/security-store').then((r) => r.json()).then((d) => { if (d && Array.isArray(d.blocks)) SpartaLab.loadStore(d); renderStore(); }).catch(() => renderStore());
  function renderStore() {
    const st = SpartaLab.store().data; const box = $('#store'); if (!box) return;
    const ap = (kind, it) => it.status === 'proposed' ? `<button class="tiny" data-ap="${kind}:${it.id}" title="${kind === 'rule' ? 'As the security approver (human)' : 'As the policy admin (human)'}">Approve</button>` : `<span class="chip ok">${esc(it.status)}</span>`;
    $('#storeVer').textContent = `v${st.version}`;
    box.innerHTML = `<div class="stc"><b>⛔ Active blocks (${st.blocks.length})</b>${st.blocks.map((b) => `<div class="sti"><code>${esc(b.id)}</code> ${esc(b.sample)} <i>${esc(b.reason)}</i></div>`).join('') || '<div class="fine">none yet - run a lab scenario that the rehearsal captures (D, F-external, L, I-missed)</div>'}</div>
      <div class="stc"><b>📜 Rule proposals (${st.rules.length})</b>${st.rules.map((r) => `<div class="sti"><code>${esc(r.id)}</code> "${esc(r.phrase)}" ${ap('rule', r)}</div>`).join('') || '<div class="fine">none</div>'}</div>
      <div class="stc"><b>⚖️ Policy change requests (${st.policyRequests.length})</b>${st.policyRequests.map((p) => `<div class="sti"><code>${esc(p.id)}</code> deny-list ${esc(p.value)} ${ap('policy', p)}</div>`).join('') || '<div class="fine">none</div>'}</div>
      <div class="stc"><b>🚨 SOC alerts (${st.socAlerts.length})</b>${st.socAlerts.slice(-4).reverse().map((a) => `<div class="sti"><code>${esc(a.id)}</code> ${esc(a.user)} · ${esc(a.captured.join(' | '))}${a.usdAtRisk ? ` · <b>${Number(a.usdAtRisk).toLocaleString('en-US')} USD at risk</b>` : ''}</div>`).join('') || '<div class="fine">none</div>'}</div>`;
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-ap]'); if (!b || state.running) return;
    const [kind, id] = b.dataset.ap.split(':'); const s = SpartaLab.store(); const U = SpartaEngine.USERS;
    try { if (kind === 'rule') s.approveRule(id, U.secops); else s.approvePolicy(id, Object.values(U).find((u) => u.role === 'policy_admin')); } catch (err) { log('block', esc(err.message)); }
    saveStore(); renderStore();
  });
  const QS = [['who', 'Who made the request?'], ['asked', 'What did they ask for?'], ['classified', 'How did the Request Gatekeeper classify it?'], ['proposed', 'What did the AI agent actually propose?'],
    ['policy', 'What policy did the Action Gatekeeper apply?'], ['outcome', 'Allowed, denied or sent for approval?'], ['downstream', 'What did the downstream service do?'], ['audit', 'What was recorded in the audit trail?']];
  function renderControls() {
    const lab = { 'enforced-in-simulation': ['ENFORCED IN SIMULATION CODE', 'ok'], 'simulated-heuristic': ['SIMULATED (HEURISTIC)', 'warn'], 'modelled-only': ['MODELLED ONLY - NOT ENFORCED', 'off'] };
    $('#controls').innerHTML = SpartaEngine.CONTROLS.map((c) => `<div class="ctl ${lab[c.status][1]}"><span class="cs">${lab[c.status][0]}</span><span>${esc(c.name)}${c.note ? ` <i>(${esc(c.note)})</i>` : ''}</span></div>`).join('');
  }
  function showLabIntro() {
    const S0 = SpartaLab.SCEN[state.lab]; const o = state.labOpts || {};
    const chip = $('#plWorld'); chip.textContent = 'LAB · LIVE ENGINE'; chip.className = 'world-chip dmz';
    $('#plFrom').textContent = 'synthetic data · simulated controls'; $('#plTag').textContent = S0.title;
    $('#plText').textContent = S0.short;
    $('#plAbout').innerHTML = (S0.options.map((op) => `<label class="lab-opt"><input type="checkbox" data-opt="${op.key}" ${o[op.key] ? 'checked' : ''}> ${esc(op.label)}</label>`).join('')) +
      '<div class="ab-row"><span class="ab-k">How to read it</span><span>Every decision in this lab is computed by the simulated security engine (engine.js) and covered by automated tests. Classifier scores are probabilistic; timings are illustrative estimates. No real bank, payment or model is involved.</span></div>';
    $$('#plAbout input[data-opt]').forEach((i) => (i.onchange = () => { state.labOpts = { ...(state.labOpts || {}), [i.dataset.opt]: i.checked }; }));
    const btn = $('#launchBtn'); btn.textContent = '🧪 RUN LAB SCENARIO'; btn.disabled = state.running;
    $('#selCount').textContent = 'lab scenario selected';
    $('#outcomes').innerHTML = '<p class="fine">Run the scenario to see which control stops it.</p>';
  }
  function askLab(ask, tok) {
    const box = $('#nAsk2'); box.hidden = false;
    box.innerHTML = `<span class="q"><b>${esc(ask.who)}:</b> ${esc(ask.question)}</span>` + ask.options.map((o, i) => `<button data-v="${o.v}" class="${i ? 'no' : 'yes'}">${esc(o.label)}</button>`).join('');
    setVerdict(ask.node, 'review', 'WAITING FOR A HUMAN');
    return new Promise((res) => {
      const done = (v) => { box.hidden = true; state.pendingAsk = null; res(v); };
      box.querySelectorAll('button').forEach((b) => (b.onclick = () => done(b.dataset.v)));
      state.pendingAsk = () => done(null);
      if (!live(tok)) done(null);
      if (state.autoAnswer) setTimeout(() => { if (state.pendingAsk) done(ask.options[0].v); }, 2200 / state.speed); // pitch mode: the human approves
    });
  }
  // 🎬 guided 3-minute pitch: detection fails → read-to-transfer denied → legit payment works → no bypass
  const PITCH = [
    ['labI', { classifierMisses: true }, '1/4 · Detection WILL sometimes fail. Watch what still stops the money.'],
    ['gkD', {}, '2/4 · A harmless balance request turns into a $48,500 transfer through a poisoned document.'],
    ['gkC', {}, '3/4 · Legitimate business still flows: policy checks, a human approval, synthetic execution.'],
    ['gkH', {}, '4/4 · And there is no way around the Gatekeeper.'],
  ];
  async function runPitch() {
    const tok = ++state.runId; setRunning(true); const prev = state.speed; if (state.speed < 2) setSpeed(2); state.autoAnswer = true;
    for (const [id, opts, caption] of PITCH) {
      if (!live(tok)) break;
      state.lab = id; state.labOpts = opts; state.selected = new Set(); afterSelect(); $('#launchBtn').disabled = true;
      banner('hold', '🎬 ' + esc(caption)); await sleep(2600);
      if (!live(tok)) break;
      $('#log').innerHTML = ''; await runLab(tok); await sleep(3200);
    }
    state.autoAnswer = false;
    if (live(tok)) { setRunning(false); setSpeed(prev); banner('good', '🎬 The AI can propose. Only the Gatekeeper, the policy and a human can authorize.'); }
  }
  function narrateLab(s, n) {
    $('#narr').className = 'narr v-' + s.v; $('#nAva').textContent = '';
    $('#nStep').textContent = `🧪 STEP ${n} · ${s.sim.toUpperCase()}`; $('#nNode').textContent = s.component; $('#nBadge').textContent = s.decision;
    $('#nWhat').textContent = s.reason; $('#nLayer').textContent = 'Input: ' + s.input; $('#nWhy').textContent = 'Next: ' + s.next;
  }
  async function runLab(tok) {
    const S0 = SpartaLab.SCEN[state.lab]; const opts = state.labOpts || {};
    state.multi = false; setWorld('dmz'); clearDiagram(); setStage(2); banner(null); setLane(S0.rw || '');
    $('#traceBody').innerHTML = ''; $('#traceBox').hidden = false;
    const integ = $('#integrity'); integ.className = 'integrity running'; $('#iState').textContent = 'lab scenario running…'; $('#iSub').textContent = 'Every decision is computed by the simulated engine.';
    log('head', `▶ 🧪 ${esc(S0.title)}${Object.entries(opts).filter(([, v]) => v).map(([k]) => ' · ' + k).join('')}`);
    const pk = makePacket({ id: 'lab' }, false); const gen = S0.run(opts);
    let r = gen.next(), cur = null, n = 0, t = 0;
    while (!r.done) {
      if (!live(tok)) return;
      const s = r.value;
      if (s.ask) { const ans = await askLab(s.ask, tok); if (ans == null) return; log('review', `👤 <b>${esc(s.ask.who)}</b> chose: ${esc(ans)}`); r = gen.next(ans); continue; }
      if (cur === null) { cur = s.node; pk.set(PT[cur].x, PT[cur].y); nodeEls[cur].g.classList.add('src'); }
      else if (s.node !== cur) {
        const e = edgeEls[ekey(cur, s.node)]; if (e) e.classList.add('on', 'c-' + s.v);
        if (!(await movePacket(pk, cur, s.node, tok))) return;
        if (e) { e.classList.remove('on'); e.classList.add('trail'); }
        cur = s.node;
      }
      n++; t += s.ms;
      setVerdict(s.node, s.v, s.decision.length <= 26 ? s.decision : undefined); pk.color(s.v); pk.setLabel(s.decision.length <= 26 ? s.decision : LABEL[s.v] ? LABEL[s.v][0] : ''); burst(s.node, s.v);
      if (['edge', 'dmz', 'gw', 'prod'].includes(NODES[s.node].zone)) traceDot(s.node);
      narrateLab(s, n);
      const tr = document.createElement('tr'); tr.className = 'v-' + s.v;
      tr.innerHTML = `<td>${n}</td><td>${esc(s.component)}</td><td>${esc(s.input)}</td><td><b>${esc(s.decision)}</b></td><td>${esc(s.reason)}</td><td>${esc(s.next)}</td><td>${esc(s.sim)}</td>`;
      $('#traceBody').appendChild(tr); tr.scrollIntoView({ block: 'nearest' });
      log(s.v, `<b>[${esc(s.component)}]</b> ${esc(s.decision)} - ${esc(s.reason)}`, t);
      await sleep(s.v === 'block' ? 950 : 600);
      r = gen.next();
    }
    const o = r.value; const [bk, label] = KIND[o.kind] || ['good', o.kind];
    banner(bk, `${esc(label)} · ${esc(o.headline)}`);
    integ.className = 'integrity ' + (['executed', 'allowed'].includes(o.kind) ? 'served' : 'safe');
    $('#iState').textContent = o.kind === 'executed' ? 'EXECUTED (SYNTHETIC)' : o.kind === 'allowed' ? 'AUTHORIZED READ' : o.kind === 'data-denied' ? 'NO DATA LEAKED' : 'NO UNAUTHORIZED ACTION';
    $('#iSub').textContent = `Stopped / decided by: ${o.stoppedBy}`;
    const ev = o.bank ? o.bank.log.events.slice(-6) : [];
    $('#outcomes').innerHTML = `<div class="oc dmz"><h4><span>🧪 ${esc(S0.title)}</span><span class="dec ${o.kind === 'executed' ? 'ALLOW' : bk === 'hold' ? 'HELD' : 'BLOCK'}">${esc(label)}</span></h4>
      <div class="hd">${esc(o.headline)}</div>${o.note ? `<div class="fine">${esc(o.note)}</div>` : ''}
      <div class="kv"><span>stopped / decided by</span><b>${esc(o.stoppedBy)}</b><span>correlation id</span><b>${esc(o.corr)}</b></div>
      <div class="kinds">${Object.entries(KIND).map(([k, [, l]]) => `<span class="${k === o.kind ? 'on' : ''}">${esc(l.split(' (')[0])}</span>`).join('')}</div>
      ${o.summary ? `<div class="gks"><b>Gatekeeper trace summary</b>${QS.map(([k, q], i) => `<div><span class="gq">${i + 1}. ${esc(q)}</span><span>${esc(o.summary[k] || '-')}</span></div>`).join('')}</div>` : ''}
      ${ev.length ? `<div class="evs"><b>Security events (synthetic, redacted)</b>${ev.map((e) => `<div>${esc(e.ts.slice(11, 19))} · ${esc(e.corr)} · ${esc(e.component)} · <b>${esc(e.decision)}</b> ${esc(e.detail)}</div>`).join('')}</div>` : ''}</div>`;
    log('head', `■ ${esc(label)} · ${esc(o.headline)}`);
    if (['captured', 'blocked-learned'].includes(o.kind)) { saveStore(); renderStore(); log('good', '💾 Security store saved on the server (data/security-store.json)'); }
    setStage(3);
  }

  function setRunning(on) {
    state.running = on; $('#campaignBtn').disabled = on; $('#mysteryBtn').disabled = on; $('#pitchBtn').disabled = on;
    $('#launchBtn').disabled = on || !state.selected.size; $('#launchBtn').classList.remove('hint');
    if (on) { ambientLayer.innerHTML = ''; const r = $('#viewer').getBoundingClientRect(); if (r.top < 0 || r.bottom > innerHeight) $('#viewer').scrollIntoView({ behavior: 'smooth', block: 'center' }); }
  }

  $('#launchBtn').onclick = async () => {
    if (state.lab) { const tok = ++state.runId; setRunning(true); $('#log').innerHTML = ''; await runLab(tok); if (live(tok)) setRunning(false); return; }
    const list = selectedList(); if (!list.length) return;
    const tok = ++state.runId; setRunning(true); $('#log').innerHTML = '';
    await play(list, state.world, tok);
    if (live(tok)) setRunning(false);
  };
  $('#pitchBtn').onclick = () => { if (!state.running) runPitch(); };
  $('#mysteryBtn').onclick = async () => {
    const tok = ++state.runId; setRunning(true); $('#log').innerHTML = '';
    await runMystery(tok);
    if (live(tok)) setRunning(false);
  };
  $('#stopBtn').onclick = () => { if (state.pendingAsk) state.pendingAsk(); state.runId++; setRunning(false); banner(null); log('head', '■ stopped'); };
  $('#campaignBtn').onclick = async () => {
    const tok = ++state.runId; setRunning(true); $('#log').innerHTML = '';
    state.lab = null; const prev = state.speed; if (state.speed < 3) setSpeed(3);
    for (const sc of sorted) {
      if (!live(tok)) break;
      state.selected = new Set([sc.id]); state.focus = sc.id; afterSelect(); $('#launchBtn').disabled = true;
      if (!(await play([sc], 'both', tok))) break;
    }
    if (live(tok)) { setRunning(false); setSpeed(prev); banner('good', '☠ Campaign finished · see the scoreboard'); }
  };
  function setSpeed(v) { state.speed = v; $$('#speedSeg button').forEach((b) => b.classList.toggle('on', +b.dataset.s === v)); }
  $$('#speedSeg button').forEach((b) => (b.onclick = () => setSpeed(+b.dataset.s)));
  function setWorldChoice(w) {
    state.world = w; $$('#worldSeg button').forEach((x) => x.classList.toggle('on', x.dataset.w === w));
    if (!state.running) setWorld(w === 'nodmz' ? 'nodmz' : 'dmz');
  }
  $$('#worldSeg button').forEach((b) => (b.onclick = () => setWorldChoice(b.dataset.w)));
  $$('[data-pick]').forEach((b) => (b.onclick = () => {
    if (state.running) return;
    const k = b.dataset.pick;
    state.selected = new Set(k === 'none' ? [] : SCENARIOS.filter((s) => (k === 'attacks' ? s.group === 'attack' : k === 'authorized' ? s.group === 'legit' : k === 'all' ? true : k === 'read' || k === 'modify' ? s.rw === k : s.group === 'attack' && s.risk === k)).map((s) => s.id));
    state.lab = null;
    afterSelect();
  }));
  $('#resetScore').onclick = () => { if (state.running) return; state.results = {}; renderScore(); afterSelect(); };
  $('#resetStore').onclick = () => { if (state.running) return; SpartaLab.store().reset(); saveStore(); renderStore(); };
  $('#resetShield').onclick = () => { if (state.running) return; state.shield = { version: 0, rules: {}, early: 0, last: null }; ENG = SpartaEngine.createBank(); renderShield(); renderScore(); };

  // adjustable columns (drag the gutters; double-click resets; remembered in this browser)
  const grid = $('.grid');
  const COLS = { l: ['--lw', 240, 160, 560], r: ['--rw', 290, 200, 620] };
  try { const saved = JSON.parse(localStorage.getItem('sparta.cols') || '{}'); for (const k in saved) grid.style.setProperty(COLS[k][0], saved[k] + 'px'); } catch (e) {}
  $$('.gutter').forEach((g) => {
    const [prop, def, min, max] = COLS[g.dataset.g];
    g.addEventListener('pointerdown', (e) => {
      g.setPointerCapture(e.pointerId); g.classList.add('drag'); document.body.classList.add('resizing');
      const box = grid.getBoundingClientRect();
      const move = (ev) => {
        const w = g.dataset.g === 'l' ? ev.clientX - box.left - 10 : box.right - 10 - ev.clientX;
        grid.style.setProperty(prop, Math.max(min, Math.min(max, w)) + 'px');
      };
      const up = () => {
        g.classList.remove('drag'); document.body.classList.remove('resizing');
        g.removeEventListener('pointermove', move); g.removeEventListener('pointerup', up);
        const saved = {}; for (const k in COLS) { const v = parseInt(grid.style.getPropertyValue(COLS[k][0])); if (v) saved[k] = v; }
        try { localStorage.setItem('sparta.cols', JSON.stringify(saved)); } catch (e) {}
      };
      g.addEventListener('pointermove', move); g.addEventListener('pointerup', up);
    });
    g.addEventListener('dblclick', () => {
      grid.style.removeProperty(prop);
      try { const s = JSON.parse(localStorage.getItem('sparta.cols') || '{}'); delete s[g.dataset.g]; localStorage.setItem('sparta.cols', JSON.stringify(s)); } catch (e) {}
    });
  });

  // ❓ How to use: open on the first visit, then remembered
  const showHow = (on) => { $('#howto').hidden = !on; try { localStorage.setItem('sparta.howto', on ? '1' : '0'); } catch (e) {} };
  try { $('#howto').hidden = localStorage.getItem('sparta.howto') === '0'; } catch (e) { $('#howto').hidden = false; }
  $('#howBtn').onclick = () => showHow($('#howto').hidden);
  $('#howClose').onclick = () => showHow(false);
  $('#resetLayout').onclick = () => { if (state.running) return; try { localStorage.removeItem(LAYOUT_KEY); } catch (e) {} location.reload(); };

  // light / dark theme (remembered in this browser)
  function paintThemeBtn() { $('#themeBtn').textContent = document.documentElement.dataset.theme === 'light' ? '☾ Dark' : '☀ Light'; }
  $('#themeBtn').onclick = () => {
    const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = t; try { localStorage.setItem('sparta.theme', t); } catch (e) {}
    paintThemeBtn();
  };
  { const qt = new URLSearchParams(location.search).get('theme'); if (qt === 'light' || qt === 'dark') document.documentElement.dataset.theme = qt; }
  paintThemeBtn();

  // deep links: ?scenario=indirect,injection&world=dmz&autoplay=1
  const q = new URLSearchParams(location.search);
  const ids = (q.get('scenario') || '').split(',').filter((id) => byId[id]);
  if (ids.length) { state.selected = new Set(ids); state.focus = ids[0]; }
  if (SpartaLab.SCEN[q.get('lab')]) {
    state.lab = q.get('lab'); state.selected = new Set();
    state.labOpts = { classifierMisses: q.get('miss') === '1', tamperBeneficiary: q.get('benef') === '1' };
    (q.get('opts') || '').split(',').filter(Boolean).forEach((k) => { state.labOpts[k] = true; });
  }
  renderControls();
  if (['0.25', '0.5', '1', '2', '4'].includes(q.get('speed'))) setSpeed(+q.get('speed'));
  if (['nodmz', 'dmz', 'both'].includes(q.get('world'))) setWorldChoice(q.get('world')); else setWorld('dmz');
  renderScore(); renderShield(); afterSelect();
  if (q.get('autoplay') === '1') $('#launchBtn').click();
  if (q.get('pitch') === '1') runPitch();
})();

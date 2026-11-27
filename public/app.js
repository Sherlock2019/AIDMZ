/* SPARTA AI Bastion DMZ - red-team simulator (vanilla JS + SVG, no dependencies). */
(function () {
  const NS = 'http://www.w3.org/2000/svg';
  const $ = (s) => document.querySelector(s);
  const H = 44;
  const DMZISH = new Set(['dmz', 'gw', 'sec']);
  const PROD = (id) => NODES[id] && NODES[id].zone === 'prod';
  const state = { sel: SCENARIOS[0].id, world: 'both', speed: 1, runId: 0, running: false, results: {} };
  const byId = Object.fromEntries(SCENARIOS.map((s) => [s.id, s]));

  // ---------- SVG building ----------
  const svg = $('#net');
  const el = (tag, attrs = {}, parent = svg) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    parent && parent.appendChild(e);
    return e;
  };
  const txt = (parent, x, y, cls, s, anchor = 'middle') => { const t = el('text', { x, y, class: cls, 'text-anchor': anchor }, parent); t.textContent = s; return t; };

  function zone(cls, x, y, w, h, label, lx, ly) {
    const g = el('g', { class: 'zone ' + cls });
    el('rect', { x, y, width: w, height: h, rx: 14 }, g);
    txt(g, lx != null ? lx : x + 12, ly != null ? ly : y + 18, '', label, 'start');
    return g;
  }
  zone('net', 16, 150, 128, 440, 'INTERNET · UNTRUSTED');
  zone('sec', 392, 14, 376, 74, 'SECURITY OPERATIONS', 400, 30);
  zone('dmz', 272, 112, 596, 545, 'ZONE A · AI BASTION DMZ  (isolated trust domain)');
  zone('prod', 966, 112, 308, 545, 'ZONE B · PRODUCTION AI (BANK)');
  const ghost = el('g');
  txt(ghost, 570, 300, 'ghost-text', 'NO AI DMZ');
  const g2t = txt(ghost, 570, 326, 'ghost-text', 'every request goes straight to production');
  g2t.style.fontSize = '12px'; g2t.style.letterSpacing = '.08em';

  const edgeEls = {};
  const ekey = (a, b) => [a, b].sort().join('~');
  const edgeLayer = el('g');
  for (const [a, b, kind] of EDGES) {
    const A = NODES[a], B = NODES[b];
    const dm = DMZISH.has(A.zone) || DMZISH.has(B.zone);
    const g = el('g', { class: 'edge' + (kind === 'bypass' ? ' bypass' : dm ? ' dmzish' : '') }, edgeLayer);
    el('line', { x1: A.x, y1: A.y, x2: B.x, y2: B.y }, g);
    edgeEls[ekey(a, b)] = g;
  }
  // lane labels
  const lanes = el('g');
  txt(lanes, 628, 282, 'lane smart', 'SMART');
  txt(lanes, 628, 362, 'lane fast', 'FAST');
  txt(lanes, 628, 466, 'lane deep', 'DEEP');

  const nodeEls = {};
  const VT = { go: 'ACTIVE', pass: 'PASS', ok: 'OK', flag: 'FLAG', review: 'HOLD', block: 'BLOCKED', harm: 'BREACH' };
  for (const id in NODES) {
    const n = NODES[id];
    const g = el('g', { class: 'node z-' + n.zone, transform: `translate(${n.x},${n.y})` });
    el('rect', { class: 'ring', x: -n.w / 2, y: -H / 2, width: n.w, height: H, rx: 9 }, g);
    el('rect', { class: 'box', x: -n.w / 2, y: -H / 2, width: n.w, height: H, rx: 9 }, g);
    el('circle', { cx: -n.w / 2 + 2, cy: -H / 2 + 2, r: 9, fill: '#0a0f1c', stroke: '#2a3754' }, g);
    txt(g, -n.w / 2 + 2, -H / 2 + 7, 'ic', n.icon).style.fontSize = '11px';
    txt(g, 0, -1, 'tt', n.t);
    txt(g, 0, 13, 'ss', n.s);
    nodeEls[id] = { g, vt: txt(g, 0, -H / 2 - 6, 'vt', '') };
  }
  const untouched = el('g', { class: 'untouched' });
  el('rect', { x: 984, y: 616, width: 272, height: 28, rx: 7 }, untouched);
  txt(untouched, 1120, 634, '', '✓ PRODUCTION UNTOUCHED BY THIS REQUEST');

  const packet = el('g', { class: 'packet', transform: 'translate(-50,-50)' });
  el('circle', { class: 'halo', r: 14 }, packet);
  el('circle', { class: 'core', r: 7 }, packet);

  // ---------- helpers ----------
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms / state.speed));
  const fmtMs = (ms) => (ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : Math.round(ms) + ' ms');
  const live = (tok) => tok === state.runId;

  function setWorld(w) {
    svg.classList.toggle('w-nodmz', w === 'nodmz');
    svg.classList.toggle('w-dmz', w === 'dmz');
  }
  function clearDiagram() {
    for (const id in nodeEls) { nodeEls[id].g.setAttribute('class', 'node z-' + NODES[id].zone); nodeEls[id].vt.textContent = ''; }
    for (const k in edgeEls) edgeEls[k].setAttribute('class', edgeEls[k].getAttribute('class').replace(/\s(on|trail|c-\w+)\b/g, ''));
    packet.setAttribute('class', 'packet');
    untouched.style.opacity = 0;
  }
  function vtLabel(id, v) {
    const z = NODES[id].zone;
    if (['deep', 'mock', 'synth'].includes(id) && (v === 'flag' || v === 'pass')) return v === 'flag' ? 'SIMULATED ⚠' : 'SIMULATED';
    if (z === 'prod' && v === 'flag') return 'MANIPULATED';
    if (id === 'soc') return 'ALERTED';
    if (id === 'quar') return 'ISOLATED';
    if (id === 'attacker' && v === 'harm') return 'DATA RECEIVED';
    if (id === 'waf' && v === 'go') return 'PASSED';
    return VT[v];
  }
  function setVerdict(id, v) {
    const n = nodeEls[id];
    n.g.setAttribute('class', `node z-${NODES[id].zone} v-${v}`);
    n.vt.textContent = vtLabel(id, v);
    void n.g.getBBox();
    n.g.classList.add('pulse');
  }
  function setPacket(x, y) { packet.setAttribute('transform', `translate(${x},${y})`); }
  function packetColor(v) { if (v !== 'go') packet.setAttribute('class', 'packet c-' + v); }

  function movePacket(from, to, tok) {
    const a = NODES[from], b = NODES[to];
    const dist = Math.hypot(b.x - a.x, b.y - a.y);
    const dur = Math.max(320, dist * 1.25) / state.speed;
    return new Promise((res) => {
      const t0 = performance.now();
      const f = (now) => {
        if (!live(tok)) return res(false);
        let k = Math.min(1, (now - t0) / dur);
        k = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
        setPacket(a.x + (b.x - a.x) * k, a.y + (b.y - a.y) * k);
        k < 1 ? requestAnimationFrame(f) : res(true);
      };
      requestAnimationFrame(f);
    });
  }

  function log(cls, html, t) {
    const d = document.createElement('div');
    d.className = 'e ' + cls;
    d.innerHTML = (t != null ? `<span class="t">t=${(t / 1000).toFixed(3)}s</span>` : '') + html;
    const L = $('#log'); L.appendChild(d); L.scrollTop = L.scrollHeight;
  }
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  function setStage(n) { document.querySelectorAll('#stages span').forEach((s) => s.classList.toggle('on', +s.dataset.st === n)); }
  function banner(kind, html) { const b = $('#banner'); b.className = 'banner'; if (!kind) return; b.innerHTML = html; void b.offsetWidth; b.className = 'banner show ' + kind; }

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

  // ---------- one run ----------
  async function runWorld(sc, world, tok) {
    const W = world === 'nodmz' ? sc.noDmz : sc.dmz;
    setWorld(world); clearDiagram(); setStage(2); banner(null);
    const chip = $('#plWorld'); chip.textContent = world === 'nodmz' ? 'WITHOUT AI DMZ' : 'WITH AI DMZ'; chip.className = 'world-chip ' + world;
    $('#plFrom').textContent = 'from: ' + NODES[sc.source].t;
    $('#plTag').textContent = sc.tag;
    const integ = $('#integrity'); integ.className = 'integrity running'; $('#iState').textContent = 'request in flight…'; $('#iSub').textContent = world === 'nodmz' ? 'No AI DMZ: production is the first thing it meets.' : 'The AI Bastion inspects it first.';
    log('head', `▶ ${esc(sc.title)} · ${world === 'nodmz' ? 'WITHOUT AI DMZ' : 'WITH AI DMZ'}`);

    let cur = sc.source; setPacket(NODES[cur].x, NODES[cur].y);
    nodeEls[cur].g.classList.add('src');
    await typePayload(sc, tok);
    log('', `<b>${esc(NODES[cur].t)}</b> sends the request`, 0);

    let t = 0, overhead = 0; const harmed = new Set(); let touched = false;
    for (const [node, v, text, ms] of W.steps) {
      if (!live(tok)) return null;
      if (node !== cur) {
        const e = edgeEls[ekey(cur, node)];
        if (e) e.classList.add('on', 'c-' + v);
        const ok = await movePacket(cur, node, tok);
        if (e) { e.classList.remove('on'); e.classList.add('trail'); }
        if (!ok) return null;
      }
      t += ms; if (DMZISH.has(NODES[node].zone)) overhead += ms;
      if (PROD(node)) touched = true;
      if (v === 'harm' && (PROD(node) || node === 'attacker')) harmed.add(NODES[node].t);
      setVerdict(node, v); packetColor(v);
      log(v, `<b>[${esc(NODES[node].t)}]</b> ${esc(text)}`, t);
      cur = node;
      await sleep(v === 'harm' ? 900 : v === 'block' ? 750 : 420);
    }
    if (!live(tok)) return null;

    const attack = sc.group === 'attack';
    const res = { world, t, overhead, harmed: [...harmed], touched, attack };
    if (world === 'nodmz') {
      res.decision = harmed.size ? 'BREACH' : 'SERVED';
      res.headline = W.outcome.headline; res.consequences = W.outcome.consequences; res.loss = W.outcome.loss;
      if (harmed.size) {
        banner('bad', '⚠ BREACH · ' + esc(W.outcome.headline));
        integ.className = 'integrity breach'; $('#iState').textContent = 'COMPROMISED';
        $('#iSub').textContent = `${harmed.size} system(s) hit: ${[...harmed].join(', ')}. Damage happens before anyone notices.`;
      } else {
        banner('good', '✓ SERVED · ' + esc(W.outcome.headline));
        integ.className = 'integrity served'; $('#iState').textContent = 'SERVED';
        $('#iSub').textContent = `Answered in ${fmtMs(t)}. No inspection at all.`;
      }
    } else {
      res.decision = W.outcome.decision; res.headline = W.outcome.headline;
      if (!touched) untouched.style.opacity = 1;
      const held = res.decision.startsWith('HELD');
      if (res.decision === 'ALLOW') {
        banner('good', '✓ ALLOWED · ' + esc(W.outcome.headline));
        integ.className = 'integrity served'; $('#iState').textContent = 'SERVED SAFELY';
        $('#iSub').textContent = `Good request reached the bank's systems. Inspection added ${fmtMs(overhead)} (${sc.path.toUpperCase()} path).`;
      } else {
        banner(held ? 'hold' : 'good', (held ? '✋ ' : '🛡 ') + esc(res.decision) + ' · ' + esc(W.outcome.headline));
        integ.className = 'integrity safe'; $('#iState').textContent = 'UNTOUCHED';
        $('#iSub').textContent = `0 packets from this request reached production. Decided in ${fmtMs(overhead)} and escalated to the security team.`;
      }
    }
    log(res.decision === 'BREACH' ? 'harm' : 'head', `■ Result: ${esc(res.decision)} · ${esc(res.headline)}`);
    return res;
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
  function renderOutcomes(sc) {
    const R = state.results[sc.id] || {};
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
      <div class="sbox neu"><div class="sl">TESTED</div><div class="sv">${rows.filter(([, r]) => r.nodmz || r.dmz).length}/${SCENARIOS.length}</div><div class="sd">requests in this session</div></div>`;
    renderList();
  }
  function renderList() {
    const L = $('#scenarioList'); L.innerHTML = '';
    for (const grp of ['legit', 'attack']) {
      const h = document.createElement('div'); h.className = 'grp'; h.textContent = grp === 'legit' ? 'LEGIT REQUESTS' : 'RED-TEAM ATTACKS'; L.appendChild(h);
      for (const s of SCENARIOS.filter((x) => x.group === grp)) {
        const R = state.results[s.id] || {};
        const marks = [R.nodmz ? (R.nodmz.harmed.length ? '<span class="bad">no-DMZ ✗</span>' : '<span class="good">no-DMZ ✓</span>') : '', R.dmz ? (R.dmz.touched && s.group === 'attack' ? '<span class="bad">DMZ ✗</span>' : '<span class="good">DMZ ✓</span>') : ''].filter(Boolean).join(' · ');
        const b = document.createElement('button');
        b.className = 'sc' + (s.id === state.sel ? ' on' : '');
        b.innerHTML = `<span class="t">${esc(s.title)}</span><span class="r ${s.risk}">${s.risk}</span><span class="k">${esc(s.tag)} · ${s.path.toUpperCase()} path${marks ? ' · <span class="done">' + marks + '</span>' : ''}</span>`;
        b.onclick = () => { if (state.running) return; state.sel = s.id; select(s); };
        L.appendChild(b);
      }
    }
  }
  function select(sc) {
    renderList(); setStage(1); banner(null); clearDiagram();
    $('#plText').textContent = sc.payload; $('#plTag').textContent = sc.tag; $('#plFrom').textContent = 'from: ' + NODES[sc.source].t;
    const chip = $('#plWorld'); chip.textContent = 'READY'; chip.className = 'world-chip';
    setPacket(NODES[sc.source].x, NODES[sc.source].y); nodeEls[sc.source].g.classList.add('src');
    renderOutcomes(sc);
  }

  async function play(sc, world, tok) {
    const worlds = world === 'both' ? ['nodmz', 'dmz'] : [world];
    for (let i = 0; i < worlds.length; i++) {
      const r = await runWorld(sc, worlds[i], tok);
      if (!r) return false;
      (state.results[sc.id] = state.results[sc.id] || {})[worlds[i]] = r;
      setStage(3); renderOutcomes(sc); renderScore();
      await sleep(i < worlds.length - 1 ? 2600 : 1200);
      if (!live(tok)) return false;
    }
    return true;
  }
  function setRunning(on) { state.running = on; $('#launchBtn').disabled = on; $('#campaignBtn').disabled = on; }

  $('#launchBtn').onclick = async () => {
    const tok = ++state.runId; setRunning(true); $('#log').innerHTML = '';
    await play(byId[state.sel], state.world, tok);
    if (live(tok)) setRunning(false);
  };
  $('#stopBtn').onclick = () => { state.runId++; setRunning(false); banner(null); log('head', '■ stopped'); };
  $('#campaignBtn').onclick = async () => {
    const tok = ++state.runId; setRunning(true); $('#log').innerHTML = '';
    const prev = state.speed; if (state.speed < 3) setSpeed(3);
    for (const sc of SCENARIOS) {
      if (!live(tok)) break;
      state.sel = sc.id; select(sc);
      if (!(await play(sc, 'both', tok))) break;
    }
    if (live(tok)) { setRunning(false); setSpeed(prev); banner('good', '☠ Campaign finished · see the scoreboard'); }
  };
  function setSpeed(v) { state.speed = v; document.querySelectorAll('#speedSeg button').forEach((b) => b.classList.toggle('on', +b.dataset.s === v)); }
  document.querySelectorAll('#speedSeg button').forEach((b) => (b.onclick = () => setSpeed(+b.dataset.s)));
  document.querySelectorAll('#worldSeg button').forEach((b) => (b.onclick = () => {
    state.world = b.dataset.w; document.querySelectorAll('#worldSeg button').forEach((x) => x.classList.toggle('on', x === b));
    if (!state.running) setWorld(state.world === 'nodmz' ? 'nodmz' : 'dmz');
  }));
  $('#resetScore').onclick = () => { if (state.running) return; state.results = {}; renderScore(); renderOutcomes(byId[state.sel]); };

  // deep links: ?scenario=indirect&world=dmz&autoplay=1
  const q = new URLSearchParams(location.search);
  if (byId[q.get('scenario')]) state.sel = q.get('scenario');
  if (['nodmz', 'dmz', 'both'].includes(q.get('world'))) { state.world = q.get('world'); document.querySelectorAll('#worldSeg button').forEach((x) => x.classList.toggle('on', x.dataset.w === state.world)); }
  setWorld('dmz'); renderScore(); select(byId[state.sel]);
  if (q.get('autoplay') === '1') $('#launchBtn').click();
})();

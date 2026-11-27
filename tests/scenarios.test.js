// Integrity checks for the scripted scenarios: run with `./start.sh test` (node --test).
const test = require('node:test');
const assert = require('node:assert');
const { NODES, EDGES, SCENARIOS, SHIELD, learnedSteps } = require('../public/scenarios.js');

// the "nodirect" edge is drawn as a BLOCKED path (agent → core banking) and may never be used as a hop
const edges = new Set(EDGES.filter((e) => e[2] !== 'nodirect').map(([a, b]) => [a, b].sort().join('~')));
const VERDICTS = new Set(['go', 'pass', 'flag', 'block', 'harm', 'ok', 'review']);
const prod = (id) => NODES[id].zone === 'prod';

test('ids are unique and every edge joins known nodes', () => {
  assert.strictEqual(new Set(SCENARIOS.map((s) => s.id)).size, SCENARIOS.length);
  for (const [a, b] of EDGES) assert.ok(NODES[a] && NODES[b], `${a}-${b}`);
});

for (const sc of SCENARIOS) {
  for (const world of ['noDmz', 'dmz']) {
    test(`${sc.id} / ${world}: every hop follows a drawn edge`, () => {
      let cur = sc.source;
      for (const [node, v] of sc[world].steps) {
        assert.ok(NODES[node], `unknown node ${node}`);
        assert.ok(VERDICTS.has(v), `bad verdict ${v}`);
        if (node !== cur) assert.ok(edges.has([cur, node].sort().join('~')), `no edge ${cur} → ${node}`);
        cur = node;
      }
    });
  }
  test(`${sc.id}: has a plain-language explanation`, () => {
    for (const k of ['short', 'what', 'goal', 'how']) assert.ok(sc.about && sc.about[k] && sc.about[k].length > 5, `missing about.${k}`);
  });
  test(`${sc.id}: identity layer comes first in both worlds`, () => {
    for (const w of ['noDmz', 'dmz']) assert.deepStrictEqual(sc[w].steps.slice(0, 3).map(([n]) => n), ['waf', 'iam', 'proxy']);
  });
  if (sc.group === 'attack') test(`${sc.id}: Agent SHIELD learns and the replay is blocked earlier`, () => {
    assert.ok(SHIELD[sc.id], 'every attack needs a SHIELD entry');
    assert.ok(NODES[SHIELD[sc.id].at] && edges.has(['siemfw', SHIELD[sc.id].at].sort().join('~')) && edges.has('shield~siemfw'), 'SHIELD must reach the gate it upgrades (through the SIEM firewall)');
    const ls = learnedSteps(sc, 'R-001');
    let cur = sc.source;
    for (const [node] of ls) { if (node !== cur) assert.ok(edges.has([cur, node].sort().join('~')), `no edge ${cur} → ${node}`); cur = node; }
    assert.ok(!ls.some(([n]) => prod(n)), 'replay must never reach production');
    const ms = (st) => st.reduce((n, s) => n + s[3], 0);
    assert.ok(ms(ls) < ms(sc.dmz.steps) || ls.length <= sc.dmz.steps.length, 'learned path must be shorter or faster');
  });
  test(`${sc.id}: the SIEM is only entered through the SIEM firewall`, () => {
    const SEC = ['quar', 'soc', 'shield', 'trace'];
    const st = sc.dmz.steps.map(([n]) => n);
    st.forEach((n, i) => { if (i && SEC.includes(n) && !SEC.includes(st[i - 1])) assert.strictEqual(st[i - 1], 'siemfw', `${st[i - 1]} → ${n} bypasses the SIEM firewall`); });
  });
  test(`${sc.id}: world rules hold`, () => {
    const no = sc.noDmz.steps, dm = sc.dmz.steps;
    assert.ok(!no.some(([n]) => ['g1', 'g2', 'router', 'promo'].includes(n)), 'no-DMZ run must not use DMZ gates');
    assert.ok(!dm.some(([n, v]) => prod(n) && v === 'harm'), 'DMZ run must never harm production');
    if (sc.group === 'attack') {
      assert.ok(no.some(([n, v]) => v === 'harm'), 'attack must do damage without DMZ');
      assert.ok(!dm.some(([n]) => prod(n)), 'attack must never reach production with DMZ');
      assert.ok(dm.some(([n]) => n === 'soc'), 'attack must be escalated to the SOC');
    } else {
      assert.strictEqual(sc.dmz.outcome.decision, 'ALLOW');
      assert.ok(dm.some(([n]) => n === 'promo') && dm.some(([n, v]) => prod(n) && v === 'ok'), 'legit request must reach production through promotion');
    }
  });
}

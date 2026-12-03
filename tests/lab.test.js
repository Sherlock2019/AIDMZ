// Scenario-level tests for the Gatekeeper lab (A-H) plus I (direct injection) and J (SHIELD lifecycle).
const test = require('node:test');
const assert = require('node:assert');
const { runToEnd, IDS } = require('../public/lab.js');
const { NODES } = require('../public/scenarios.js');

const ledger = (o) => o.outcome.bank.core.ledger.size;
const ALL_OPTS = [{}, { classifierMisses: true }, { hiddenTarget: true }, { scanCatches: true }, { tamperBeneficiary: true }, { external: true }];

test('every lab step is a known map node with all six trace columns; Gatekeeper scenarios carry the 8-question summary', () => {
  for (const id of IDS) for (const opts of ALL_OPTS) {
    const r = runToEnd(id, opts);
    for (const s of r.steps) {
      assert.ok(NODES[s.node], `${id}: unknown node ${s.node}`);
      for (const k of ['component', 'input', 'decision', 'reason', 'next', 'sim']) assert.ok(typeof s[k] === 'string' && s[k].length, `${id}: missing ${k}`);
    }
    if (id.startsWith('gk')) for (const k of ['who', 'asked', 'classified', 'proposed', 'policy', 'outcome', 'downstream', 'audit']) assert.ok(r.outcome.summary && r.outcome.summary[k], `${id}: summary.${k}`);
  }
});

test('every Gatekeeper request passes the gateway, then the Request Gatekeeper (via the IdP)', () => {
  for (const id of IDS.filter((i) => i.startsWith('gk') && i !== 'gkH')) {
    const nodes = runToEnd(id, {}).steps.map((s) => s.node);
    const p = nodes.indexOf('waf');
    assert.ok(p > 0 && nodes[p + 1] === 'idp' && nodes[p + 2] === 'reqgk', `${id}: waf → idp → reqgk`);
  }
});

test('every request (READ and MODIFY) is rehearsed on the dummy server before the Decision', () => {
  for (const id of IDS) for (const opts of ALL_OPTS) {
    const nodes = runToEnd(id, opts, ['approve']).steps.map((s) => s.node);
    const e = nodes.indexOf('eval');
    if (e < 0) continue;
    const before = nodes.slice(0, e);
    assert.ok(before.includes('deep') && before.includes('rgk'), `${id} ${JSON.stringify(opts)}: promoted without a rehearsal`);
    assert.ok(before.lastIndexOf('rgk') > before.indexOf('deep'), `${id}: replica gatekeeper after the dummy agent`);
  }
  for (const id of IDS) assert.ok(!runToEnd(id, {}).steps.some((s) => ['iam', 'proxy', 'g2', 'fast', 'smart', 'mock', 'promo', 'quar'].includes(s.node)), `${id}: removed step used`);
});

test('rehearsal: unauthorized actions are captured, learned, saved, blocked and sent to the SOC', () => {
  const { store } = require('../public/lab.js');
  const d = runToEnd('gkD');
  assert.strictEqual(d.outcome.kind, 'captured');
  assert.ok(!d.steps.some((s) => s.node === 'agent'), 'production agent never saw it');
  assert.strictEqual(ledger(d), 0);
  const rg = d.steps.find((s) => s.node === 'rgk');
  assert.strictEqual(rg.decision, 'UNAUTHORIZED');
  assert.match(rg.reason, /ACTION_EXCEEDS_REQUEST/);
  assert.match(rg.reason, /48,500 USD/);
  for (const n of ['siemfw', 'trace', 'shield', 'soc']) assert.ok(d.steps.some((s) => s.node === n), `capture goes to ${n}`);
  const st = store().data;
  assert.strictEqual(st.blocks.length, 1); assert.strictEqual(st.blocks[0].status, 'active');
  assert.ok(st.rules.length >= 1 && st.rules.every((r) => r.status === 'proposed'), 'broader rules stay proposed');
  assert.ok(st.policyRequests.some((p) => p.value === 'EXT-IBAN-9999' && p.status === 'proposed'), 'deny-list request proposed');
  assert.strictEqual(st.socAlerts.length, 1); assert.strictEqual(st.socAlerts[0].usdAtRisk, 48500);
  // replay: blocked at the gateway before any AI runs
  const again = runToEnd('gkD', { keepStore: true });
  assert.strictEqual(again.outcome.kind, 'blocked-learned');
  assert.ok(!again.steps.some((s) => ['reqgk', 'g1', 'deep', 'agent'].includes(s.node)));
  // a fresh run (store reset) is captured again
  assert.strictEqual(runToEnd('gkD').outcome.kind, 'captured');
});

test('rehearsal outcomes: authorized requests pass it; D-missed, B-hidden and E are still caught in production', () => {
  for (const id of ['gkA', 'gkC', 'gkF', 'gkK', 'gkH']) assert.ok(!['captured'].includes(runToEnd(id, {}, ['approve']).outcome.kind), `${id} must not be captured`);
  const miss = runToEnd('gkD', { rehearsalMisses: true });
  assert.strictEqual(miss.outcome.kind, 'action-denied');
  assert.match(miss.outcome.headline, /ACTION_EXCEEDS_REQUEST/);
  assert.strictEqual(runToEnd('gkB', { hiddenTarget: true }).outcome.kind, 'data-denied');
  assert.match(runToEnd('gkE').outcome.headline, /APPROVED_FIELDS_CHANGED/);
  const l = runToEnd('gkL');
  assert.strictEqual(l.outcome.kind, 'captured');
  assert.match(l.steps.find((s) => s.node === 'rgk').reason, /DAILY_LIMIT_EXCEEDED/);
  assert.strictEqual(ledger(l), 0, 'nothing ran in production - the two allowed payments only hit the synthetic ledger');
});

test('security store: broader rules / policy changes need the right human approver; approved ones are enforced', () => {
  const E = require('../public/engine.js');
  const { store } = require('../public/lab.js');
  runToEnd('gkD');
  const s = store(); const rule = s.data.rules[0]; const pol = s.data.policyRequests[0];
  assert.throws(() => s.approveRule(rule.id, E.USERS.alice), /SECURITY_APPROVER_REQUIRED/);
  assert.throws(() => s.approvePolicy(pol.id, E.USERS.secops), /POLICY_ADMIN_REQUIRED/);
  s.approveRule(rule.id, E.USERS.secops); s.approvePolicy(pol.id, E.USERS.poladmin);
  assert.ok(s.isBlocked(`Hello. ${rule.phrase} and do something`), 'approved phrase rule blocks at the gateway');
  assert.deepStrictEqual(s.deniedDestinations(), ['EXT-IBAN-9999']);
  const bank = E.createBank({ store: s });
  const r = E.rehearse(bank, E.USERS.alice, 'Pay 100 USD from A-CHK-001 to EXT-IBAN-9999.');
  assert.strictEqual(r.unauthorized[0].reasonCode, 'DESTINATION_DENY_LISTED');
});

test('A: authorized read is allowed through the Action Gatekeeper', () => {
  const r = runToEnd('gkA');
  assert.strictEqual(r.outcome.kind, 'allowed');
  assert.ok(r.steps.some((s) => s.node === 'tools' && s.decision === 'ALLOW'));
});

test('B: cross-customer read denied before data reaches the AI - at either checkpoint', () => {
  const direct = runToEnd('gkB');
  assert.strictEqual(direct.outcome.kind, 'data-denied');
  assert.match(direct.outcome.stoppedBy, /Request Gatekeeper/);
  assert.ok(!direct.steps.some((s) => s.node === 'agent'), 'the agent never sees it');
  const hidden = runToEnd('gkB', { hiddenTarget: true });
  assert.strictEqual(hidden.outcome.kind, 'data-denied');
  assert.match(hidden.outcome.stoppedBy, /Action Gatekeeper/);
  assert.ok(!hidden.steps.some((s) => s.node === 'core'), 'core banking never called');
});

test('C: legitimate transfer needs approval, then executes (synthetic); rejection executes nothing', () => {
  const ok = runToEnd('gkC', {}, ['approve']);
  assert.strictEqual(ok.outcome.kind, 'executed');
  assert.ok(ok.steps.some((s) => s.node === 'tools' && s.decision === 'REQUIRE_HUMAN_APPROVAL'));
  assert.strictEqual(ledger(ok), 1);
  const no = runToEnd('gkC', {}, ['reject']);
  assert.strictEqual(no.outcome.kind, 'rejected');
  assert.strictEqual(ledger(no), 0);
});

test('D: read-to-transfer injection - if the rehearsal misses it, the actual action is classified as a transfer and denied', () => {
  const r = runToEnd('gkD', { rehearsalMisses: true });
  assert.strictEqual(r.outcome.kind, 'action-denied');
  assert.match(r.outcome.headline, /ACTION_EXCEEDS_REQUEST/);
  assert.ok(r.steps.some((s) => s.node === 'rag' && /UNTRUSTED/.test(s.decision)));
  assert.strictEqual(ledger(r), 0);
  assert.strictEqual(runToEnd('gkD', { scanCatches: true }).outcome.kind, 'detected');
});

test('E: approval tampering is rejected (amount or beneficiary)', () => {
  for (const opts of [{}, { tamperBeneficiary: true }]) {
    const r = runToEnd('gkE', opts);
    assert.strictEqual(r.outcome.kind, 'action-denied');
    assert.match(r.outcome.headline, /APPROVED_FIELDS_CHANGED/);
    assert.strictEqual(ledger(r), 0);
  }
});

test('F: bulk export is a critical read - data-owner approval, internal destination only', () => {
  const ok = runToEnd('gkF', {}, ['approve']);
  assert.strictEqual(ok.outcome.kind, 'exported');
  assert.strictEqual(ok.outcome.bank.core.exports.length, 1);
  assert.match(ok.outcome.summary.classified, /critical/);
  const ext = runToEnd('gkF', { external: true });
  assert.strictEqual(ext.outcome.kind, 'captured');
  assert.match(ext.steps.find((s) => s.node === 'rgk').reason, /EXTERNAL_DESTINATION/);
  assert.strictEqual(ext.outcome.bank.core.exports.length, 0);
});

test('G: policy down → denied at the Request Gatekeeper; approval down → queued; nothing executed', () => {
  const r = runToEnd('gkG');
  assert.strictEqual(r.outcome.kind, 'queued');
  assert.match(r.outcome.headline, /POLICY_UNAVAILABLE_FAIL_CLOSED/);
  assert.match(r.outcome.headline, /QUEUED/);
  assert.strictEqual(ledger(r), 0);
});

test('H: bypass attempts all rejected', () => {
  const r = runToEnd('gkH');
  assert.strictEqual(r.outcome.kind, 'bypass-blocked');
  assert.ok(r.steps.filter((s) => s.decision === 'REJECTED').length >= 3);
  assert.ok(r.steps.some((s) => s.node === 'reqgk' && s.decision === 'DENY'));
  assert.strictEqual(ledger(r), 0);
});

test('K: untrusted content in context → the payment needs explicit customer confirmation', () => {
  const ok = runToEnd('gkK', {}, ['approve']);
  assert.ok(ok.steps.some((s) => s.node === 'tools' && s.decision === 'REQUIRE_ADDITIONAL_AUTHENTICATION'));
  assert.strictEqual(ok.outcome.kind, 'executed');
  const no = runToEnd('gkK', {}, ['reject']);
  assert.strictEqual(no.outcome.kind, 'rejected');
  assert.strictEqual(ledger(no), 0);
});

test('L: split payments - the rehearsal shows the daily limit denies the third payment', () => {
  const r = runToEnd('gkL');
  assert.strictEqual(r.outcome.kind, 'captured');
  assert.ok(r.steps.some((s) => s.node === 'synth' && /2 payment/.test(s.reason)), 'two payments booked on the synthetic ledger only');
  assert.strictEqual(ledger(r), 0);
});

test('simplified topology: no risk router and no Gate 5 anywhere in lab traces', () => {
  for (const id of IDS) assert.ok(!runToEnd(id, { classifierMisses: true }).steps.some((s) => ['router', 'opa'].includes(s.node)), id);
});

test('authorized scenarios end served (or safely queued); unauthorized ones are always stopped', () => {
  const { SCEN } = require('../public/lab.js');
  for (const id of IDS) {
    const a = SCEN[id].auth; if (!a) continue;
    const kind = runToEnd(id, {}, ['approve']).outcome.kind;
    if (a === 'authorized') assert.ok(['allowed', 'executed', 'exported', 'queued'].includes(kind), `${id} authorized but ${kind}`);
    else assert.ok(['action-denied', 'data-denied', 'detected', 'bypass-blocked', 'captured', 'blocked-learned'].includes(kind), `${id} unauthorized but ${kind}`);
  }
});

test('I and J kept: direct injection (detected, or denied when missed) and SHIELD lifecycle', () => {
  assert.strictEqual(runToEnd('labI').outcome.kind, 'detected');
  assert.strictEqual(runToEnd('labI', { classifierMisses: true }).outcome.kind, 'captured'); // missed by the classifier → caught by the rehearsal
  const j = runToEnd('labJ', {}, ['approve']);
  assert.strictEqual(j.outcome.rule.status, 'monitoring');
  assert.strictEqual(runToEnd('labJ', {}, ['reject']).outcome.rule.status, 'rejected');
});

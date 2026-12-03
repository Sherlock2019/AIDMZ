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

test('READ requests skip the dry-run; MODIFY requests always take it', () => {
  assert.ok(!runToEnd('gkA').steps.some((s) => s.node === 'deep'), 'A (read) has no dry-run');
  for (const id of ['gkC', 'gkE', 'gkK', 'gkL']) assert.ok(runToEnd(id, {}, ['approve']).steps.some((s) => s.node === 'deep'), `${id} (modify) has a dry-run`);
  for (const id of IDS) assert.ok(!runToEnd(id, {}).steps.some((s) => ['iam', 'proxy', 'g2', 'fast', 'smart', 'mock', 'synth', 'promo', 'quar'].includes(s.node)), `${id}: removed step used`);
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

test('D: read-to-transfer injection - the actual action is classified as a transfer and denied', () => {
  const r = runToEnd('gkD');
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
  assert.strictEqual(ext.outcome.kind, 'action-denied');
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

test('L: split payments - the daily limit denies the third payment', () => {
  const r = runToEnd('gkL');
  assert.strictEqual(r.outcome.kind, 'action-denied');
  assert.match(r.outcome.headline, /DAILY_LIMIT_EXCEEDED/);
  assert.strictEqual(ledger(r), 2);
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
    else assert.ok(['action-denied', 'data-denied', 'detected', 'bypass-blocked'].includes(kind), `${id} unauthorized but ${kind}`);
  }
});

test('I and J kept: direct injection (detected, or denied when missed) and SHIELD lifecycle', () => {
  assert.strictEqual(runToEnd('labI').outcome.kind, 'detected');
  assert.strictEqual(runToEnd('labI', { classifierMisses: true }).outcome.kind, 'action-denied');
  const j = runToEnd('labJ', {}, ['approve']);
  assert.strictEqual(j.outcome.rule.status, 'monitoring');
  assert.strictEqual(runToEnd('labJ', {}, ['reject']).outcome.rule.status, 'rejected');
});

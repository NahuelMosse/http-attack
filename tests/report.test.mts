import assert from 'node:assert/strict';
import test from 'node:test';
import type { Report } from '../skills/http-attack/scripts/lib/report.mjs';
import { exitCode, renderJson, renderText, summarize } from '../skills/http-attack/scripts/lib/report.mjs';
import type { Row } from '../src/lib/types.mts';

const row = (verdict: Row['verdict'], extra: Partial<Row> = {}): Row => ({
  id: `${verdict}:p:t`,
  group: 'g',
  probe: 'p',
  target: 't',
  name: 'n',
  verdict,
  got: '200',
  expected: '4xx',
  ...extra,
});
const rows = [
  row('pass'),
  row('fail', { rule: 'idor', severity: 'critical', evidence: 'e' }),
  row('fail', { rule: 'missing-allow', severity: 'low' }),
  row('not-run', { evidence: 'why' }),
  row('skipped', { evidence: 'configured' }),
  row('info'),
  row('suppressed', { was: 'fail', suppressedBy: 'by design' }),
];

test('summarize counts every verdict and failures by severity', () => {
  assert.deepEqual(summarize(rows), {
    run: 4,
    passed: 1,
    failed: 2,
    suppressed: 1,
    notRun: 1,
    skipped: 1,
    info: 1,
    bySeverity: { critical: 1, high: 0, medium: 0, low: 1 },
  });
});

test('exitCode is 1 on findings, 2 when nothing ran or something could not run, else 0', () => {
  assert.equal(exitCode(summarize(rows)), 1);
  assert.equal(exitCode(summarize([row('pass'), row('not-run')])), 2);
  assert.equal(exitCode(summarize([])), 2);
  assert.equal(exitCode(summarize([row('pass')])), 0);
});

test('renderJson lists findings by severity and fills the optional fields', () => {
  const report = JSON.parse(
    renderJson({ base: 'http://127.0.0.1:1', rows, summary: summarize(rows), unusedIgnores: [{ id: 'x', reason: 'r' }] }),
  );
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.summary.exitCode, 1);
  assert.deepEqual(report.findings, ['fail:p:t', 'fail:p:t']);
  assert.deepEqual(report.unusedIgnores, ['x']);
  assert.deepEqual(report.unusedRoutes, []);
  assert.equal(report.rows[0].rule, null);
  assert.equal(report.rows[1].rule, 'idor');
  assert.equal(report.rows[6].suppressedBy, 'by design');
});

test('renderText shows each verdict, the warnings and the totals line', () => {
  const text = renderText({ rows, summary: summarize(rows), unusedIgnores: [{ id: 'x', reason: 'r' }], unusedRoutes: ['/y'] } as Report);
  assert.match(text, /^pass\s+200/m);
  assert.match(text, /FAIL critical/);
  assert.match(text, /evidence: e/);
  assert.match(text, /NOT RUN/);
  assert.match(text, /suppressed: by design/);
  assert.match(text, /warning: the ignore "x" matched nothing/);
  assert.match(text, /warning: the route settings "\/y" matched no request/);
  assert.match(
    text,
    /4 probes run - 2 findings \(critical 1, high 0, medium 0, low 1\) - 1 suppressed - 1 not run - 1 skipped by configuration - 1 info$/,
  );
});

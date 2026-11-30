import assert from 'node:assert/strict';
import test from 'node:test';
import { contractOf, openapiProbe } from '../skills/http-attack/scripts/lib/openapi.mjs';
import type { Run } from '../skills/http-attack/scripts/lib/run.mjs';
import { tempDir, writeTemp } from './helpers/cli.mts';

const YAML = `openapi: 3.0.0
paths:
  /items:
    get:
      responses:
        '200':
          description: ok
        "404":
          description: none
    post:
      responses:
        2XX:
          description: created
  '/items/{id}':
    get:
      responses:
        200:
          description: ok
        default:
          description: any
components:
  schemas:
    Item: {}
`;

test('contractOf reads the declared statuses of a JSON document', () => {
  const ops = contractOf(JSON.stringify({ paths: { '/items': { get: { responses: { 200: {}, 404: {} } }, post: {}, parameters: [] } } }));
  assert.deepEqual(Object.keys(ops), ['GET /items', 'POST /items']);
  assert.deepEqual([...ops['POST /items']], []);
  assert.deepEqual([...ops['GET /items']], ['200', '404']);
});

test('contractOf reads paths, methods and statuses of a YAML document', () => {
  const ops = contractOf(YAML);
  assert.deepEqual(Object.keys(ops).sort(), ['GET /items', 'GET /items/{id}', 'POST /items']);
  assert.deepEqual([...ops['GET /items']], ['200', '404']);
  assert.deepEqual([...ops['POST /items']], ['2XX']);
  assert.deepEqual([...ops['GET /items/{id}']], ['200', 'default']);
});

interface FakeRow {
  verdict: string;
  // biome-ignore lint/suspicious/noExplicitAny: the fake records whatever arguments the probe reports with
  args: any[];
}
interface Seen {
  method: string;
  path: string;
  s: number;
}
const fakeRun = (seen: Seen[]) => {
  const rows: FakeRow[] = [];
  const add =
    (verdict: string) =>
    // biome-ignore lint/suspicious/noExplicitAny: the fake records whatever arguments the probe reports with
    (...args: any[]) =>
      rows.push({ verdict, args });
  return { rows, client: { seen }, notRun: add('not-run'), fail: add('fail'), pass: add('pass') } as unknown as Run & { rows: FakeRow[] };
};
const contract = (text: string) => {
  const dir = tempDir();
  writeTemp(dir, 'api.yaml', text);
  return `${dir}/api.yaml`;
};

test('openapiProbe reports an undeclared status once per operation and status', () => {
  const run = fakeRun([
    { method: 'GET', path: '/items', s: 200 },
    { method: 'GET', path: '/items', s: 500 },
    { method: 'GET', path: '/items', s: 500 },
    { method: 'GET', path: '/items/7', s: 418 },
    { method: 'POST', path: '/unknown', s: 500 },
  ]);
  openapiProbe(run, contract(YAML));
  assert.equal(run.rows.length, 1);
  assert.equal(run.rows[0].verdict, 'fail');
  assert.equal(run.rows[0].args[0], 'undocumented-status');
  assert.equal(run.rows[0].args[1].target, 'GET /items');
});

test('openapiProbe passes when every status is declared, including 2XX and default', () => {
  const run = fakeRun([
    { method: 'POST', path: '/items', s: 201 },
    { method: 'GET', path: '/items/7', s: 500 },
  ]);
  openapiProbe(run, contract(YAML));
  assert.deepEqual(
    run.rows.map((r) => r.verdict),
    ['pass'],
  );
});

test('openapiProbe does not run when the contract is unreadable, empty or unmatched', () => {
  const missing = fakeRun([]);
  openapiProbe(missing, `${tempDir()}/nope.yaml`);
  assert.match(missing.rows[0].args[1], /cannot be read/);

  const empty = fakeRun([]);
  openapiProbe(empty, contract('openapi: 3.0.0\n'));
  assert.match(empty.rows[0].args[1], /no operation found/);

  const unmatched = fakeRun([{ method: 'GET', path: '/elsewhere', s: 200 }]);
  openapiProbe(unmatched, contract(YAML));
  assert.match(unmatched.rows[0].args[1], /no response of the run matched/);
});

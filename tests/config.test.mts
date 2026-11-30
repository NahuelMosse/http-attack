import assert from 'node:assert/strict';
import { join } from 'node:path';
import test from 'node:test';
import { applyIgnores, checkIgnore, loadConfig, routeSettings, unusedRoutes } from '../skills/http-attack/scripts/lib/config.mjs';
import { UsageError } from '../skills/http-attack/scripts/lib/errors.mjs';
import type { Row } from '../src/lib/types.mts';
import { tempDir, writeTemp } from './helpers/cli.mts';

const load = (config: unknown, extra: { json?: boolean } = {}) => {
  const cwd = tempDir();
  writeTemp(cwd, 'c.json', typeof config === 'string' ? config : JSON.stringify(config));
  return loadConfig('c.json', { cwd, env: {}, ...extra });
};
const refuses = (config: unknown, pattern: RegExp) =>
  assert.throws(
    () => load(config),
    (e: Error) => e instanceof UsageError && pattern.test(e.message),
  );

test('without a file and without the default file the config is empty', () => {
  const config = loadConfig(undefined, { cwd: tempDir(), env: {} });
  assert.equal(config.path, null);
  assert.deepEqual(config.writes, []);
});

test('a missing explicit file is a usage error', () => {
  assert.throws(() => loadConfig('nope.json', { cwd: tempDir(), env: {} }), /cannot read the config file/);
});

test('the default file is read when it exists', () => {
  const cwd = tempDir();
  writeTemp(cwd, 'http-attack.config.json', '{"reads":["items"]}');
  assert.deepEqual(loadConfig(undefined, { cwd, env: {} }).reads, ['/items']);
});

test('invalid JSON and a non-object top level are refused', () => {
  refuses('{"a":', /not valid JSON/);
  refuses('[]', /top level must be an object/);
});

test('unknown keys are refused, and per-route-only keys at the top level say so', () => {
  refuses({ nope: 1 }, /unknown key "nope"/);
  refuses({ public: true }, /only allowed inside "routes"/);
});

test('a relaxing setting needs a reason and a boolean', () => {
  refuses({ routes: { '/open': { public: true } } }, /needs a non-empty "reason"/);
  refuses({ routes: { '/open': { public: 'yes', reason: 'x' } } }, /must be true or false/);
  assert.equal(load({ routes: { '/open': { public: true, reason: 'landing' } } }).routes['/open'].public, true);
});

test('settings are type checked', () => {
  refuses({ bodyLimit: 0 }, /bodyLimit must be a positive integer/);
  refuses({ invalidUtf8: 'ignore' }, /must be "reject" or "replace"/);
  refuses({ vary: 3 }, /vary must be a string/);
  refuses({ routes: { '/x': 3 } }, /must be an object/);
  refuses({ routes: { '/x': { nope: 1 } } }, /unknown setting "nope"/);
});

test('route keys are normalized to a path or "METHOD path"', () => {
  const config = load({ routes: { items: { bodyLimit: 10 }, 'post items': { bodyLimit: 20 } } });
  assert.deepEqual(Object.keys(config.routes), ['/items', 'POST /items']);
});

test('requests come from objects, strings and files, and form bodies become JSON with json', () => {
  const cwd = tempDir();
  writeTemp(cwd, 'body.json', '﻿{"from":"file"}');
  writeTemp(
    cwd,
    'c.json',
    JSON.stringify({
      writes: [
        { path: 'a', body: { x: 1 } },
        { method: 'put', path: '/b', body: '@body.json' },
        { path: '/c', body: 'k=v' },
      ],
      uniques: [{ path: '/u', body: '{"k":"v"}' }],
    }),
  );
  const config = loadConfig('c.json', { cwd, env: {}, json: true });
  assert.deepEqual(
    config.writes.map((w) => [w.method, w.path, w.body]),
    [
      ['POST', '/a', '{"x":1}'],
      ['PUT', '/b', '{"from":"file"}'],
      ['POST', '/c', '{"k":"v"}'],
    ],
  );
  assert.equal(config.uniques[0].path, '/u');
});

test('a request needs a path, and a JSON-looking body must parse', () => {
  refuses({ writes: [{}] }, /needs a "path"/);
  refuses({ writes: [{ path: '/a', body: 3 }] }, /body must be an object, a string or "@file"/);
  refuses({ writes: [{ path: '/a', body: '{"a":' }] }, /not valid JSON/);
  refuses({ writes: 3 }, /"writes" must be a list/);
});

test('searches need a path and a param', () => {
  assert.deepEqual(load({ searches: [{ path: 'find', param: 'q' }] }).searches, [{ path: '/find', param: 'q' }]);
  refuses({ searches: [{ path: '/find' }] }, /needs "path" and "param"/);
});

test('fault commands are a string or an argv, and come in pairs', () => {
  refuses({ faultCmd: 3, faultRestore: 'x' }, /must be a string/);
  refuses({ faultCmd: [], faultRestore: 'x' }, /non-empty list/);
  refuses({ faultRestore: 'docker unpause db' }, /needs "faultCmd"/);
  refuses({ faultCmd: 'docker pause db' }, /needs "faultRestore"/);
  const ok = load({ faultCmd: ['docker', 'pause', 'db'], faultRestore: 'docker unpause db' });
  assert.deepEqual(ok.faultCmd, ['docker', 'pause', 'db']);
});

test('persistDir resolves against the working directory', () => {
  const cwd = tempDir();
  writeTemp(cwd, 'c.json', '{"persistDir":"state"}');
  assert.equal(loadConfig('c.json', { cwd, env: {} }).persistDir, join(cwd, 'state'));
  refuses({ persistDir: 3 }, /"persistDir" must be a string/);
});

test('checkIgnore wants a known rule and a reason, and never a blanket not-run', () => {
  assert.doesNotThrow(() => checkIgnore('f', { id: 'idor:*', reason: 'by design' }, 0));
  assert.throws(() => checkIgnore('f', {}, 0), /needs an "id"/);
  assert.throws(() => checkIgnore('f', { id: 'idor' }, 0), /non-empty "reason"/);
  assert.throws(() => checkIgnore('f', { id: 'nope:x', reason: 'r' }, 0), /does not start with a known rule/);
  assert.throws(() => checkIgnore('f', { id: 'not-run:*', reason: 'r' }, 0), /would hide every probe/);
  assert.doesNotThrow(() => checkIgnore('f', { id: 'not-run:openapi', reason: 'r' }, 0));
});

test('routeSettings layers defaults, path keys, method keys and the command line, and records what matched', () => {
  const config = load({
    bodyLimit: 100,
    vary: 'name',
    routes: {
      '/items/{id}': { bodyLimit: 200 },
      'POST /items/{id}': { vary: 'email' },
      'GET /other': { bodyLimit: 5 },
    },
  });
  assert.deepEqual(routeSettings(config, {}, 'GET', '/items/7'), { bodyLimit: 200, vary: 'name' });
  assert.deepEqual(routeSettings(config, {}, 'post', '/items/7?x=1'), { bodyLimit: 200, vary: 'email' });
  assert.deepEqual(routeSettings(config, { bodyLimit: 1, vary: 'v' }, 'GET', '/none'), { bodyLimit: 1, vary: 'v' });
  assert.deepEqual(unusedRoutes(config), ['GET /other']);
});

test('applyIgnores marks matching findings and returns the entries that matched nothing', () => {
  const rows: Pick<Row, 'id' | 'rule' | 'verdict' | 'was' | 'suppressedBy'>[] = [
    { id: 'idor:idor-get:GET /items/{id}', rule: 'idor', verdict: 'fail' },
    { id: 'server-error:x:y', rule: 'server-error', verdict: 'fail' },
    { id: 'not-run:openapi:contract', rule: 'not-run', verdict: 'not-run' },
    { id: 'ok:a:b', verdict: 'pass' },
  ];
  const unused = applyIgnores(rows as Row[], [
    { id: 'idor', reason: 'r1' },
    { id: 'not-run:openapi', reason: 'r2' },
    { id: 'csrf:*', reason: 'r3' },
    { id: 'ok:a:b', reason: 'r4' },
  ]);
  assert.deepEqual(
    rows.map((r) => r.verdict),
    ['suppressed', 'fail', 'suppressed', 'pass'],
  );
  assert.equal(rows[0].was, 'fail');
  assert.equal(rows[0].suppressedBy, 'r1');
  assert.equal(rows[2].was, 'not-run');
  assert.deepEqual(
    unused.map((e) => e.id),
    ['csrf:*', 'ok:a:b'],
  );
});

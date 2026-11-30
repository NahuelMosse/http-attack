// Repository hygiene: tracked text files are clean, CI parses, test temp dirs are removed.

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import test from 'node:test';
import { ROOT, tempDir } from './helpers/cli.mts';

const tracked = () => execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' }).split('\0').filter(Boolean);
const TEXT = /\.(mjs|js|json|md|yml|yaml|txt|ps1|sh)$|(^|\/)(LICENSE|NOTICES\.md)$/;
// C0 controls except tab, line feed and carriage return in CRLF pairs.
const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f]|\r(?!\n)/;

test('no tracked text file contains a control character', () => {
  const dirty = tracked().filter((f) => TEXT.test(f) && existsSync(join(ROOT, f)) && CONTROL.test(readFileSync(join(ROOT, f), 'utf8')));
  assert.deepEqual(dirty, []);
});

test('ci.yml declares its jobs and validates the plugin with a pinned claude-code', () => {
  const yml = readFileSync(join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  const jobs = yml.split(/^jobs:\n/m)[1];
  assert.ok(jobs, 'jobs: present');
  const names = [...jobs.matchAll(/^ {2}([a-z-]+):$/gm)].map((m) => m[1]);
  assert.deepEqual(names, ['test', 'coverage', 'validate']);
  assert.match(yml, /@anthropic-ai\/claude-code@\d+\.\d+\.\d+ plugin validate/);
});

test('every test file runs in exactly one of test:unit and test:e2e', () => {
  const { scripts } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const filesOf = (name: string) => scripts[name].match(/tests\/[\w-]+\.test\.mts/g) ?? [];
  const all = readdirSync(join(ROOT, 'tests'))
    .filter((f) => f.endsWith('.test.mts'))
    .map((f) => `tests/${f}`)
    .sort();
  assert.deepEqual([...filesOf('test:unit'), ...filesOf('test:e2e')].sort(), all);
  assert.equal(scripts.test, 'npm run test:unit && npm run test:e2e');
});

test('ci.yml runs both test scripts', () => {
  const yml = readFileSync(join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(yml, /run: npm run test:unit$/m);
  assert.match(yml, /run: npm run test:e2e$/m);
});

test('a temp dir made by the test helpers is removed when the process exits', () => {
  const script =
    "import { tempDir, writeTemp } from './tests/helpers/cli.mts'; const d = tempDir(); writeTemp(d, 'x.txt', 'x'); console.log(d);";
  const r = spawnSync(process.execPath, ['--experimental-strip-types', '--input-type=module', '-e', script], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  const dir = r.stdout.trim();
  assert.ok(dir.includes('http-attack-test-'), r.stderr);
  assert.equal(existsSync(dir), false);
});

// A copy of the skill directory alone (npx skills add) must still carry the license.
test('the skill directory carries the same LICENSE as the repository', () => {
  assert.equal(readFileSync(join(ROOT, 'skills', 'http-attack', 'LICENSE'), 'utf8'), readFileSync(join(ROOT, 'LICENSE'), 'utf8'));
});

const filesUnder = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? filesUnder(join(dir, e.name)) : [join(dir, e.name)]));
const SCRIPTS = join(ROOT, 'skills', 'http-attack', 'scripts');

// The skill and the npm package ship the compiled sources: a change to src/ without `npm run build` would publish stale code.
test('the compiled scripts are what src/ compiles to', () => {
  const out = tempDir();
  const tsc = spawnSync(process.execPath, [join(ROOT, 'node_modules', 'typescript', 'bin', 'tsc'), '--outDir', out], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(tsc.status, 0, tsc.stdout + tsc.stderr);
  const fresh = filesUnder(out)
    .map((f) => relative(out, f))
    .sort();
  assert.deepEqual(
    filesUnder(SCRIPTS)
      .map((f) => relative(SCRIPTS, f))
      .sort(),
    fresh,
    'run npm run build: the set of compiled files differs',
  );
  const stale = fresh.filter((f) => readFileSync(join(out, f), 'utf8') !== readFileSync(join(SCRIPTS, f), 'utf8'));
  assert.deepEqual(stale, [], 'run npm run build and commit the result');
});

// A tag can be moved to other code; a commit cannot.
test('every GitHub Action is pinned to a commit SHA', () => {
  const dir = join(ROOT, '.github', 'workflows');
  const unpinned = [];
  for (const file of readdirSync(dir)) {
    for (const m of readFileSync(join(dir, file), 'utf8').matchAll(/^\s*-?\s*uses:\s*(\S+)/gm)) {
      if (!/@[0-9a-f]{40}$/.test(m[1])) unpinned.push(`${file}: ${m[1]}`);
    }
  }
  assert.deepEqual(unpinned, []);
});

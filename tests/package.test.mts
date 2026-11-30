// The npm package and the vendored skill: what is published, that the tarball installs and runs, and that the skill
// directory alone (what `npx skills add` copies) holds a working CLI.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { ALICE, attack, BOB, ITEM, ROOT, runCli, SKILL, tempDir } from './helpers/cli.mts';
import { startFixture } from './helpers/fixtures.mts';

const run = promisify(execFile);
const json = (...p: string[]) => JSON.parse(readFileSync(join(ROOT, ...p), 'utf8'));
const BIN = 'skills/http-attack/scripts/http-attack.mjs';

// npm is a .cmd shim on Windows, which only runs through a shell; every argument passed here is a plain word or a path without spaces.
const npm = (args: string[], cwd: string) =>
  run(process.platform === 'win32' ? 'npm.cmd' : 'npm', args, {
    cwd,
    encoding: 'utf8',
    shell: process.platform === 'win32',
    maxBuffer: 16 * 1024 * 1024,
  });

test('package.json is publishable and its version matches the plugin manifest', () => {
  const pkg = json('package.json');
  assert.equal(pkg.name, 'http-attack');
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.version, json('.claude-plugin', 'plugin.json').version);
  assert.deepEqual(pkg.bin, { 'http-attack': BIN });
  assert.deepEqual(pkg.exports, {
    '.': { types: './skills/http-attack/scripts/index.d.mts', default: './skills/http-attack/scripts/index.mjs' },
    './package.json': './package.json',
  });
  assert.equal(pkg.types, 'skills/http-attack/scripts/index.d.mts');
  assert.deepEqual(pkg.publishConfig, { access: 'public', provenance: true });
  assert.equal(pkg.dependencies, undefined, 'zero runtime dependencies');
  assert.match(pkg.repository.url, /^git\+https:\/\/github\.com\/NahuelMosse\/http-attack\.git$/);
});

test('the tarball holds exactly the expected files, installs into an empty project and attacks a server', async () => {
  const dest = tempDir();
  const { stdout } = await npm(['pack', '--json', '--ignore-scripts', '--pack-destination', dest], ROOT);
  const [packed] = JSON.parse(stdout.slice(stdout.indexOf('[')));
  assert.ok(existsSync(join(dest, packed.filename)), `npm reported ${packed.filename}`);
  assert.deepEqual(packed.files.map((f: { path: string }) => f.path).sort(), json('tests', 'expected-package-files.json'));

  const project = tempDir();
  writeFileSync(join(project, 'package.json'), '{"name":"consumer","private":true}');
  await npm(['install', '--no-audit', '--no-fund', '--ignore-scripts', join(dest, packed.filename)], project);
  const installed = join(project, 'node_modules', 'http-attack');
  const entry = join(installed, ...JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).bin['http-attack'].split('/'));

  const imported = await run(
    process.execPath,
    ['--input-type=module', '-e', "import('http-attack').then((m) => console.log(Object.keys(m).sort().join()))"],
    { cwd: project, encoding: 'utf8' },
  );
  assert.equal(imported.stdout.trim(), 'attack,renderJson,renderText');

  const viaShim = await npm(['exec', '--no-install', '--', 'http-attack', '--help'], project);
  assert.match(viaShim.stdout, /usage: node http-attack\.mjs/);
  const help = await runCli(['--help'], { cwd: project, entry });
  assert.equal(help.code, 0);

  const fixture = await startFixture('fixed', join(tempDir(), 'app.db'));
  try {
    const r = await attack(fixture.url, [...ALICE, ...BOB, '--write', ITEM], { cwd: project, entry });
    assert.equal(r.code, 0, r.stdout.slice(0, 2000));
    assert.deepEqual(r.findings, []);
  } finally {
    fixture.stop();
  }
});

const sourceFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sourceFiles(join(dir, e.name)) : e.name.endsWith('.mjs') ? [join(dir, e.name)] : [],
  );

test('the skill directory alone is self-contained: it runs and every import stays inside it', async () => {
  const copy = join(tempDir(), 'http-attack');
  mkdirSync(copy);
  cpSync(SKILL, copy, { recursive: true });
  const help = await runCli(['--help'], { cwd: tempDir(), entry: join(copy, 'scripts', 'http-attack.mjs') });
  assert.equal(help.code, 0);
  assert.match(help.stdout, /usage: node http-attack\.mjs/);

  const files = sourceFiles(copy);
  assert.ok(files.length > 10);
  let checked = 0;
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(
      /^\s*(?:import|export)\b[^'"\n]*?\bfrom\s+(['"])([^'"\n]+)\1|^\s*import\s+(['"])([^'"\n]+)\3|\bimport\(\s*(['"])([^'"\n]+)\5/gm,
    )) {
      const spec = m[2] ?? m[4] ?? m[6];
      checked++;
      if (spec.startsWith('node:')) continue;
      assert.ok(spec.startsWith('.'), `${relative(copy, file)} imports ${spec}: only node: builtins and relative files are allowed`);
      const target = resolve(dirname(file), spec);
      assert.ok(!relative(copy, target).startsWith('..'), `${relative(copy, file)} imports ${spec}, outside the skill directory`);
      assert.ok(existsSync(target), `${relative(copy, file)} imports ${spec}, which does not exist in the skill directory`);
    }
  }
  assert.ok(checked > 20, `found only ${checked} imports: the pattern no longer matches the sources`);
});

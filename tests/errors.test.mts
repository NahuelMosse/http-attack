import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ensure,
  errCode,
  failAt,
  HttpAttackError,
  PersistError,
  UnknownRuleError,
  UsageError,
} from '../skills/http-attack/scripts/lib/errors.mjs';
import { severityOf } from '../skills/http-attack/scripts/lib/registry.mjs';

test('every error raised on purpose derives from HttpAttackError', () => {
  for (const E of [UsageError, PersistError, UnknownRuleError]) assert.ok(new E('x') instanceof HttpAttackError);
  assert.ok(!(new PersistError('x') instanceof UsageError));
});

test('ensure and failAt throw a UsageError', () => {
  assert.doesNotThrow(() => ensure(true, 'unused'));
  assert.throws(
    () => ensure(false, 'bad flag'),
    (e) => e instanceof UsageError && e.message === 'bad flag',
  );
  assert.throws(
    () => failAt('c.json', 'nope'),
    (e) => e instanceof UsageError && e.message === 'c.json: nope',
  );
});

test('an unknown rule is an UnknownRuleError', () => {
  assert.throws(() => severityOf('nope'), UnknownRuleError);
});

test('errCode prefers the errno code over the message', () => {
  assert.equal(errCode(Object.assign(new Error('m'), { code: 'ENOENT' })), 'ENOENT');
  assert.equal(errCode(new Error('m')), 'm');
});

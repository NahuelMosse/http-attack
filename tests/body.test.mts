import assert from 'node:assert/strict';
import test from 'node:test';
import {
  caseVariant,
  formToJson,
  isJsonBody,
  pointerPath,
  splitAtField,
  stringFields,
  switchToJsonOn415,
  wire,
  withField,
  withValue,
  withValueAt,
} from '../skills/http-attack/scripts/lib/body.mjs';
import type { WriteRequest } from '../src/lib/types.mts';

const json = (body: string, extra: Partial<WriteRequest> = {}): WriteRequest => ({ method: 'POST', path: '/items', body, ...extra });

test('isJsonBody follows the body or the declared media type', () => {
  assert.equal(isJsonBody(json('{"a":1}')), true);
  assert.equal(isJsonBody(json('[1]')), true);
  assert.equal(isJsonBody(json('a=1', { contentType: 'application/vnd.api+json' })), true);
  assert.equal(isJsonBody(json('a=1')), false);
});

test('formToJson turns a form into an object of strings', () => {
  assert.deepEqual(JSON.parse(formToJson('a=1&b=x%20y')), { a: '1', b: 'x y' });
});

test('switchToJsonOn415 switches only an undeclared form that answered 415', () => {
  const form = json('a=1');
  assert.equal(switchToJsonOn415(form, 200), false);
  assert.equal(switchToJsonOn415(json('a=1', { contentType: 'text/plain' }), 415), false);
  assert.equal(switchToJsonOn415(json('{"a":1}'), 415), false);
  assert.equal(switchToJsonOn415(json('a=1'), 415, { contentType: 'application/x-www-form-urlencoded' }), false);
  assert.equal(switchToJsonOn415(form, 415), true);
  assert.deepEqual(JSON.parse(form.body), { a: '1' });
});

test('pointerPath reads JSON pointers and dotted paths', () => {
  assert.deepEqual(pointerPath('/item/email'), ['item', 'email']);
  assert.deepEqual(pointerPath('/a~1b/c~0d'), ['a/b', 'c~d']);
  assert.deepEqual(pointerPath('item.email'), ['item', 'email']);
  assert.deepEqual(pointerPath('email'), ['email']);
});

test('wire varies the first free string, preferring an email, and keeps the other fields', () => {
  const p = wire(json('{"name":"Ana","email":"ana@example.com","age":3}'), {}, 7);
  const value = JSON.parse(p.text);
  assert.match(value.email, /^ana-[a-z0-9]+7@example\.com$/);
  assert.equal(value.name, 'Ana');
  assert.equal(value.age, 3);
  assert.deepEqual(p.path, ['email']);
  assert.equal(p.varied, true);
  assert.equal(p.type, 'application/json');
});

test('wire does not vary a number, a date or a UUID, and falls back to the first string for edits', () => {
  const p = wire(json('{"day":"2024-01-02","id":"123e4567-e89b-12d3-a456-426614174000"}'));
  assert.equal(p.varied, false);
  assert.deepEqual(p.path, ['day']);
});

test('wire honors the vary setting and reports a pointer that misses', () => {
  const body = json('{"item":{"email":"a@b.co"},"n":"x"}');
  const ok = wire(body, { vary: '/item/email' }, 1);
  assert.match(JSON.parse(ok.text).item.email, /^a-.*1@b\.co$/);
  const bad = wire(body, { vary: '/missing' });
  assert.match(bad.error as string, /does not point at a string/);
  assert.equal(bad.varied, false);
});

test('wire reports a body that is not JSON and varies a form field', () => {
  assert.equal(wire(json('{"a":', { contentType: 'application/json' })).error, 'the body is not valid JSON');
  const form = wire(json('name=Ana&email=ana%40example.com'), {}, 3);
  assert.equal(form.form, true);
  assert.equal(form.type, 'application/x-www-form-urlencoded');
  assert.match(new URLSearchParams(form.text).get('email') as string, /^ana-.*3@example\.com$/);
  assert.deepEqual(form.path, ['email']);
});

test('withField edits one string field of a JSON or form body', () => {
  const p = wire(json('{"name":"Ana"}'));
  assert.match(withField(p, (v) => v.toUpperCase()) as string, /^\{"name":"ANA-[A-Z0-9]+"\}$/);
  const form = wire(json('name=Ana'));
  assert.equal(new URLSearchParams(withField(form, () => 'z') as string).get('name'), 'z');
  assert.equal(
    withField({ text: '{}', type: 'application/json', path: null, varied: false }, () => 'z'),
    null,
  );
});

test('stringFields, withValueAt and withValue replace a string with another type', () => {
  const p = wire(json('{"a":"x","b":{"c":"y"},"n":1}'));
  assert.deepEqual(stringFields(p), [['a'], ['b', 'c']]);
  assert.deepEqual(JSON.parse(withValueAt(p, ['b', 'c'], null)).b, { c: null });
  assert.equal(JSON.parse(withValue(p, 5) as string).a, 5);
  assert.deepEqual(stringFields(wire(json('a=1'))), []);
  assert.equal(withValue(wire(json('a=1')), 5), null);
});

test('splitAtField cuts the body around the edited string', () => {
  const p = wire(json('{"a":"x"}'));
  const [before, after] = splitAtField(p) as string[];
  assert.equal(before, '{"a":"');
  assert.equal(after, '"}');
  assert.equal(splitAtField({ text: '{}', type: 'application/json', path: null, varied: false }), null);
});

test('caseVariant capitalizes the media type and adds a charset', () => {
  assert.equal(caseVariant('application/json'), 'Application/Json; charset=utf-8');
  assert.equal(caseVariant('application/vnd.api+json; charset=utf-8'), 'Application/Vnd.Api+Json; charset=utf-8');
});

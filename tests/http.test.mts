import assert from 'node:assert/strict';
import { createServer, type RequestListener } from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createClient, granted, is2xx, is3xx, is4xx, is5xx, isLoginLocation } from '../skills/http-attack/scripts/lib/http.mjs';
import type { Options, SendOptions } from '../src/lib/types.mts';

test('status classes treat a missing status as none of them', () => {
  assert.deepEqual([200, 299, 300, 404, 500].map(is2xx), [true, true, false, false, false]);
  assert.deepEqual([299, 300, 399, 400].map(is3xx), [false, true, true, false]);
  assert.deepEqual([399, 400, 499, 500].map(is4xx), [false, true, true, false]);
  assert.deepEqual([499, 500, 503].map(is5xx), [false, true, true]);
  for (const f of [is2xx, is3xx, is4xx, is5xx]) assert.equal(f(null), false);
});

test('isLoginLocation compares whole path segments', () => {
  assert.equal(isLoginLocation('/login'), true);
  assert.equal(isLoginLocation('https://x.test/accounts/sign-in?next=/a'), true);
  assert.equal(isLoginLocation('/auth/start'), true);
  assert.equal(isLoginLocation('/login.html'), true);
  assert.equal(isLoginLocation('/authors/3'), false);
  assert.equal(isLoginLocation('/items/3'), false);
  assert.equal(isLoginLocation(undefined), false);
});

test('granted is a 2xx or a redirect that does not lead to a login page', () => {
  assert.equal(granted({ s: 201, headers: {} }), true);
  assert.equal(granted({ s: 303, headers: { location: '/items/1' } }), true);
  assert.equal(granted({ s: 302, headers: { location: '/login' } }), false);
  assert.equal(granted({ s: 401, headers: {} }), false);
  assert.equal(granted({ s: null, headers: {} }), false);
});

const opts = (extra: Partial<Options> = {}) => ({ common: [], headers: {}, otherHeaders: {}, authHeaderNames: [], ...extra });

async function withServer(handler: RequestListener, fn: (base: URL) => Promise<void>) {
  const server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await fn(new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}`));
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test('send picks the credentials by the auth mode', async () => {
  await withServer(
    (req, res) =>
      res.end(JSON.stringify({ a: req.headers.authorization ?? null, c: req.headers.cookie ?? null, k: req.headers['x-key'] ?? null })),
    async (base: URL) => {
      const client = createClient(
        base,
        opts({
          headers: { authorization: 'A', cookie: 'sid=1', 'x-key': 'k' },
          otherHeaders: { authorization: 'B' },
          authHeaderNames: ['x-key'],
        }),
      );
      const seen = async (auth: SendOptions['auth']) => JSON.parse((await client.send('GET', '/', { auth })).text);
      assert.deepEqual(await seen('a'), { a: 'A', c: 'sid=1', k: 'k' });
      assert.deepEqual(await seen('b'), { a: 'B', c: null, k: null });
      assert.deepEqual(await seen('none'), { a: null, c: null, k: null });
      assert.deepEqual(await seen('cookie'), { a: null, c: 'sid=1', k: null });
      assert.equal(client.hasCredentials(), true);
      assert.equal(createClient(base, opts()).hasCredentials(), false);
    },
  );
});

test('send sends a body with its type, and reports a refused connection as no status', async () => {
  await withServer(
    (req, res) => {
      let body = '';
      req.on('data', (d: Buffer) => {
        body += d;
      });
      req.on('end', () => res.end(`${req.method} ${req.headers['content-type']} ${body}`));
    },
    async (base: URL) => {
      const client = createClient(base, opts());
      assert.equal((await client.send('POST', '/x', { body: 'hi', type: 'text/plain' })).text, 'POST text/plain hi');
      assert.equal(await client.alive(), true);
    },
  );
  const dead = createClient(new URL('http://127.0.0.1:1'), opts());
  const res = await dead.send('GET', '/');
  assert.equal(res.s, null);
  assert.equal(res.err, 'ECONNREFUSED');
  assert.equal(await dead.alive(), false);
});

test('the client records the statuses seen and groups the missing common headers by route', async () => {
  await withServer(
    (req, res) => {
      res.statusCode = req.url === '/items/12' ? 404 : 200;
      if (req.url === '/ok') res.setHeader('x-id', '1');
      res.end();
    },
    async (base: URL) => {
      const client = createClient(base, opts({ common: ['x-id'] }));
      await client.send('GET', '/ok');
      await client.send('GET', '/items/12');
      await client.send('GET', '/items/13?q=1');
      await client.send('GET', '/skipped', { common: false });
      assert.deepEqual(
        client.seen.map((s) => [s.path, s.s]),
        [
          ['/ok', 200],
          ['/items/12', 404],
          ['/items/13', 200],
        ],
      );
      const byRoute = client.missesByRoute('/items/{id}');
      assert.deepEqual([...byRoute.keys()], ['GET /items/{id}']);
      assert.deepEqual([...(byRoute.get('GET /items/{id}') as { statuses: Set<number | null> }).statuses].sort(), [200, 404]);
      assert.deepEqual([...client.missesByRoute(null).keys()].sort(), ['GET /items/{id}']);
    },
  );
});

test('raw parses the status line and headers of a malformed request answer', async () => {
  const { createServer: tcp } = await import('node:net');
  const server = tcp((socket) => {
    socket.on('data', () => socket.end('HTTP/1.1 400 Bad Request\r\nX-Id: 7\r\n\r\n'));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = createClient(new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}`), opts());
    assert.deepEqual(await client.raw('GARBAGE\r\n\r\n'), { kind: 'status', s: 400, headers: { 'x-id': '7' } });
  } finally {
    server.close();
  }
  const closed = await createClient(new URL('http://127.0.0.1:1'), opts()).raw('x');
  assert.equal(closed.kind, 'closed');
});

// Throwaway in-memory servers, each with one behaviour that a probe must treat correctly. Every option is off by default,
// which gives a well-behaved API: `GET/POST /items` (bearer "alice" or "bob"), `GET /items/:id`, and `GET /health`.

import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer, type IncomingMessage, type OutgoingHttpHeaders, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface QuirkOptions {
  setCookie?: boolean;
  bareItems?: boolean;
  noLimit?: boolean;
  keep?: number;
  loginRedirect?: boolean;
  maxHeaderSize?: number;
  streamLimit?: number;
  streamReset?: boolean;
  bare413?: boolean;
  streamStatus?: number;
  resetFirstOrigin?: boolean;
  hostValidates?: boolean | number;
  origin400?: boolean;
  head500?: boolean;
  bearerScope?: boolean;
  basicRead?: boolean;
  leak?: string;
  repoFile?: boolean;
  publicRead?: boolean;
  openWrite?: boolean;
  faultFile?: string;
  faultIgnored?: boolean;
  tokenSkipsCsrf?: boolean;
  csrf422?: boolean;
  requireQ?: boolean;
  noHead?: boolean | string;
  dropBadJson?: boolean;
  authHeader?: string;
  conflictRedirect?: boolean | string;
  storedDuplicates?: boolean;
  idempotentCreate?: boolean;
  prg?: boolean;
  publicItems?: boolean;
  pathParam500?: boolean;
  likeWild?: boolean;
  envelope?: boolean;
  jsonApi?: boolean;
  utf8Replace?: boolean;
  nested?: boolean;
  uuid?: boolean;
  dropBigAfterStoring?: boolean;
  noLocation?: boolean;
  stackLeak?: boolean;
}

export interface QuirkServer {
  requests: { method: string | undefined; url: string | undefined; headers: IncomingMessage['headers'] }[];
  port: number;
  url: string;
  close: () => Promise<void>;
}

interface Item {
  id: number | string;
  owner: string | undefined;
  name: string;
  email: string;
}

interface Thing {
  id: number;
  key: string | undefined;
}

type BodyRequest = IncomingMessage & { cachedBody?: Promise<Buffer>; overflow?: boolean };

const TOKENS: Record<string, string> = { 'Bearer alice': 'alice', 'Bearer bob': 'bob' };

export async function startQuirkServer(q: QuirkOptions = {}): Promise<QuirkServer> {
  const items: Item[] = [];
  const things: Thing[] = [];
  let seq = 0;
  let bigDropped = false; // dropBigAfterStoring: only the first large body loses its answer
  const resetDone = new Set<string>(); // origins whose first request was reset (resetFirstOrigin)
  const requests: QuirkServer['requests'] = [];
  const json = (res: ServerResponse, s: number, body?: unknown, extra: OutgoingHttpHeaders = {}) => {
    if (res.headersSent) return;
    const headers: OutgoingHttpHeaders = {
      'content-type': 'application/json',
      'x-request-id': 'r',
      'cache-control': 'no-store',
      ...(q.setCookie ? { 'set-cookie': 'sid=1; HttpOnly' } : {}),
      ...extra,
    };
    if (q.bareItems && /^\/items\/[^/?]+/.test(res.req.url ?? '')) delete headers['x-request-id']; // item routes answer without the request id
    res.writeHead(s, headers);
    res.end(body === undefined ? '' : JSON.stringify(body));
  };
  const readBody = (req: BodyRequest): Promise<Buffer> =>
    (req.cachedBody ??= new Promise<Buffer>((done) => {
      const parts: Buffer[] = [];
      let size = 0;
      req.on('data', (d: Buffer) => {
        size += d.length;
        if (q.noLimit || size < (q.keep ?? 1 << 20)) parts.push(d);
      });
      req.on('end', () => {
        req.overflow = size >= (q.keep ?? 1 << 20) && !q.noLimit;
        done(Buffer.concat(parts));
      });
    }));
  const unauthorized = (res: ServerResponse) =>
    q.loginRedirect ? json(res, 302, undefined, { location: '/login' }) : json(res, 401, { error: 'unauthorized' });

  const server = createServer(q.maxHeaderSize ? { maxHeaderSize: q.maxHeaderSize } : {}, async (req: BodyRequest, res) => {
    requests.push({ method: req.method, url: req.url, headers: req.headers });
    const streamLimit = q.streamLimit;
    if (streamLimit && req.method === 'POST') {
      let n = 0;
      req.on('data', (d: Buffer) => {
        n += d.length;
        if (n <= streamLimit || res.headersSent) return;
        if (q.streamReset) return req.socket.destroy(); // cut with a reset instead of a 413
        if (q.bare413 && req.headers['transfer-encoding']) {
          res.writeHead(413, { 'content-type': 'application/json', connection: 'close' });
          return res.end('{}');
        } // a chunked body is refused without the common headers
        json(res, q.streamStatus ?? 413, { error: 'too large' }, { connection: 'close' });
      });
    }
    if (q.resetFirstOrigin && req.headers.origin && !resetDone.has(req.headers.origin)) {
      resetDone.add(req.headers.origin);
      return req.socket.destroy();
    }
    const foreignOrigin = req.headers.origin && req.headers.origin !== `http://${req.headers.host}`;
    if (q.hostValidates && req.headers.host === 'attacker.example')
      return json(res, q.hostValidates === true ? 422 : q.hostValidates, { error: 'invalid' });
    if (q.origin400 && req.method === 'POST' && foreignOrigin) return json(res, 400, { error: 'bad request' });
    if (q.head500 && req.method === 'HEAD') {
      res.writeHead(500);
      return res.end();
    }
    try {
      const url = new URL(req.url ?? '', 'http://x');
      const path = url.pathname;
      if (path === '/' || path === '/health') return json(res, 200, { ok: true });
      if (path === '/login') return json(res, 200, { login: true });
      if (q.bearerScope && path === '/private')
        return json(res, 403, { error: 'forbidden' }, { 'www-authenticate': 'Bearer error="insufficient_scope"' });
      if (q.basicRead && path === '/private') return json(res, 401, { error: 'unauthorized' }, { 'www-authenticate': 'Basic realm="api"' });
      if (q.leak && path === q.leak) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('API_TOKEN=abc\n');
      }
      if (q.repoFile && path === '/.git/config') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('[core]\n\tbare = false\n');
      }
      if (q.publicRead && path === '/catalog') return json(res, 200, [{ id: 1, name: 'one' }]);
      if (q.openWrite && path === '/open' && req.method === 'POST') {
        await readBody(req);
        return json(res, 201, { id: ++seq }, { location: `/open/${seq}` });
      }
      if (q.faultFile && existsSync(q.faultFile) && req.method === 'POST')
        return q.faultIgnored ? json(res, 201, { id: ++seq }) : json(res, 500, { error: 'internal' });

      // Token-authenticated requests skip the CSRF check (Django REST framework); cookie-only requests from a foreign origin are refused.
      if (
        q.tokenSkipsCsrf &&
        req.method === 'POST' &&
        !req.headers.authorization &&
        req.headers.origin &&
        req.headers.origin !== `http://${req.headers.host}`
      )
        return json(res, 403, { error: 'CSRF failed' });
      if (q.csrf422 && req.method === 'POST' && req.headers.origin && req.headers.origin !== `http://${req.headers.host}`)
        return json(res, 422, { error: 'invalid authenticity token' });
      if (q.requireQ && path === '/items' && req.method === 'GET' && url.searchParams.get('q') === null)
        return json(res, 400, { error: 'q is required' });
      if (q.noHead && req.method === 'HEAD') {
        res.writeHead(405, q.noHead === 'allow' ? { allow: 'GET, POST' } : {});
        return res.end();
      }
      if (q.dropBadJson && req.method === 'POST' && (await readBody(req)).toString() === '{"x":') return req.socket.destroy();
      const sessions: Record<string, string> = { 'session=alice': 'alice', 'session=bob': 'bob' };
      const who = q.authHeader
        ? req.headers[q.authHeader] === 'alice-token'
          ? 'alice'
          : req.headers[q.authHeader] === 'bob-token'
            ? 'bob'
            : undefined
        : (TOKENS[req.headers.authorization ?? ''] ?? sessions[req.headers.cookie ?? '']);

      if (path === '/things' && req.method === 'POST') {
        // POST that stores without a unique key, or idempotently
        if (!who) return unauthorized(res);
        const b = JSON.parse((await readBody(req)).toString() || '{}');
        // The first create is a 201; a repeated key is a 302. The value picks the 201's Location and the 302's target:
        // true: /things/<id>, back to the form · 'bare-item'/'bare-form': no Location, to the item/the form · 'absolute': absolute URL, to the item.
        if (q.conflictRedirect) {
          const mode = q.conflictRedirect;
          const key = b.sku ?? b.key;
          const hit = things.find((t) => t.key === key);
          if (hit)
            return json(res, 302, undefined, {
              location: mode === 'bare-item' || mode === 'absolute' ? `/things/${hit.id}` : '/things/new?error=exists',
            });
          const t = { id: ++seq, key };
          things.push(t);
          const location = mode === 'absolute' ? `http://${req.headers.host}/things/${t.id}` : `/things/${t.id}`;
          return json(res, 201, t, String(mode).startsWith('bare') ? {} : { location });
        }
        if (q.storedDuplicates || q.idempotentCreate) {
          await new Promise((r) => setTimeout(r, 20));
          const hit = q.idempotentCreate && things.find((t) => t.key === b.key);
          if (hit) return json(res, q.prg ? 303 : 200, hit, { location: `/things/${hit.id}` });
          const t = { id: ++seq, key: b.key };
          things.push(t);
          return json(res, q.prg ? 303 : 201, t, { location: `/things/${t.id}` });
        }
      }

      const m = path.match(/^\/items(?:\/([^/]*))?$/);
      if (m) {
        if (!who && !(q.publicItems && req.method === 'GET')) return unauthorized(res);
        if (m[1] !== undefined) {
          if (q.pathParam500 && !/^\d+$/.test(m[1])) throw new Error(`invalid id ${m[1]}\n    at lookup (/app/src/items.js:10:5)`);
          const it = items.find((i) => String(i.id) === m[1] && i.owner === who);
          return it ? json(res, 200, it) : json(res, 404, { error: 'not found' });
        }
        if (req.method === 'GET') {
          let rows = items.filter((i) => i.owner === who);
          const term = url.searchParams.get('q');
          if (term !== null && !(q.likeWild && (term === '%' || term === '_'))) rows = rows.filter((i) => i.name.includes(term));
          return json(res, 200, q.envelope ? { requestId: Math.random(), query: term, data: rows } : rows);
        }
        if (req.method === 'POST') {
          const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
          const want = q.jsonApi ? 'application/vnd.api+json' : 'application/json';
          if (q.jsonApi ? req.headers['content-type'] !== want : type !== want) return json(res, 415, { error: 'media type' });
          const buf = await readBody(req);
          if (req.overflow) return json(res, 413, { error: 'too large' });
          let text: string;
          if (q.utf8Replace) text = buf.toString('utf8');
          else
            try {
              text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
            } catch {
              return json(res, 400, { error: 'utf8' });
            }
          if (buf.length >= (q.keep ?? 1 << 20) && !q.noLimit) return json(res, 413, { error: 'too large' });
          // biome-ignore lint/suspicious/noExplicitAny: the request body is arbitrary JSON
          let b: any;
          try {
            b = JSON.parse(text);
          } catch {
            return json(res, 400, { error: 'json' });
          }
          const f = q.nested ? b?.item : q.jsonApi ? b?.data?.attributes : b;
          if (!f || typeof f.name !== 'string' || typeof f.email !== 'string') return json(res, 400, { error: 'invalid' });
          if (items.some((i) => i.email === f.email)) return json(res, 409, { error: 'exists' });
          const it = { id: q.uuid ? randomUUID() : ++seq, owner: who, name: f.name, email: f.email };
          items.push(it);
          if (q.dropBigAfterStoring && buf.length > 1 << 19 && !bigDropped) {
            bigDropped = true;
            return req.socket.destroy();
          } // stored, never answered
          return json(res, 201, it, q.noLocation ? {} : { location: `/items/${it.id}` });
        }
        return json(res, 405, { error: 'method' }, { allow: 'GET, POST' });
      }
      return json(res, 404, { error: 'not found' });
    } catch (e) {
      json(res, 500, q.stackLeak === false ? { error: 'internal' } : { error: String((e as Error).stack ?? e) });
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return {
    requests,
    port: (server.address() as AddressInfo).port,
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () =>
      new Promise<void>((r) => {
        server.closeAllConnections?.();
        server.close(() => r());
      }),
  };
}

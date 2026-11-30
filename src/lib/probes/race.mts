import type { IncomingHttpHeaders } from 'node:http';
import type { Socket } from 'node:net';
import { connect } from 'node:net';
import type { Wire } from '../body.mjs';
import { switchToJsonOn415, wire, withField } from '../body.mjs';
import { granted, is3xx, is5xx } from '../http.mjs';
import type { Run } from '../run.mjs';
import type { Res, Spec, WriteRequest } from '../types.mjs';

// One racing connection's answer, or the reason it has none.
type Answer = Res;
// The outcome of a race (or of its case twin).
interface Verdict {
  kind: 'pass' | 'not-run' | 'duplicates' | 'five' | 'drop';
  codes?: string;
  why?: string;
  sample?: Answer;
}

// Identical creates at once: check-then-insert lets more than one through, or turns the constraint violation into a 500.
// After the race, one more request carries the unique field with its letters' case swapped: a key that is unique ignoring
// case refuses it too (its own row, `race-case-twin`, so a key case-sensitive by design is ignored apart from the race).
// Last-byte synchronization over raw sockets: every connection gets its request minus the final byte, then the final bytes go
// out in one synchronous loop. Three details keep the racers inside one server read batch:
// - Nagle is off: a 1-byte write behind unacknowledged data otherwise waits for the peer's delayed ACK (~200 ms on Windows).
// - A pacer request (same endpoint, different key) is released a few ms first. An event loop wakes on the first byte that
//   arrives and handles that request alone; if the handler then blocks the loop (a synchronous fsync takes ~100 ms on
//   Windows), its timers fire before the next read, and requests that arrived a microsecond apart are served one by one.
//   The pacer takes that first wake-up, and the racers arrive while the loop is busy with it.
// - Every dropped connection is reported with its error code (ECONNRESET, EMPTY_RESPONSE, TIMEOUT...).
const PACER_LEAD_MS = 5;
const SETTLE_MS = 50;
const SOCKET_TIMEOUT_MS = 10_000;

const decodeChunked = (text: string): string => {
  let out = '',
    rest = text;
  for (;;) {
    const nl = rest.indexOf('\r\n');
    const size = parseInt(rest.slice(0, nl), 16);
    if (nl < 0 || !Number.isInteger(size) || size === 0) return out;
    out += rest.slice(nl + 2, nl + 2 + size);
    rest = rest.slice(nl + 2 + size + 2);
  }
};

// The response parsed from the bytes read until the server closed the socket. A response whose body is shorter than its
// Content-Length, or whose chunked body has no terminating chunk, was cut: `complete` is false.
const parseResponse = (buf: Buffer): (Res & { complete: boolean }) | null => {
  const end = buf.indexOf('\r\n\r\n');
  const head = buf.subarray(0, end < 0 ? buf.length : end).toString('latin1');
  const m = head.match(/^HTTP\/1\.[01] (\d{3})/);
  if (!m) return null;
  const headers: IncomingHttpHeaders = Object.fromEntries(
    head
      .split('\r\n')
      .slice(1)
      .filter((l) => l.includes(':'))
      .map((l) => [l.slice(0, l.indexOf(':')).trim().toLowerCase(), l.slice(l.indexOf(':') + 1).trim()]),
  );
  const body = end < 0 ? Buffer.alloc(0) : buf.subarray(end + 4);
  const chunked = headers['transfer-encoding'] === 'chunked';
  const length = headers['content-length'] === undefined ? null : Number(headers['content-length']);
  const complete = end >= 0 && (chunked ? /(^|\r\n)0\r\n\r\n$/.test(body.toString('latin1')) : length === null || body.length >= length);
  const text = body.toString('utf8');
  return { s: Number(m[1]), headers, text: chunked ? decodeChunked(text) : text, complete };
};

// The last id-like segment (a number, a UUID, long hex) of a Location's path, without origin and query; null if none.
const ID_SEGMENT = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$/i;
const locationId = (location: string | undefined): string | null =>
  (location ?? '')
    .split(/[?#]/)[0]
    .replace(/^[a-z]+:\/\/[^/]+/i, '')
    .split('/')
    .filter((seg) => ID_SEGMENT.test(seg))
    .at(-1) ?? null;

const swapCase = (v: string): string => v.replace(/\p{L}/gu, (c) => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()));

// The identity of the item a success created: the id in its Location, else the id in the JSON body.
const identityOf = (r: Pick<Res, 'headers' | 'text'>): string | null => {
  const fromLocation = locationId(r.headers.location);
  if (fromLocation) return `id:${fromLocation}`;
  try {
    const j = JSON.parse(r.text);
    const id = j?.id ?? j?.data?.id ?? j?.item?.id;
    return id === undefined ? null : `id:${id}`;
  } catch {
    return null;
  }
};

export async function raceProbe(run: Run, u: WriteRequest): Promise<void> {
  const { client, opts } = run;
  const target = `${u.method} ${u.path}`;
  const spec: Spec = {
    group: 'concurrency',
    probe: 'race-identical-creates',
    target,
    name: `${target} x${opts.raceCount} identical requests at once`,
  };
  const st = run.settings(u.method, u.path);
  const expected = `exactly one 201, the other ${opts.raceCount - 1} 409`;
  const isCreated = (x: Answer): boolean =>
    (x.s !== null && x.s >= 200 && x.s < 300) || (is3xx(x.s) && granted(x) && Boolean(locationId(x.headers.location)));
  const bytesOf = (p: Wire): Buffer => {
    const data = Buffer.from(p.text);
    const head = Object.entries({
      host: client.base.host,
      ...opts.headers,
      'content-type': p.type,
      'content-length': data.length,
      connection: 'close',
    })
      .map(([k, v]) => `${k}: ${v}`)
      .join('\r\n');
    return Buffer.concat([Buffer.from(`${u.method} ${u.path} HTTP/1.1\r\n${head}\r\n\r\n`), data]);
  };
  interface Racer {
    sock: Socket | null;
    settled: Promise<Answer>;
    last?: Buffer;
  }
  const open = (bytes: Buffer) =>
    new Promise<Racer>((ready) => {
      const sock = connect({ host: client.host, port: client.port, noDelay: true });
      const chunks: Buffer[] = [];
      let err: string | null = null,
        settle: (a: Answer) => void = () => {};
      const settled = new Promise<Answer>((r) => {
        settle = r;
      });
      sock.setTimeout(SOCKET_TIMEOUT_MS, () => {
        err ??= 'TIMEOUT';
        sock.destroy();
      });
      sock.on('data', (d) => chunks.push(d));
      sock.on('error', (e: NodeJS.ErrnoException) => {
        err ??= e.code ?? e.message;
        ready({ sock: null, settled });
      });
      sock.on('close', () => {
        const bytes = Buffer.concat(chunks);
        const parsed = parseResponse(bytes);
        if (!parsed) return settle({ s: null, headers: {}, text: '', err: err ?? (bytes.length ? 'BAD_RESPONSE' : 'EMPTY_RESPONSE') });
        if (!parsed.complete) return settle({ s: null, headers: {}, text: '', err: err ?? 'TRUNCATED_RESPONSE' });
        client.noteHeaders(u.method, u.path, parsed.s, parsed.headers);
        settle(parsed);
      });
      sock.on('connect', () => sock.write(bytes.subarray(0, -1), () => ready({ sock, settled, last: bytes.subarray(-1) })));
    });

  let last: (Verdict & { attempt: number; p: Wire; all: Answer[] }) | null = null;
  for (let attempt = 1; attempt <= opts.raceAttempts; attempt++) {
    const p = wire(u, st);
    const racerBytes = bytesOf(p);
    const [pacer, ...racers] = await Promise.all([
      open(bytesOf(wire(u, st))),
      ...Array.from({ length: opts.raceCount }, () => open(racerBytes)),
    ]);
    await new Promise((r) => setTimeout(r, SETTLE_MS));
    if (pacer.sock && !pacer.sock.destroyed) pacer.sock.write(pacer.last as Buffer);
    await new Promise((r) => setTimeout(r, PACER_LEAD_MS));
    for (const c of racers) if (c.sock && !c.sock.destroyed) c.sock.write(c.last as Buffer);
    const [, ...all] = await Promise.all([pacer.settled, ...racers.map((c) => c.settled)]);
    // A form refused with 415 by every racer is an API that wants JSON: the race is tried again as JSON.
    if (all.every((x) => x.s === 415) && switchToJsonOn415(u, 415, st)) {
      attempt--;
      continue;
    }
    const verdict = judge(all);
    last = { ...verdict, attempt, p, all };
    if (verdict.kind !== 'pass') break;
  }

  // The twin goes alone, after the race: it measures what the unique key compares, not timing.
  let twin: Verdict | null = null;
  const attempted = last as NonNullable<typeof last>;
  const twinText = attempted.kind === 'not-run' ? null : withField(attempted.p, swapCase);
  if (twinText !== null && twinText !== attempted.p.text) {
    const c = await open(bytesOf({ ...attempted.p, text: twinText }));
    if (c.sock && !c.sock.destroyed) c.sock.write(c.last as Buffer);
    const result = await c.settled;
    twin = { ...judgeTwin(attempted.all, result), codes: `${result.s ?? `drop:${result.err}`}` };
  }

  function judge(all: Answer[]): Verdict {
    const codes = all.map((x) => x.s ?? `drop:${x.err}`);
    // A 3xx is a success too when it redirects to an item (POST/redirect/GET, or the one that already exists): granted, and
    // its Location names an id. Any other redirect (back to a form) is a rejection.
    const created = all.filter(isCreated);
    const five = all.filter((x) => is5xx(x.s)).length;
    const drop = all.filter((x) => x.s === null).length;
    const joined = codes.join(' ');
    if (drop === all.length) return { kind: 'not-run', codes: joined, why: `no response at all (${joined})` };
    if (!created.length && !five && !drop)
      return {
        kind: 'not-run',
        codes: joined,
        why: `none succeeded (${joined}): the legitimate body is refused, so the race was not tried`,
      };
    if (created.length > 1 && !st.idempotentCreate) {
      const ids = created.map(identityOf);
      const distinct = new Set(ids.filter(Boolean));
      if (ids.some((x) => x === null) || distinct.size > 1) {
        return {
          kind: 'duplicates',
          codes: joined,
          why: `${created.length} succeeded${distinct.size > 1 ? ` with ${distinct.size} distinct items` : ''}: duplicates stored; the unique key is not enforced by the database (a create that is idempotent by design: idempotentCreate in the config)`,
        };
      }
      return { kind: 'pass', codes: joined, why: 'several successes returned the same item: the create is idempotent' };
    }
    if (five)
      return {
        kind: 'five',
        codes: joined,
        why: 'the constraint violation escapes as a 5xx: map the unique-violation error to 409',
        sample: all.find((x) => is5xx(x.s)),
      };
    if (drop)
      return { kind: 'drop', codes: joined, why: 'the constraint violation closes the connection: map the unique-violation error to 409' };
    if (codes.some((s) => s !== 409 && Number(s) >= 400))
      return { kind: 'pass', codes: joined, why: 'refusals are 4xx but not 409; fine if the contract says so' };
    return { kind: 'pass', codes: joined };
  }

  // A twin that succeeds after a success of the race stored two values that differ only in case.
  function judgeTwin(all: Answer[], tw: Answer): Verdict {
    if (tw.s === null) return { kind: 'drop', why: 'the case-swapped twin closes the connection: map the unique-violation error to 409' };
    if (tw.s >= 500) return { kind: 'five', why: 'the case-swapped twin hits a 5xx: map the unique-violation error to 409', sample: tw };
    const rival = all.find(isCreated);
    if (isCreated(tw) && rival && !(identityOf(tw) && identityOf(tw) === identityOf(rival))) {
      return {
        kind: 'duplicates',
        why: 'a value that differs only in case was stored too: the unique key is case-sensitive (if that is by design, ignore this row)',
      };
    }
    return { kind: 'pass' };
  }

  const at = attempted.attempt > 1 || opts.raceAttempts > 1 ? ` (attempt ${attempted.attempt} of ${opts.raceAttempts})` : '';
  const report = async (rowSpec: Spec, v: Verdict, codes: string | undefined, want: string, suffix = ''): Promise<void> => {
    if (v.kind === 'not-run') run.notRun(rowSpec, v.why as string);
    else if (v.kind === 'duplicates') run.fail('duplicates-stored', rowSpec, codes, want, v.why + suffix);
    else if (v.kind === 'five') await run.transportFault(v.sample as Answer, { ...rowSpec, hint: v.why }, want);
    else if (v.kind === 'drop') run.fail('connection-dropped', rowSpec, codes, want, v.why + suffix);
    else run.pass(rowSpec, codes, want, v.why);
  };
  await report(spec, attempted, attempted.codes, expected, at);
  if (twin) {
    const twinSpec = {
      group: 'concurrency',
      probe: 'race-case-twin',
      target,
      name: `${target} one more request whose unique field differs only in case`,
    };
    await report(twinSpec, twin, twin.codes, '409 when the key is unique ignoring case, never a 5xx');
  }
}

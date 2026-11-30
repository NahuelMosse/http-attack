// Shapes shared by the modules: the requests the user describes, the options a run carries, and the rows it reports.
import type { IncomingHttpHeaders } from 'node:http';

export type Verdict = 'pass' | 'fail' | 'not-run' | 'skipped' | 'info' | 'suppressed';
export type Severity = 'critical' | 'high' | 'medium' | 'low';

// Probe and target form the stable id of a row; `hint` is extra evidence for a 5xx.
export interface Spec {
  group: string;
  probe: string;
  target: string;
  name: string;
  hint?: string;
}

export interface Row extends Spec {
  id: string;
  rule?: string;
  verdict: Verdict;
  severity?: Severity | null;
  got: string;
  expected: string;
  evidence?: string;
  was?: Verdict;
  suppressedBy?: string;
}

// A request the user describes: a write, or a create guarded by a unique key.
export interface WriteRequest {
  method: string;
  path: string;
  body: string;
  contentType?: string;
}
export interface SearchSpec {
  path: string;
  param: string;
}
export interface IgnoreEntry {
  id: string;
  reason: string;
}
// An argv list run without a shell, or a command line run through it.
export type Command = string | string[];

// Per-route (or general) expectations from the config file.
export interface Settings {
  bodyLimit?: number;
  maxHeaderBytes?: number;
  invalidUtf8?: 'reject' | 'replace';
  vary?: string;
  contentType?: string;
  public?: boolean;
  idempotentCreate?: boolean;
  reason?: string;
}

export interface Config {
  path: string | null;
  settings: Settings;
  routes: Record<string, Settings>;
  usedRoutes: Set<string>;
  ignore: IgnoreEntry[];
  persistIgnore: string[];
  persistDir?: string;
  faultCmd?: Command;
  faultRestore?: Command;
  commonHeaders?: string[];
  rawExempt?: string;
  authHeaderNames?: string[];
  itemPath?: string;
  writes: WriteRequest[];
  uniques: WriteRequest[];
  reads: string[];
  searches: SearchSpec[];
}

// What the command line says.
export interface ParsedOptions {
  writes: WriteRequest[];
  reads: string[];
  searches: SearchSpec[];
  uniques: WriteRequest[];
  common: string[];
  headers: Record<string, string>;
  otherHeaders: Record<string, string>;
  authHeaderNames: string[];
  leakPaths: string[];
  ignore: string[];
  csrf: boolean;
  json: boolean;
  hostCheck: boolean;
  noAmbient: boolean;
  strictHost: boolean;
  originCheck: 'always' | 'cookie';
  format: 'text' | 'json';
  help: boolean;
  raceCount: number;
  raceAttempts: number;
  hangMs: number;
  itemPath?: string;
  vary?: string;
  contentType?: string;
  rawExempt?: string;
  bodyLimit?: number;
  config?: string;
  faultSqlite?: string;
  persistSave?: string;
  persistVerify?: string;
  openapi?: string;
}

// The command line and the config file, merged.
export interface Options extends Omit<ParsedOptions, 'ignore'> {
  ignore: IgnoreEntry[];
  faultCmd?: Command;
  faultRestore?: Command;
}

export interface Res {
  s: number | null;
  headers: IncomingHttpHeaders;
  text: string;
  truncated?: boolean;
  err?: string;
  written?: boolean;
}

export interface SendOptions {
  body?: string | Buffer;
  type?: string;
  headers?: Record<string, string | number | undefined>;
  // 'a' the default headers, 'none' credentials removed, 'b' the other user's, 'cookie' only the session cookie.
  auth?: 'a' | 'b' | 'none' | 'cookie';
  common?: boolean;
}

export interface StreamResult {
  kind: 'silent' | 'status' | 'closed';
  s?: number;
  headers?: IncomingHttpHeaders;
  code?: string;
  sent: number;
  ms: number;
}

export interface RawResult {
  kind: 'status' | 'garbled' | 'silent' | 'closed';
  s?: number;
  headers?: Record<string, string>;
  text?: string;
  code?: string;
}

// The legitimate create a write's other probes depend on.
export interface Legit {
  ok: boolean;
  res?: Res;
  item?: string | null;
}

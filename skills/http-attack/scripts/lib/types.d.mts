import type { IncomingHttpHeaders } from 'node:http';
export type Verdict = 'pass' | 'fail' | 'not-run' | 'skipped' | 'info' | 'suppressed';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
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
export type Command = string | string[];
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
export interface Legit {
    ok: boolean;
    res?: Res;
    item?: string | null;
}

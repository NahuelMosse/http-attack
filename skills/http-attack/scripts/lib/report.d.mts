import type { IgnoreEntry, Row, Severity } from './types.mjs';
export declare const SCHEMA_VERSION = 1;
export interface Summary {
    run: number;
    passed: number;
    failed: number;
    suppressed: number;
    notRun: number;
    skipped: number;
    info: number;
    bySeverity: Record<Severity, number>;
}
export interface Report {
    base: string;
    rows: Row[];
    summary: Summary;
    unusedIgnores: IgnoreEntry[];
    unusedRoutes?: string[];
}
export declare function summarize(rows: Row[]): Summary;
export declare function exitCode(summary: Summary): number;
export declare function renderJson({ base, rows, summary, unusedIgnores, unusedRoutes }: Report): string;
export declare function renderText({ rows, summary, unusedIgnores, unusedRoutes }: Report): string;

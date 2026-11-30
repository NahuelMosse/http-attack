import type { Severity } from './types.mjs';
export declare const SEVERITIES: Severity[];
export declare const RULES: Record<string, {
    severity: Severity | null;
    meaning: string;
}>;
export declare const severityOf: (rule: string) => Severity | null;
export declare const EXIT: {
    OK: number;
    FINDINGS: number;
    ERROR: number;
};

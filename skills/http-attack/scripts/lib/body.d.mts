import type { Settings, WriteRequest } from './types.mjs';
export declare const FORM = "application/x-www-form-urlencoded";
export declare const JSON_TYPE = "application/json";
export declare const nextCounter: () => number;
export type Path = (string | number)[];
export declare const isJsonBody: (w: Pick<WriteRequest, 'body' | 'contentType'>) => boolean;
export declare const formToJson: (body: string) => string;
export declare function switchToJsonOn415(w: WriteRequest, status: number | null, settings?: Settings): boolean;
export declare const pointerPath: (p: string) => string[];
export interface Wire {
    text: string;
    type: string;
    path: Path | null;
    varied: boolean;
    form?: boolean;
    value?: unknown;
    error?: string;
}
export declare function wire(w: WriteRequest, settings?: Settings, n?: number): Wire;
export declare function withField(p: Wire, make: (current: string) => string): string | null;
export declare const stringFields: (p: Wire) => Path[];
export declare function withValueAt(p: Wire, path: Path, replacement: unknown): string;
export declare function withValue(p: Wire, replacement: unknown): string | null;
export declare function splitAtField(p: Wire): string[] | null;
export declare const caseVariant: (type: string) => string;

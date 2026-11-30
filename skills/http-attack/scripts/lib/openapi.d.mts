import type { Run } from './run.mjs';
export declare function contractOf(text: string): Record<string, Set<string>>;
export declare function openapiProbe(run: Run, file: string): void;

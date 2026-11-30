import type { Run } from '../run.mjs';
import type { SearchSpec } from '../types.mjs';
export declare function rowsOf(text: string): unknown[] | null;
export declare function searchProbes(run: Run, { path: route, param }: SearchSpec, created?: string[]): Promise<void>;

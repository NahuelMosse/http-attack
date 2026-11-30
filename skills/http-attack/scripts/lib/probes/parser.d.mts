import type { Run } from '../run.mjs';
import type { WriteRequest } from '../types.mjs';
export declare function parserProbes(run: Run, { writes }: {
    writes: WriteRequest[];
}): Promise<void>;

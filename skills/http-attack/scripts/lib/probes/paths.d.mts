import type { Run } from '../run.mjs';
import type { WriteRequest } from '../types.mjs';
export declare function pathProbes(run: Run, { writes, itemTemplate }: {
    writes: WriteRequest[];
    itemTemplate: string | null | undefined;
}): Promise<void>;

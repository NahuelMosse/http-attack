import type { Run } from '../run.mjs';
import type { WriteRequest } from '../types.mjs';
export declare function faultProbe(run: Run, w: WriteRequest | undefined): Promise<void>;

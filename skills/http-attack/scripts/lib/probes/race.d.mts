import type { Run } from '../run.mjs';
import type { WriteRequest } from '../types.mjs';
export declare function raceProbe(run: Run, u: WriteRequest): Promise<void>;

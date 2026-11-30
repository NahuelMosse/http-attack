import type { Run } from '../run.mjs';
import type { Res, WriteRequest } from '../types.mjs';
export declare function foreignOriginProbes(run: Run, method: string, path: string, w?: WriteRequest): Promise<void>;
export declare function foreignHostProbe(run: Run, method: string, path: string, w?: WriteRequest): Promise<void>;
export declare function legitRead(run: Run, path: string): Promise<boolean>;
export declare function ambientProbe(run: Run, responses: {
    method: string;
    path: string;
    res: Res;
}[]): void;

import type { Run } from '../run.mjs';
import type { Config } from '../types.mjs';
export declare const checkPersistPath: (file: string, config: Pick<Config, 'persistDir'>, cwd: string) => void;
export declare const sameBody: (a: string, b: string, ignore?: string[]) => boolean;
export interface PersistResult {
    ok: boolean;
    message: string;
    data: Record<string, unknown>;
}
export declare function persistSave(run: Run, file: string): Promise<PersistResult>;
export declare function persistVerify(run: Run, file: string): Promise<PersistResult>;

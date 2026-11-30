import type { Run } from '../run.mjs';
import type { Legit, Res, WriteRequest } from '../types.mjs';
export declare function itemUrlOf(res: Pick<Res, 'headers' | 'text'>, { base, itemPath }: {
    base: URL;
    itemPath: string | undefined;
}): string | null;
export declare const itemLabel: (url: string, template?: string | null) => string;
export declare const inferTemplate: (url: string, res: Pick<Res, 'text'>) => string | null;
export declare function legitWrite(run: Run, w: WriteRequest): Promise<Legit>;
export declare function notRunDependents(run: Run, w: WriteRequest, why: string): void;
export declare function accessProbes(run: Run, w: WriteRequest, legit: Legit): Promise<void>;
export declare function readsWithoutCredentials(run: Run): Promise<void>;
export declare function csrfProbes(run: Run, w: WriteRequest): Promise<void>;

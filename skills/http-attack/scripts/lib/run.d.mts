import type { Client } from './http.mjs';
import type { Config, Options, Res, Row, Spec } from './types.mjs';
export declare const leaksInternals: (text: string) => boolean;
interface RunState {
    noCredentialsReported?: boolean;
}
export declare class Run {
    client: Client;
    opts: Options;
    config: Config;
    rows: Row[];
    itemPath: string | undefined;
    itemTemplate: string | null | undefined;
    state: RunState;
    constructor({ client, opts, config }: {
        client: Client;
        opts: Options;
        config: Config;
    });
    settings(method: string, path: string): import("./types.mjs").Settings;
    add(row: Row): void;
    pass(spec: Spec, got: unknown, expected: string, evidence?: string): void;
    fail(rule: string, spec: Spec, got: unknown, expected: string, evidence?: string): void;
    notRun(spec: Spec, why: string): void;
    info(spec: Spec, got: unknown, expected: string, evidence?: string): void;
    skipped(spec: Spec, why: string): void;
    transportFault(res: Pick<Res, 's' | 'err' | 'truncated' | 'text'>, spec: Spec, expected: string): Promise<boolean>;
}
export {};

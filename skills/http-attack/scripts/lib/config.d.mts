import type { Config, IgnoreEntry, Row, Settings } from './types.mjs';
type Raw = Record<string, any>;
type Env = NodeJS.ProcessEnv;
export declare const DEFAULT_CONFIG_FILE = "http-attack.config.json";
export declare const checkIgnore: (file: string, entry: Raw, i: number) => void;
export declare function loadConfig(file: string | undefined, { cwd, env, json: toJson }?: {
    cwd?: string;
    env?: Env;
    json?: boolean;
}): Config;
export declare const routeSettings: (config: Pick<Config, 'settings' | 'routes' | 'usedRoutes'>, flags: {
    bodyLimit?: number;
    vary?: string;
}, method: string, path: string) => Settings;
export declare const unusedRoutes: (config: Pick<Config, 'routes' | 'usedRoutes'>) => string[];
export declare function applyIgnores(rows: Row[], ignore: IgnoreEntry[]): IgnoreEntry[];
export {};

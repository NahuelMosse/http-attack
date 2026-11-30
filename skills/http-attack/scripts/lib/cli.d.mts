import type { Report } from './report.mjs';
export declare function attack(argv: string[], { cwd, env }?: {
    cwd?: string;
    env?: NodeJS.ProcessEnv;
}): Promise<Report & {
    exitCode: number;
}>;
export declare function main(argv: string[], io?: {
    stdout?: (s: string) => unknown;
    stderr?: (s: string) => unknown;
    env?: NodeJS.ProcessEnv;
    cwd?: string;
}): Promise<number>;

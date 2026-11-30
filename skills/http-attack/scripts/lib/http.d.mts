import type { IncomingHttpHeaders } from 'node:http';
import type { Options, RawResult, Res, SendOptions, StreamResult } from './types.mjs';
export declare const is2xx: (s: number | null | undefined) => boolean;
export declare const is3xx: (s: number | null | undefined) => boolean;
export declare const is4xx: (s: number | null | undefined) => boolean;
export declare const is5xx: (s: number | null | undefined) => boolean;
export declare const isLoginLocation: (location: string | undefined) => boolean;
export declare const granted: (res: Pick<Res, 's' | 'headers'>) => boolean;
type Miss = {
    method: string;
    path: string;
    headers: Set<string>;
    statuses: Set<number | null>;
};
export type Client = ReturnType<typeof createClient>;
export declare function createClient(base: URL, opts: Pick<Options, 'authHeaderNames' | 'common' | 'headers' | 'otherHeaders'>): {
    base: URL;
    host: string;
    port: number;
    send: (method: string, path: string, options?: SendOptions) => Promise<Res>;
    alive: () => Promise<boolean>;
    stream: (method: string, path: string, headers: Record<string, string | number>, total: number, pieceSize: number, { stopAfterMs, prefix }: {
        stopAfterMs: number;
        prefix?: string;
    }) => Promise<StreamResult>;
    raw: (payload: string | Buffer) => Promise<RawResult>;
    misses: Map<string, Miss>;
    missesByRoute: (itemTemplate: string | null | undefined) => Map<string, Pick<Miss, "headers" | "statuses">>;
    seen: {
        method: string;
        path: string;
        s: number | null;
    }[];
    withoutCredentials: (h: Record<string, string>) => {
        [k: string]: string;
    };
    noteHeaders: (method: string, path: string, status: number | null | undefined, headers: IncomingHttpHeaders | undefined) => void;
    hasCredentials: () => boolean;
};
export {};

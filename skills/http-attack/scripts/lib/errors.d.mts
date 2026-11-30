export declare class HttpAttackError extends Error {
}
export declare class UsageError extends HttpAttackError {
}
export declare class PersistError extends HttpAttackError {
}
export declare class UnknownRuleError extends HttpAttackError {
}
export declare function ensure(cond: unknown, msg: string): asserts cond;
export declare function failAt(file: string, msg: string): never;
export declare const errCode: (e: unknown) => string;

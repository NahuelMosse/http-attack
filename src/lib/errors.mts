// Every error the tool raises on purpose derives from HttpAttackError; anything else is a crash.
export class HttpAttackError extends Error {}

// A problem with how the tool was invoked or configured. The CLI reports it and exits 2.
export class UsageError extends HttpAttackError {}

// A persistence step (--persist-save) that could not complete.
export class PersistError extends HttpAttackError {}

// A finding id or rule name that the registry does not know: a bug in a probe, never user input.
export class UnknownRuleError extends HttpAttackError {}

// Throws a UsageError unless the condition holds.
export function ensure(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new UsageError(msg);
}

// Throws a UsageError about one file, naming it first.
export function failAt(file: string, msg: string): never {
  throw new UsageError(`${file}: ${msg}`);
}

// The errno code of a failed system call, else its message.
export const errCode = (e: unknown): string => {
  const { code, message } = e as NodeJS.ErrnoException;
  return code ?? message;
};

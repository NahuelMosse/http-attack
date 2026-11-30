// A problem with how the tool was invoked or configured. The CLI reports it and exits 2.
export class UsageError extends Error {}

// The errno code of a failed system call, else its message.
export const errCode = (e: unknown): string => {
  const { code, message } = e as NodeJS.ErrnoException;
  return code ?? message;
};

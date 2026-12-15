// SPDX-License-Identifier: MIT
// Stable error type shared by every sure-worm module.

export interface SureWormErrorOptions {
  details?: unknown;
  retryable?: boolean;
  exitCode?: number;
}

export class SureWormError extends Error {
  readonly code: string;
  readonly details?: unknown;
  readonly retryable: boolean;
  readonly exitCode: number;

  constructor(code: string, message: string, options: SureWormErrorOptions = {}) {
    super(message);
    this.name = 'SureWormError';
    this.code = code;
    this.details = options.details;
    this.retryable = options.retryable ?? false;
    this.exitCode = options.exitCode ?? 1;
  }

  toJSON(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      code: this.code,
      message: this.message,
      retryable: this.retryable,
      exitCode: this.exitCode,
    };
    if (this.details !== undefined) out.details = this.details;
    return out;
  }
}

export function fail(
  code: string,
  message: string,
  options: SureWormErrorOptions = {},
): never {
  throw new SureWormError(code, message, options);
}

export function asSureWormError(error: unknown): SureWormError {
  if (error instanceof SureWormError) return error;
  const message = error instanceof Error ? error.message : String(error);
  return new SureWormError('E_UNEXPECTED', message, { details: { cause: message } });
}

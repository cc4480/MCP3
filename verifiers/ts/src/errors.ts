// Error types. Anything that is not a clean pass is thrown as a VerifyError;
// the CLI maps VerifyError to exit code 2 and every other error to exit code 1.

export class VerifyError extends Error {
  code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "VerifyError";
    this.code = code;
  }
}

/** A VerifyError that names the input file it came from (multi-file runs). */
export class FileVerifyError extends VerifyError {
  file: string;

  constructor(file: string, inner: VerifyError) {
    super(inner.code, inner.message);
    this.name = "FileVerifyError";
    this.file = file;
  }
}

/** Bad arguments or unusable inputs that are not evidence of tampering. */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}

export function shapeError(message: string): VerifyError {
  return new VerifyError("shape", `bad shape: ${message}`);
}

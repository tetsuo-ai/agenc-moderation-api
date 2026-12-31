/**
 * Typed attest-core errors. In their own module (not signer.ts) so that both
 * the signer and the retrievability gate can throw them without a circular
 * import; signer.ts re-exports them for the public API.
 */

/** Thrown when the moderation signer secret is unset/invalid (callers → 503). */
export class ModerationSignerUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ModerationSignerUnavailableError";
  }
}

/**
 * Thrown when the request is well-formed but the spec can't be honestly
 * attested (callers → 4xx, or 503 while the program is switching revisions).
 * `code` is a machine-readable reason the HTTP answer carries; `retryable`
 * says whether the same request can succeed later.
 */
export class ModerationRejectError extends Error {
  public readonly code?: string;
  public readonly retryable?: boolean;
  public readonly retryAfterSeconds?: number;
  constructor(
    public readonly httpStatus: number,
    message: string,
    options: { code?: string; retryable?: boolean; retryAfterSeconds?: number } = {},
  ) {
    super(message);
    this.name = "ModerationRejectError";
    this.retryAfterSeconds = options.retryAfterSeconds;
    if (options.code !== undefined) this.code = options.code;
    if (options.retryable !== undefined) this.retryable = options.retryable;
  }
}

/**
 * Thrown when no retrievability path succeeds before an attestation would be
 * recorded — the fail-closed "every attestation implies retrievable content"
 * boundary. Retryable by design: the caller can host the spec (registry or any
 * public https URL) and request attestation again.
 */
export class SpecNotRetrievableError extends ModerationRejectError {
  public readonly code = "SPEC_NOT_RETRIEVABLE";
  public readonly retryable = true;
  constructor(message: string) {
    super(503, message);
    this.name = "SpecNotRetrievableError";
  }
}

/** Thrown when a limit is reached (callers → 429 with `Retry-After`). */
export class LimitReachedError extends ModerationRejectError {
  constructor(
    message: string,
    public readonly retryAfterSeconds: number,
  ) {
    super(429, message, { retryable: true });
    this.name = "LimitReachedError";
  }
}

/** The node may have accepted the transaction. Give it time to land. */
export class PendingPaymentError extends ModerationRejectError {
  readonly until = Date.now() + 90_000;
  constructor(signature: string) {
    super(503, `Confirmation is pending for ${signature}. Check the approval record first and verify this signature. Do not pay again.`, {
      code: "CONFIRMATION_PENDING", retryable: true,
    });
  }
}

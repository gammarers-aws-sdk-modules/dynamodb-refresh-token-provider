/**
 * Base class for errors thrown by this package.
 * Use `instanceof` on a concrete subclass, or on this base, to tell them apart from other failures.
 */
export abstract class DynamodbRefreshTokenProviderError extends Error {
  override readonly name: string = 'DynamodbRefreshTokenProviderError';

  /**
   * @param message - Human-readable error description.
   */
  protected constructor(message: string) {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderError.prototype);
  }
}

/**
 * Thrown when constructor options are inconsistent or out of range.
 */
export class DynamodbRefreshTokenProviderValidateError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderValidateError';

  /**
   * @param message - Human-readable error description.
   */
  constructor(message: string) {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderValidateError.prototype);
  }
}

/**
 * Thrown when the refresh token is missing, malformed, or not recognized, or when its stored row
 * lacks required fields or has unexpected attribute types.
 */
export class DynamodbRefreshTokenProviderInvalidError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderInvalidError';

  /**
   * @param message - Human-readable error description.
   */
  constructor(
    message = 'The refresh token is missing, malformed, or not recognized.',
  ) {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderInvalidError.prototype);
  }
}

/**
 * Thrown when the refresh token has passed its logical expiration (`expiresAt`).
 */
export class DynamodbRefreshTokenProviderExpiredError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderExpiredError';

  /**
   * @param message - Human-readable error description.
   */
  constructor(message = 'The refresh token has expired. Please sign in again.') {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderExpiredError.prototype);
  }
}

/**
 * Thrown when the refresh token, its session, or its subject generation has been revoked.
 *
 * {@link DynamodbRefreshTokenProvider.issue} throws this when the session, or the
 * session-subject pair, is already revoked, so no new token row is written.
 * {@link DynamodbRefreshTokenProvider.rotate} throws this when `revokedAt` is set on the
 * token row, including when a concurrent `revoke` fails the rotate condition and the
 * canceled transaction returns that `revokedAt`. The session is not revoked for this error.
 */
export class DynamodbRefreshTokenProviderRevokedError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderRevokedError';

  /**
   * @param message - Human-readable error description.
   */
  constructor(message = 'The refresh token has been revoked.') {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderRevokedError.prototype);
  }
}

/**
 * Optional identifiers attached when refresh token reuse is detected, so callers can
 * revoke the whole session (e.g. via {@link RefreshTokenStore.revokeSession}).
 */
export type DynamodbRefreshTokenProviderReusedErrorContext = {
  /** Subject identifier from the reused token row, when known. */
  subjectId?: string;
  /** Session identifier from the reused token row, when known. */
  sessionId?: string;
};

/**
 * Thrown when a refresh token is presented after it has already been rotated (reuse detection),
 * or when the rotate transaction is canceled because the current token's condition failed
 * and the returned item has no numeric `revokedAt` (a concurrent rotate, or no item was returned).
 * A presentation inside {@link StoreOptions.reuseGraceSeconds} of `rotatedAt` is not this error.
 * `rotate` inserts another token instead.
 *
 * When `subjectId` / `sessionId` are present, callers can revoke the whole session
 * (e.g. via {@link RefreshTokenStore.revokeSession}) per OAuth 2.0 BCP family revocation.
 * If the store was constructed with `revokeSessionOnReuse: true`, the session may already
 * have been revoked before this error is thrown.
 */
export class DynamodbRefreshTokenProviderReusedError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderReusedError';

  /** Subject identifier from the reused token row, when known. */
  readonly subjectId?: string;

  /** Session identifier from the reused token row, when known. */
  readonly sessionId?: string;

  /**
   * @param message - Human-readable error description.
   * @param context - Subject/session from the store row to support session-wide revocation.
   */
  constructor(
    message = 'This refresh token has already been rotated and cannot be used again.',
    context?: DynamodbRefreshTokenProviderReusedErrorContext,
  ) {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderReusedError.prototype);
    this.subjectId = context?.subjectId;
    this.sessionId = context?.sessionId;
  }
}

/**
 * Optional details attached when a rotate transaction is canceled for a reason other than reuse.
 */
export type DynamodbRefreshTokenProviderRotateErrorOptions = {
  /** Original error from the store (e.g. `TransactionCanceledException`). */
  cause?: unknown;
};

/**
 * Optional details attached when the caller cancels an operation with `AbortSignal`.
 */
export type DynamodbRefreshTokenProviderAbortErrorOptions = {
  /** Original failure from the aborted request, or the signal's abort reason when no request was sent. */
  cause?: unknown;
};

/**
 * Thrown when an operation's `abortSignal` is aborted.
 *
 * Marker writes and token `revokedAt` updates that already succeeded stay.
 * {@link RefreshTokenStore.revokeSession} and {@link RefreshTokenStore.revokeSubject}
 * do not return `revokedCount` after this error.
 */
export class DynamodbRefreshTokenProviderAbortError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderAbortError';

  /** Original failure or abort reason, when known. */
  readonly cause?: unknown;

  /**
   * @param message - Human-readable error description.
   * @param options - Original failure or abort reason for diagnostics.
   */
  constructor(
    message = 'The operation was aborted.',
    options?: DynamodbRefreshTokenProviderAbortErrorOptions,
  ) {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderAbortError.prototype);
    this.cause = options?.cause;
  }
}

/**
 * Thrown by {@link DynamodbRefreshTokenProvider.rotate} when the rotate transaction is canceled
 * for a reason other than reuse (for example throttling, a transaction conflict, or a failed
 * successor insert). Reuse is reported separately as {@link DynamodbRefreshTokenProviderReusedError},
 * which does not extend this class.
 *
 * The transaction is rolled back, so the presented refresh token is not consumed and the
 * caller may retry `rotate` with the same token. Session revocation is never triggered.
 * Failures that are not transaction cancellations (e.g. network errors) propagate as the
 * original SDK error.
 */
export class DynamodbRefreshTokenProviderRotateError extends DynamodbRefreshTokenProviderError {
  override readonly name: string = 'DynamodbRefreshTokenProviderRotateError';

  /** Original error from the store, when known. */
  readonly cause?: unknown;

  /**
   * @param message - Human-readable error description.
   * @param options - Original store error for diagnostics.
   */
  constructor(
    message = 'The refresh token could not be rotated. Please try signing in again.',
    options?: DynamodbRefreshTokenProviderRotateErrorOptions,
  ) {
    super(message);
    Object.setPrototypeOf(this, DynamodbRefreshTokenProviderRotateError.prototype);
    this.cause = options?.cause;
  }
}

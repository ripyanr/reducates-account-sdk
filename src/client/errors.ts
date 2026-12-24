/**
 * Base class for every error thrown by this SDK.
 * Catch `ReducatesAccountError` to handle all SDK failures in one place.
 */
export class ReducatesAccountError extends Error {
  constructor(message: string) {
    super(message);
    this.name = this.constructor.name;
  }
}

/** Options are invalid (missing values, non-HTTPS server URL, bad limits). Fix the configuration. */
export class ConfigurationInvalidError extends ReducatesAccountError {}

/** Transport failed: connection errors and 5xx responses after exhausting retries. */
export class RequestFailedError extends ReducatesAccountError {
  readonly status?: number;
  readonly requestId?: string;

  constructor(message: string, details: { status?: number; requestId?: string } = {}) {
    super(message);
    this.status = details.status;
    this.requestId = details.requestId;
  }
}

/**
 * The server answered 429. Never retried automatically.
 * Back off for `retryAfterMs` (from a numeric `Retry-After` header, when present).
 */
export class RateLimitedError extends ReducatesAccountError {
  readonly retryAfterMs?: number;
  readonly requestId?: string;

  constructor(
    message: string,
    details: { retryAfterMs?: number; requestId?: string } = {},
  ) {
    super(message);
    this.retryAfterMs = details.retryAfterMs;
    this.requestId = details.requestId;
  }
}

/**
 * The token endpoint rejected the request (HTTP 400/401 with a non-grant error code).
 * Inspect `errorCode` / `errorDescription` — retrying the same request will not help.
 */
export class TokenExchangeFailedError extends ReducatesAccountError {
  readonly errorCode: string;
  readonly errorDescription: string;

  constructor(errorCode: string, errorDescription: string) {
    super(`Reducates Account token endpoint rejected the request: [${errorCode}] ${errorDescription}`);
    this.errorCode = errorCode;
    this.errorDescription = errorDescription;
  }
}

/**
 * The grant (authorization code or refresh token) is no longer valid — usually a
 * rotated/replayed refresh token, which revokes the whole token family.
 * This is a signal to log the user out and restart authentication. Do NOT retry.
 */
export class InvalidGrantError extends TokenExchangeFailedError {
  constructor(errorDescription = "The grant is no longer valid.") {
    super("invalid_grant", errorDescription);
  }
}

/** The userinfo endpoint rejected the access token (HTTP 401/403). */
export class UserInfoFailedError extends ReducatesAccountError {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

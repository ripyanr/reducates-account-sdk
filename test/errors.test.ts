import { describe, expect, it } from "vitest";
import {
  ConfigurationInvalidError,
  InvalidGrantError,
  RateLimitedError,
  ReducatesAccountError,
  RequestFailedError,
  TokenExchangeFailedError,
  UserInfoFailedError,
} from "../src/client/errors";
import { redact } from "../src/redact";

describe("error hierarchy", () => {
  it("every error extends ReducatesAccountError", () => {
    expect(new ConfigurationInvalidError("x")).toBeInstanceOf(ReducatesAccountError);
    expect(new RequestFailedError("x")).toBeInstanceOf(ReducatesAccountError);
    expect(new RateLimitedError("x")).toBeInstanceOf(ReducatesAccountError);
    expect(new TokenExchangeFailedError("invalid_client", "x")).toBeInstanceOf(
      ReducatesAccountError,
    );
    expect(new UserInfoFailedError("x", 401)).toBeInstanceOf(ReducatesAccountError);
  });

  it("InvalidGrantError extends TokenExchangeFailedError", () => {
    const err = new InvalidGrantError("The grant is no longer valid.");
    expect(err).toBeInstanceOf(TokenExchangeFailedError);
    expect(err.errorCode).toBe("invalid_grant");
    expect(err.errorDescription).toBe("The grant is no longer valid.");
  });

  it("carries error details", () => {
    const exchange = new TokenExchangeFailedError("invalid_client", "bad secret");
    expect(exchange.errorCode).toBe("invalid_client");
    expect(exchange.errorDescription).toBe("bad secret");

    const rate = new RateLimitedError("slow down", { retryAfterMs: 17_000, requestId: "req-1" });
    expect(rate.retryAfterMs).toBe(17_000);
    expect(rate.requestId).toBe("req-1");

    const failed = new RequestFailedError("boom", { status: 503, requestId: "req-2" });
    expect(failed.status).toBe(503);
    expect(failed.requestId).toBe("req-2");

    const userinfo = new UserInfoFailedError("no scope", 403);
    expect(userinfo.status).toBe(403);
  });

  it("has a readable name and message", () => {
    const err = new ConfigurationInvalidError("serverUrl is required");
    expect(err.name).toBe("ConfigurationInvalidError");
    expect(err.message).toBe("serverUrl is required");
  });
});

describe("redact", () => {
  it("keeps the first 8 characters of long secrets", () => {
    expect(redact("abcdefghijklmnop")).toBe("abcdefgh…");
  });

  it("masks short secrets entirely", () => {
    expect(redact("short")).toBe("***");
    expect(redact("12345678")).toBe("***");
  });

  it("keeps exactly 8 characters at the boundary", () => {
    expect(redact("123456789")).toBe("12345678…");
  });
});

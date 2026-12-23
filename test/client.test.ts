import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createReducatesAccountClient, type ReducatesAccountClient } from "../src/client/client";
import {
  ConfigurationInvalidError,
  InvalidGrantError,
  RateLimitedError,
  RequestFailedError,
  TokenExchangeFailedError,
  UserInfoFailedError,
} from "../src/client/errors";

const BASE = {
  serverUrl: "https://account.example.com",
  clientId: "client-id",
  clientSecret: "client-secret",
  redirectUri: "https://app.example.com/api/reducates-account/callback",
  http: { backoffMs: 1 },
};

const BASIC = `Basic ${btoa("client-id:client-secret")}`;

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    ...init,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
}

type FetchCall = [string, RequestInit | undefined];
type FetchImpl = ReturnType<typeof vi.fn> & ((url: string, init?: RequestInit) => Promise<Response>);

function callAt(impl: FetchImpl, index = 0): FetchCall {
  return impl.mock.calls[index] as unknown as FetchCall;
}

function headerOf(call: FetchCall, name: string): string | null {
  return new Headers(call[1]?.headers as HeadersInit | undefined).get(name);
}

function formOf(call: FetchCall): URLSearchParams {
  return new URLSearchParams(String(call[1]?.body ?? ""));
}

function clientWith(fetchImpl: FetchImpl): ReducatesAccountClient {
  return createReducatesAccountClient({ ...BASE, fetchImpl: fetchImpl as unknown as typeof fetch });
}

let warnSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  warnSpy.mockRestore();
});

describe("ping", () => {
  it("returns ok on a healthy server", async () => {
    const impl = vi.fn(async () => jsonResponse({ status: "ok" })) as FetchImpl;
    const client = clientWith(impl);
    await expect(client.ping()).resolves.toEqual({ status: "ok" });
    expect(impl).toHaveBeenCalledOnce();
    const call = callAt(impl);
    expect(call[0]).toBe("https://account.example.com/api/v1/ping");
    expect(call[1]?.method).toBe("GET");
    expect(headerOf(call, "accept")).toBe("application/json");
  });

  it("throws RequestFailedError on an unexpected body", async () => {
    const client = clientWith(vi.fn(async () => jsonResponse({ status: "weird" })) as FetchImpl);
    await expect(client.ping()).rejects.toBeInstanceOf(RequestFailedError);
  });
});

describe("authorizationUrl", () => {
  it("builds the full authorize URL without any network call", () => {
    const impl = vi.fn(async () => jsonResponse({})) as FetchImpl;
    const client = clientWith(impl);
    const url = client.authorizationUrl({ state: "s1", codeChallenge: "c1" });
    expect(url).toBe(
      "https://account.example.com/oauth/authorize?response_type=code&client_id=client-id" +
        "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fapi%2Freducates-account%2Fcallback" +
        "&scope=profile+email&state=s1&code_challenge=c1&code_challenge_method=S256",
    );
    expect(impl).not.toHaveBeenCalled();
  });

  it("appends prompt when provided and omits it when empty", () => {
    const client = clientWith(vi.fn(async () => jsonResponse({})) as FetchImpl);
    const withPrompt = client.authorizationUrl({ state: "s", codeChallenge: "c", prompt: "login" });
    expect(withPrompt).toContain("&prompt=login");
    const withCreate = client.authorizationUrl({ state: "s", codeChallenge: "c", prompt: "create" });
    expect(withCreate).toContain("&prompt=create");
    const withSilent = client.authorizationUrl({
      state: "s",
      codeChallenge: "c",
      prompt: "none",
      responseMode: "query",
    });
    expect(withSilent).toContain("&prompt=none");
    expect(withSilent).toContain("&response_mode=query");
    const without = client.authorizationUrl({ state: "s", codeChallenge: "c", prompt: "" });
    expect(without).not.toContain("prompt=");
    expect(without).not.toContain("response_mode=");
  });
});

describe("accountUrl", () => {
  it("returns the default account path when omitted or empty", () => {
    const client = clientWith(vi.fn(async () => jsonResponse({})) as FetchImpl);
    expect(client.accountUrl()).toBe("https://account.example.com/account");
    expect(client.accountUrl("")).toBe("https://account.example.com/account");
    expect(client.accountUrl("   ")).toBe("https://account.example.com/account");
  });

  it("normalizes a leading slash for custom paths", () => {
    const client = clientWith(vi.fn(async () => jsonResponse({})) as FetchImpl);
    expect(client.accountUrl("/account/security")).toBe("https://account.example.com/account/security");
    expect(client.accountUrl("account/danger")).toBe("https://account.example.com/account/danger");
  });
});

describe("buildSignedLogoutUrl", () => {
  it("matches Golden Vector 1 (with post_logout_redirect_uri)", async () => {
    const client = createReducatesAccountClient({
      serverUrl: "https://account.example.com",
      clientId: "client-123",
      clientSecret: "secret-abc",
    });
    const url = new URL(
      await client.buildSignedLogoutUrl({
        postLogoutRedirectUri: "https://app.other-domain.org/",
        timestampSec: 1700000000,
      }),
    );
    expect(url.origin + url.pathname).toBe("https://account.example.com/oauth/logout");
    expect(url.searchParams.get("client_id")).toBe("client-123");
    expect(url.searchParams.get("post_logout_redirect_uri")).toBe("https://app.other-domain.org/");
    expect(url.searchParams.get("ts")).toBe("1700000000");
    expect(url.searchParams.get("sig")).toBe("502428f958b7dfa26187d2ecd6bde0b5a81765bb64e9471ab1c2aeb3ed838d3c");
  });

  it("matches Golden Vector 2 (empty or omitted post_logout_redirect_uri)", async () => {
    const client = createReducatesAccountClient({
      serverUrl: "https://account.example.com",
      clientId: "client-123",
      clientSecret: "secret-abc",
    });
    for (const postLogoutRedirectUri of ["", undefined]) {
      const url = new URL(
        await client.buildSignedLogoutUrl({
          postLogoutRedirectUri,
          timestampSec: 1700000000,
        }),
      );
      expect(url.origin + url.pathname).toBe("https://account.example.com/oauth/logout");
      expect(url.searchParams.get("client_id")).toBe("client-123");
      expect(url.searchParams.has("post_logout_redirect_uri")).toBe(false);
      expect(url.searchParams.get("ts")).toBe("1700000000");
      expect(url.searchParams.get("sig")).toBe("46dc35bc375ea4ef76888c5a8c39beacd1f1a7298a0018c6dd7313fec406dfb9");
    }
  });

  it("defaults timestampSec to current unix seconds", async () => {
    const before = Math.floor(Date.now() / 1000);
    const client = clientWith(vi.fn(async () => jsonResponse({})) as FetchImpl);
    const url = new URL(await client.buildSignedLogoutUrl());
    const after = Math.floor(Date.now() / 1000);
    const ts = Number(url.searchParams.get("ts"));
    expect(ts).toBeGreaterThanOrEqual(before);
    expect(ts).toBeLessThanOrEqual(after);
    expect(url.searchParams.get("sig")).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("token grants", () => {
  const TOKEN_BODY = {
    access_token: "at",
    refresh_token: "rt",
    expires_in: 900,
    token_type: "Bearer",
    scope: "profile email",
  };

  it("exchanges an authorization code with Basic auth and the config redirect_uri", async () => {
    const impl = vi.fn(async () => jsonResponse(TOKEN_BODY)) as FetchImpl;
    const client = clientWith(impl);
    const pair = await client.exchangeCode("the-code", "the-verifier");
    expect(pair.accessToken).toBe("at");
    expect(pair.refreshToken).toBe("rt");

    const call = callAt(impl);
    expect(call[0]).toBe("https://account.example.com/oauth/token");
    expect(call[1]?.method).toBe("POST");
    expect(headerOf(call, "authorization")).toBe(BASIC);
    expect(headerOf(call, "content-type")).toBe("application/x-www-form-urlencoded");
    const form = formOf(call);
    expect(form.get("grant_type")).toBe("authorization_code");
    expect(form.get("code")).toBe("the-code");
    expect(form.get("code_verifier")).toBe("the-verifier");
    expect(form.get("redirect_uri")).toBe(BASE.redirectUri);
  });

  it("refreshes a token", async () => {
    const impl = vi.fn(async () => jsonResponse(TOKEN_BODY)) as FetchImpl;
    const client = clientWith(impl);
    await client.refresh("rt-1");
    const form = formOf(callAt(impl));
    expect(form.get("grant_type")).toBe("refresh_token");
    expect(form.get("refresh_token")).toBe("rt-1");
  });

  it("requests a client-credentials token with an explicit scope", async () => {
    const impl = vi.fn(async () => jsonResponse({ access_token: "m2m", expires_in: 900 })) as FetchImpl;
    const client = clientWith(impl);
    await client.clientCredentialsToken("sync:read");
    const form = formOf(callAt(impl));
    expect(form.get("grant_type")).toBe("client_credentials");
    expect(form.get("scope")).toBe("sync:read");
  });
});

describe("introspect / revoke", () => {
  it("introspects with the access_token hint by default", async () => {
    const impl = vi.fn(async () => jsonResponse({ active: true, token_type: "access_token", scope: "profile" })) as FetchImpl;
    const client = clientWith(impl);
    const result = await client.introspect("tok");
    expect(result.active).toBe(true);
    const call = callAt(impl);
    expect(call[0]).toBe("https://account.example.com/oauth/introspect");
    expect(headerOf(call, "authorization")).toBe(BASIC);
    const form = formOf(call);
    expect(form.get("token")).toBe("tok");
    expect(form.get("token_type_hint")).toBe("access_token");
  });

  it("maps introspect 401 to TokenExchangeFailedError", async () => {
    const client = clientWith(
      vi.fn(async () => jsonResponse({ error: "invalid_client", error_description: "bad creds" }, { status: 401 })) as FetchImpl,
    );
    await expect(client.introspect("tok")).rejects.toMatchObject({ errorCode: "invalid_client" });
  });

  it("revoke returns false on 400/401 (best effort) and true on 200", async () => {
    const failing = clientWith(vi.fn(async () => jsonResponse({ message: "nope" }, { status: 400 })) as FetchImpl);
    await expect(failing.revoke("tok")).resolves.toBe(false);

    const ok = clientWith(vi.fn(async () => jsonResponse({})) as FetchImpl);
    await expect(ok.revoke("tok")).resolves.toBe(true);

    const impl = vi.fn(async () => jsonResponse({})) as FetchImpl;
    const hint = clientWith(impl);
    await hint.revoke("tok", "access_token");
    expect(formOf(callAt(impl)).get("token_type_hint")).toBe("access_token");
  });
});

describe("userinfo", () => {
  it("fetches claims with a Bearer token", async () => {
    const impl = vi.fn(async () => jsonResponse({ sub: "u1", name: "Ada", email: "ada@example.com" })) as FetchImpl;
    const client = clientWith(impl);
    const info = await client.userinfo("at");
    expect(info.sub).toBe("u1");
    const call = callAt(impl);
    expect(call[0]).toBe("https://account.example.com/api/v1/userinfo");
    expect(headerOf(call, "authorization")).toBe("Bearer at");
  });

  it("maps 403 problem+json to UserInfoFailedError with the detail message", async () => {
    const client = clientWith(
      vi.fn(async () =>
        jsonResponse({ type: "…/insufficient-scope", title: "Forbidden", status: 403, detail: "scope missing" }, { status: 403 }),
      ) as FetchImpl,
    );
    const error = await client.userinfo("at").catch((e) => e);
    expect(error).toBeInstanceOf(UserInfoFailedError);
    expect(error.message).toBe("scope missing");
    expect(error.status).toBe(403);
  });

  it("maps 401 to UserInfoFailedError", async () => {
    const client = clientWith(vi.fn(async () => jsonResponse({ detail: "expired" }, { status: 401 })) as FetchImpl);
    await expect(client.userinfo("at")).rejects.toMatchObject({ status: 401 });
  });

  it("throws RequestFailedError on other non-2xx without retrying", async () => {
    const impl = vi.fn(async () => jsonResponse({ detail: "gone" }, { status: 404 })) as FetchImpl;
    const client = clientWith(impl);
    await expect(client.userinfo("at")).rejects.toBeInstanceOf(RequestFailedError);
    expect(impl).toHaveBeenCalledOnce();
  });
});

describe("directoryPage", () => {
  it("sends query params and parses the page", async () => {
    const impl = vi.fn(async () =>
      jsonResponse({
        data: [{ sub: "u1", name: "Ada", email: "a@x.com", email_verified: true, status: "active", updated_at: "2026-09-01T00:00:00Z" }],
        next_cursor: "c-2",
      }),
    ) as FetchImpl;
    const client = clientWith(impl);
    const page = await client.directoryPage("at", { cursor: "c-1", updatedSince: new Date("2026-09-01T00:00:00Z"), limit: 50 });
    expect(page.nextCursor).toBe("c-2");
    expect(page.data[0]?.sub).toBe("u1");
    const call = callAt(impl);
    expect(call[0]).toBe(
      "https://account.example.com/api/v1/directory/users?updated_since=2026-09-01T00%3A00%3A00.000Z&cursor=c-1&limit=50",
    );
    expect(headerOf(call, "authorization")).toBe("Bearer at");
  });

  it("rejects a limit outside 1–200 before any request", async () => {
    const impl = vi.fn(async () => jsonResponse({})) as FetchImpl;
    const client = clientWith(impl);
    await expect(client.directoryPage("at", { limit: 0 })).rejects.toBeInstanceOf(ConfigurationInvalidError);
    await expect(client.directoryPage("at", { limit: 201 })).rejects.toBeInstanceOf(ConfigurationInvalidError);
    expect(impl).not.toHaveBeenCalled();
  });

  it("throws RequestFailedError on non-2xx", async () => {
    const client = clientWith(vi.fn(async () => jsonResponse({ detail: "no" }, { status: 403 })) as FetchImpl);
    await expect(client.directoryPage("at")).rejects.toBeInstanceOf(RequestFailedError);
  });
});

describe("retry policy", () => {
  it("retries 5xx and succeeds within 3 attempts", async () => {
    const impl = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({}, { status: 500 }))
      .mockResolvedValueOnce(jsonResponse({}, { status: 502 }))
      .mockResolvedValueOnce(jsonResponse({ access_token: "at" })) as unknown as FetchImpl;
    const client = clientWith(impl);
    await expect(client.exchangeCode("c", "v")).resolves.toMatchObject({ accessToken: "at" });
    expect(impl).toHaveBeenCalledTimes(3);
  });

  it("throws RequestFailedError after exhausting attempts on 5xx", async () => {
    const impl = vi.fn(async () => jsonResponse({}, { status: 503, headers: { "x-request-id": "req-9" } })) as FetchImpl;
    const client = clientWith(impl);
    const error = await client.exchangeCode("c", "v").catch((e) => e);
    expect(error).toBeInstanceOf(RequestFailedError);
    expect(error.requestId).toBe("req-9");
    expect(impl).toHaveBeenCalledTimes(3);
  });

  it("throws RateLimitedError on 429 without retrying, with retryAfterMs from a numeric Retry-After", async () => {
    const impl = vi.fn(async () => jsonResponse({}, { status: 429, headers: { "retry-after": "17" } })) as FetchImpl;
    const client = clientWith(impl);
    const error: RateLimitedError = await client.exchangeCode("c", "v").catch((e) => e);
    expect(error).toBeInstanceOf(RateLimitedError);
    expect(error.retryAfterMs).toBe(17_000);
    expect(impl).toHaveBeenCalledOnce();
  });

  it("leaves retryAfterMs undefined for a non-numeric Retry-After", async () => {
    const client = clientWith(
      vi.fn(async () => jsonResponse({}, { status: 429, headers: { "retry-after": "Wed, 21 Oct 2026 07:28:00 GMT" } })) as FetchImpl,
    );
    const error: RateLimitedError = await client.exchangeCode("c", "v").catch((e) => e);
    expect(error.retryAfterMs).toBeUndefined();
  });

  it("never retries 4xx (single call for invalid_grant)", async () => {
    const impl = vi.fn(async () =>
      jsonResponse({ error: "invalid_grant", error_description: "token reused" }, { status: 400 }),
    ) as FetchImpl;
    const client = clientWith(impl);
    await expect(client.exchangeCode("c", "v")).rejects.toBeInstanceOf(InvalidGrantError);
    expect(impl).toHaveBeenCalledOnce();
  });

  it("throws RequestFailedError after 3 connection errors", async () => {
    const impl = vi.fn(async () => {
      throw new TypeError("fetch failed");
    }) as FetchImpl;
    const client = clientWith(impl);
    await expect(client.exchangeCode("c", "v")).rejects.toThrow(/Could not reach the Reducates Account server/);
    expect(impl).toHaveBeenCalledTimes(3);
  });
});

describe("OAuth error mapping", () => {
  it("maps 400 invalid_grant to InvalidGrantError (a TokenExchangeFailedError)", async () => {
    const client = clientWith(
      vi.fn(async () => jsonResponse({ error: "invalid_grant", error_description: "revoked" }, { status: 400 })) as FetchImpl,
    );
    const error = await client.refresh("rt").catch((e) => e);
    expect(error).toBeInstanceOf(InvalidGrantError);
    expect(error).toBeInstanceOf(TokenExchangeFailedError);
    expect(error.errorDescription).toBe("revoked");
  });

  it("maps 401 invalid_grant to InvalidGrantError with the generic token-endpoint description when absent", async () => {
    const client = clientWith(vi.fn(async () => jsonResponse({ error: "invalid_grant" }, { status: 401 })) as FetchImpl);
    const error = await client.refresh("rt").catch((e) => e);
    expect(error).toBeInstanceOf(InvalidGrantError);
    expect(error.errorDescription).toBe("The token endpoint rejected the request.");
  });

  it("maps other 400/401 errors to TokenExchangeFailedError with defaults", async () => {
    const client = clientWith(vi.fn(async () => jsonResponse({ message: "nope" }, { status: 401 })) as FetchImpl);
    const error = await client.refresh("rt").catch((e) => e);
    expect(error).toBeInstanceOf(TokenExchangeFailedError);
    expect(error).not.toBeInstanceOf(InvalidGrantError);
    expect(error.errorCode).toBe("invalid_request");
    expect(error.errorDescription).toBe("The token endpoint rejected the request.");
  });
});

describe("configuration enforcement", () => {
  it("rejects a non-HTTPS serverUrl at client creation, before any fetch", () => {
    const impl = vi.fn(async () => jsonResponse({})) as FetchImpl;
    expect(() =>
      createReducatesAccountClient({ ...BASE, serverUrl: "http://account.example.com", fetchImpl: impl as unknown as typeof fetch }),
    ).toThrow(ConfigurationInvalidError);
    expect(impl).not.toHaveBeenCalled();
  });
});

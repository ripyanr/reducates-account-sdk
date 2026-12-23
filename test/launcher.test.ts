import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createReducatesAccountClient } from "../src/client/client";
import { RateLimitedError, RequestFailedError } from "../src/client/errors";
import { verifyLauncherAccessRequest } from "../src/launcher/access";
import type { FetchCall } from "./helpers";

const BASE = {
  serverUrl: "https://account.example.com",
  clientId: "client-123",
  clientSecret: "secret-abc",
};

const APPS = [
  {
    key: "account",
    name: "Account",
    url: "https://account.example.com/account",
    icon: "https://account.example.com/launcher/icons/account.svg",
  },
  {
    key: "mail",
    name: "Mail",
    url: "https://mail.example.com/admin",
    icon: "https://account.example.com/launcher/icons/mail.svg?v=1",
  },
];

/** HMAC-SHA256("launcher-access\nclient-123\nsub-1\n1700000000", "secret-abc"), computed with openssl. */
const GOLDEN_SIG = "a35dad5cc77f8b2ffe92fddc04cd3968eafe070e814ad671e9b3aeb06edd88a8";
const TS = 1_700_000_000;
const VALID_BODY = { sub: "sub-1", ts: TS, sig: GOLDEN_SIG };

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    ...init,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
}

function clientWith(impl: ReturnType<typeof vi.fn>) {
  return createReducatesAccountClient({ ...BASE, fetchImpl: impl as unknown as typeof fetch });
}

let warnSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("client.launcher", () => {
  it("posts the sub as a form field with Basic client authentication", async () => {
    const impl = vi.fn(async () => jsonResponse({ apps: APPS }));

    await expect(clientWith(impl).launcher("sub-1")).resolves.toEqual(APPS);

    const [url, init] = impl.mock.calls[0] as unknown as FetchCall;
    expect(url).toBe("https://account.example.com/oauth/launcher");
    expect(init?.method).toBe("POST");
    const headers = new Headers(init?.headers as HeadersInit);
    expect(headers.get("authorization")).toBe(`Basic ${btoa("client-123:secret-abc")}`);
    expect(headers.get("content-type")).toBe("application/x-www-form-urlencoded");
    expect(headers.get("accept")).toBe("application/json");
    expect(String(init?.body)).toBe("sub=sub-1");
  });

  it("returns an empty list as is", async () => {
    await expect(clientWith(vi.fn(async () => jsonResponse({ apps: [] }))).launcher("sub-1")).resolves.toEqual([]);
  });

  it("drops entries that do not carry all four string fields", async () => {
    const impl = vi.fn(async () =>
      jsonResponse({ apps: [null, "mail", { key: "core", name: "Reducates" }, { ...APPS[1], extra: true }] }),
    );
    await expect(clientWith(impl).launcher("sub-1")).resolves.toEqual([APPS[1]]);
  });

  it("uses a 5 second timeout regardless of the configured transport timeout", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    const impl = vi.fn(async () => jsonResponse({ apps: [] }));
    await createReducatesAccountClient({
      ...BASE,
      http: { timeoutMs: 30_000 },
      fetchImpl: impl as unknown as typeof fetch,
    }).launcher("sub-1");
    expect(timeout).toHaveBeenCalledExactlyOnceWith(5_000);
  });

  it("makes one attempt on a connection error", async () => {
    const impl = vi.fn(async () => {
      throw new TypeError("fetch failed");
    });
    await expect(clientWith(impl).launcher("sub-1")).rejects.toBeInstanceOf(RequestFailedError);
    expect(impl).toHaveBeenCalledOnce();
    expect(warnSpy).toHaveBeenCalled();
  });

  it.each([400, 401, 404, 500, 503])("throws RequestFailedError on HTTP %i after one attempt", async (status) => {
    const impl = vi.fn(async () => jsonResponse({ error: "invalid_client" }, { status }));
    await expect(clientWith(impl).launcher("sub-1")).rejects.toMatchObject({ name: "RequestFailedError", status });
    expect(impl).toHaveBeenCalledOnce();
  });

  it("throws RateLimitedError on 429", async () => {
    const impl = vi.fn(async () => jsonResponse({}, { status: 429, headers: { "retry-after": "5" } }));
    await expect(clientWith(impl).launcher("sub-1")).rejects.toBeInstanceOf(RateLimitedError);
  });

  it.each([
    ["not JSON", "<html></html>"],
    ["no apps field", "{}"],
    ["apps is not a list", '{"apps":{}}'],
  ])("throws RequestFailedError when the body is %s", async (_label, body) => {
    const impl = vi.fn(async () => new Response(body, { status: 200 }));
    await expect(clientWith(impl).launcher("sub-1")).rejects.toBeInstanceOf(RequestFailedError);
  });
});

describe("client.launcherScriptUrl", () => {
  it("points at the script on the Reducates Account server without a network call", () => {
    const impl = vi.fn();
    const client = createReducatesAccountClient({
      ...BASE,
      serverUrl: "https://account.example.com/",
      fetchImpl: impl as unknown as typeof fetch,
    });
    expect(client.launcherScriptUrl()).toBe("https://account.example.com/launcher/launcher.js");
    expect(impl).not.toHaveBeenCalled();
  });
});

describe("verifyLauncherAccessRequest", () => {
  const verify = (body: unknown, overrides: Partial<Parameters<typeof verifyLauncherAccessRequest>[0]> = {}) =>
    verifyLauncherAccessRequest({
      body,
      clientId: "client-123",
      clientSecret: "secret-abc",
      nowSec: TS,
      ...overrides,
    });

  it("accepts the golden vector as a parsed object or a raw JSON string", async () => {
    await expect(verify(VALID_BODY)).resolves.toEqual({ sub: "sub-1" });
    await expect(verify(JSON.stringify(VALID_BODY))).resolves.toEqual({ sub: "sub-1" });
  });

  it("accepts the edges of the default 300 second tolerance", async () => {
    await expect(verify(VALID_BODY, { nowSec: TS + 300 })).resolves.toEqual({ sub: "sub-1" });
    await expect(verify(VALID_BODY, { nowSec: TS - 300 })).resolves.toEqual({ sub: "sub-1" });
  });

  it("rejects a timestamp outside the tolerance in either direction", async () => {
    await expect(verify(VALID_BODY, { nowSec: TS + 301 })).resolves.toBeNull();
    await expect(verify(VALID_BODY, { nowSec: TS - 301 })).resolves.toBeNull();
    await expect(verify(VALID_BODY, { nowSec: TS + 11, toleranceSec: 10 })).resolves.toBeNull();
    await expect(verify(VALID_BODY, { toleranceSec: Number.NaN })).resolves.toBeNull();
  });

  it("defaults nowSec to the current time", async () => {
    vi.spyOn(Date, "now").mockReturnValue(TS * 1000);
    await expect(
      verifyLauncherAccessRequest({ body: VALID_BODY, clientId: "client-123", clientSecret: "secret-abc" }),
    ).resolves.toEqual({ sub: "sub-1" });
  });

  it("rejects a signature made for another client, secret, sub or timestamp", async () => {
    await expect(verify(VALID_BODY, { clientId: "client-999" })).resolves.toBeNull();
    await expect(verify(VALID_BODY, { clientSecret: "other" })).resolves.toBeNull();
    await expect(verify({ ...VALID_BODY, sub: "sub-2" })).resolves.toBeNull();
    await expect(verify({ ...VALID_BODY, ts: TS + 1 })).resolves.toBeNull();
  });

  it.each([
    ["not an object", 42],
    ["null", null],
    ["a list", [VALID_BODY]],
    ["invalid JSON", "{"],
    ["missing sub", { ts: TS, sig: GOLDEN_SIG }],
    ["empty sub", { ...VALID_BODY, sub: "" }],
    ["non-string sub", { ...VALID_BODY, sub: 1 }],
    ["missing ts", { sub: "sub-1", sig: GOLDEN_SIG }],
    ["string ts", { ...VALID_BODY, ts: String(TS) }],
    ["fractional ts", { ...VALID_BODY, ts: TS + 0.5 }],
    ["missing sig", { sub: "sub-1", ts: TS }],
    ["uppercase sig", { ...VALID_BODY, sig: GOLDEN_SIG.toUpperCase() }],
    ["truncated sig", { ...VALID_BODY, sig: GOLDEN_SIG.slice(0, 63) }],
  ])("rejects a body that is %s", async (_label, body) => {
    await expect(verify(body)).resolves.toBeNull();
  });

  it("rejects instead of throwing when the client credentials are empty", async () => {
    await expect(verify(VALID_BODY, { clientSecret: "" })).resolves.toBeNull();
    await expect(verify(VALID_BODY, { clientId: "" })).resolves.toBeNull();
  });
});

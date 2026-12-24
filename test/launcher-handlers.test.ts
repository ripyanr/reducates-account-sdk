import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ConfigurationInvalidError } from "../src/client/errors";
import { createLauncherAccessHandler, createLauncherHandler } from "../src/next/launcher";

const APPS = [
  {
    key: "mail",
    name: "Mail",
    url: "https://mail.example.com/admin",
    icon: "https://account.example.com/launcher/icons/mail.svg",
  },
];

const TS = 1_700_000_000;
/** HMAC-SHA256("launcher-access\nclient-123\nsub-1\n1700000000", "secret-abc"), computed with openssl. */
const SIG = "a35dad5cc77f8b2ffe92fddc04cd3968eafe070e814ad671e9b3aeb06edd88a8";

function configWith(fetchImpl: ReturnType<typeof vi.fn> = vi.fn()) {
  return {
    serverUrl: "https://account.example.com",
    clientId: "client-123",
    clientSecret: "secret-abc",
    fetchImpl: fetchImpl as unknown as typeof fetch,
  };
}

const browserRequest = () => new Request("https://app.example.com/api/reducates-account/launcher");

const probeRequest = (body: unknown) =>
  new Request("https://app.example.com/api/reducates-account/launcher/access", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });

beforeEach(() => {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(Date, "now").mockReturnValue(TS * 1000);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("createLauncherHandler", () => {
  it("returns the apps for the signed-in subject", async () => {
    const fetchImpl = vi.fn(async () => Response.json({ apps: APPS }));
    const getSub = vi.fn(async () => "sub-1");
    const request = browserRequest();

    const response = await createLauncherHandler({ config: configWith(fetchImpl), getSub })(request);

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    await expect(response.json()).resolves.toEqual({ apps: APPS });
    expect(getSub).toHaveBeenCalledWith(request);
    expect(fetchImpl).toHaveBeenCalledOnce();
  });

  it.each([null, undefined])("answers 401 for a guest (getSub returns %s)", async (sub) => {
    const fetchImpl = vi.fn();
    const handler = createLauncherHandler({ config: configWith(fetchImpl), getSub: () => sub as null });

    const response = await handler(browserRequest());

    expect(response.status).toBe(401);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("answers an empty list for a signed-in user without a linked identity", async () => {
    const fetchImpl = vi.fn();
    const handler = createLauncherHandler({ config: configWith(fetchImpl), getSub: () => "" });

    const response = await handler(browserRequest());

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ apps: [] });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it.each([
    ["rejects the client", () => Promise.resolve(Response.json({ error: "invalid_client" }, { status: 401 }))],
    ["is rate limiting", () => Promise.resolve(new Response(null, { status: 429 }))],
    ["is unreachable", () => Promise.reject(new TypeError("fetch failed"))],
  ])("answers 502 with an empty list when Reducates Account %s", async (_label, respond) => {
    const handler = createLauncherHandler({ config: configWith(vi.fn(respond)), getSub: () => "sub-1" });

    const response = await handler(browserRequest());

    expect(response.status).toBe(502);
    expect(response.headers.get("cache-control")).toBe("no-store");
    await expect(response.json()).resolves.toEqual({ apps: [] });
  });

  it("validates the configuration when the handler is created", () => {
    expect(() => createLauncherHandler({ config: { ...configWith(), clientSecret: "" }, getSub: () => null })).toThrow(
      ConfigurationInvalidError,
    );
  });
});

describe("createLauncherAccessHandler", () => {
  const valid = { sub: "sub-1", ts: TS, sig: SIG };

  it("returns the path for a signed request", async () => {
    const resolvePath = vi.fn(async () => "/portal?tab=1");
    const handler = createLauncherAccessHandler({ config: configWith(), resolvePath });

    const response = await handler(probeRequest(valid));

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    await expect(response.json()).resolves.toEqual({ access: true, path: "/portal?tab=1" });
    expect(resolvePath).toHaveBeenCalledExactlyOnceWith("sub-1");
  });

  it("denies access when resolvePath returns null", async () => {
    const handler = createLauncherAccessHandler({ config: configWith(), resolvePath: () => null });

    const response = await handler(probeRequest(valid));

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ access: false, path: null });
  });

  it("allows the root path", async () => {
    const handler = createLauncherAccessHandler({ config: configWith(), resolvePath: () => "/" });
    const response = await handler(probeRequest(valid));
    await expect(response.json()).resolves.toEqual({ access: true, path: "/" });
  });

  it.each([
    "",
    "portal",
    "//evil.example.com",
    "/\\evil.example.com",
    "/portal\\x",
    "https://evil.example.com",
    "/\t/evil.example.com",
    "/portal\r\nSet-Cookie: a=b",
    "/portal\u0000",
    "/portal\u007f",
  ])("treats the unsafe path %j as no access", async (path) => {
    const handler = createLauncherAccessHandler({ config: configWith(), resolvePath: () => path });

    const response = await handler(probeRequest(valid));

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ access: false, path: null });
  });

  it.each([
    ["a bad signature", { ...valid, sig: "0".repeat(64) }],
    ["a stale timestamp", { ...valid, ts: TS - 301 }],
    ["no signature", { sub: "sub-1", ts: TS }],
    ["a body that is not JSON", "sub=sub-1"],
  ])("answers 401 invalid_signature for %s without resolving", async (_label, body) => {
    const resolvePath = vi.fn(() => "/portal");
    const handler = createLauncherAccessHandler({ config: configWith(), resolvePath });

    const response = await handler(probeRequest(body));

    expect(response.status).toBe(401);
    expect(response.headers.get("cache-control")).toBe("no-store");
    await expect(response.json()).resolves.toEqual({ error: "invalid_signature" });
    expect(resolvePath).not.toHaveBeenCalled();
  });
});

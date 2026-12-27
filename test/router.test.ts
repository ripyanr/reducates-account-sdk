import { createHmac } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createReducatesAccountRouter } from "../src/next/router";
import type { FetchCall } from "./helpers";

const WEBHOOK_SECRET = "whsec_0123456789abcdef0123456789abcdef";

const CONFIG = {
  serverUrl: "https://account.example.com",
  clientId: "client-id",
  clientSecret: "client-secret",
  redirectUri: "https://app.example.com/api/reducates-account/callback",
  scopes: ["profile", "email"],
  http: { backoffMs: 1 },
};

const TOKEN_BODY = { access_token: "at-1", refresh_token: "rt-1", expires_in: 900, scope: "profile email" };
const USERINFO_BODY = { sub: "user-sub-1", name: "Ada", email: "ada@example.com", email_verified: true };

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    ...init,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
}

/** Mock fetch that serves token + userinfo and records calls. */
function makeBackendMock(overrides: { token?: ResponseInit["status"]; tokenBody?: unknown } = {}) {
  const impl = vi.fn(async (url: string | URL | RequestInfo, init?: RequestInit): Promise<Response> => {
    const target = String((url as URL).href ?? url);
    if (target.endsWith("/oauth/token")) {
      if (overrides.token) return jsonResponse(overrides.tokenBody ?? { error: "invalid_grant" }, { status: overrides.token });
      return jsonResponse(TOKEN_BODY);
    }
    if (target.endsWith("/api/v1/userinfo")) return jsonResponse(USERINFO_BODY);
    if (target.endsWith("/oauth/revoke")) return jsonResponse({});
    throw new Error(`unexpected fetch: ${target}`);
  });
  return impl;
}

function setCookieLines(response: Response): string[] {
  return response.headers.getSetCookie();
}

const FLOW_PREFIX = "reducates_account_sso_flow_";

/** The cookie of the sign-in a response starts, as `name=value`. */
function flowCookieOf(response: Response): string {
  const line = setCookieLines(response).find((line) => line.startsWith(FLOW_PREFIX) && !line.includes("Max-Age=0"));
  return line?.split(";")[0] ?? "";
}

/** What that cookie keeps. */
function flowOf(response: Response) {
  const pair = flowCookieOf(response);
  const [state, verifier, silent, returnTo] = JSON.parse(decodeURIComponent(pair.slice(pair.indexOf("=") + 1)));
  return { state, verifier, silent, returnTo: returnTo ?? undefined } as { state: string; verifier: string; silent: boolean; returnTo?: string };
}

async function loginAndGetFlow(router: { GET(request: Request): Promise<Response> }, next?: string) {
  const query = next ? `?next=${encodeURIComponent(next)}` : "";
  const response = await router.GET(new Request(`https://app.example.com/api/reducates-account/login${query}`));
  expect(response.status).toBe(302);
  const location = new URL(response.headers.get("location")!);
  return {
    ...flowOf(response),
    response,
    cookie: flowCookieOf(response),
    cookieLines: setCookieLines(response),
    location,
  };
}

let warnSpy: ReturnType<typeof vi.spyOn>;
let errorSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  warnSpy.mockRestore();
  errorSpy.mockRestore();
});

describe("GET /api/reducates-account/login", () => {
  it("redirects to the authorize URL with state, PKCE S256, and flow cookies", async () => {
    const impl = makeBackendMock();
    const router = createReducatesAccountRouter({ config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch }, onLogin: vi.fn() });
    const flow = await loginAndGetFlow(router);

    const params = flow.location.searchParams;
    expect(flow.location.origin + flow.location.pathname).toBe("https://account.example.com/oauth/authorize");
    expect(params.get("response_type")).toBe("code");
    expect(params.get("client_id")).toBe("client-id");
    expect(params.get("redirect_uri")).toBe(CONFIG.redirectUri);
    expect(params.get("scope")).toBe("profile email");
    expect(params.get("state")).toBe(flow.state);
    expect(params.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.get("code_challenge_method")).toBe("S256");
    expect(params.get("prompt")).toBeNull();

    expect(flow.state).toMatch(/^[0-9a-f]{64}$/);
    expect(flow.verifier).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(flow.cookieLines).toHaveLength(1);
    for (const line of flow.cookieLines) {
      expect(line).toContain("HttpOnly");
      expect(line).toContain("SameSite=Lax");
      expect(line).toContain("Max-Age=600");
      expect(line).toContain("Path=/api/reducates-account");
      expect(line).toContain("Secure"); // request URL was https
    }
  });

  it("stores a sanitized ?next= with the flow", async () => {
    const impl = makeBackendMock();
    const router = createReducatesAccountRouter({ config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch }, onLogin: vi.fn() });
    const flow = await loginAndGetFlow(router, "/dashboard");
    expect(flow.returnTo).toBe("/dashboard");
    expect(flow.cookieLines).toHaveLength(1);
  });

  it.each(["//evil.com", "https://evil.com", "http://evil.com/x", "\\evil.com", "/\\evil.com", "javascript:alert(1)", ""])(
    "rejects unsafe next=%p and stores no destination",
    async (next) => {
      const impl = makeBackendMock();
      const router = createReducatesAccountRouter({ config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch }, onLogin: vi.fn() });
      const flow = await loginAndGetFlow(router, next);
      expect(flow.returnTo).toBeUndefined();
    },
  );

  it("accepts a same-origin absolute next=", async () => {
    const impl = makeBackendMock();
    const router = createReducatesAccountRouter({ config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch }, onLogin: vi.fn() });
    const flow = await loginAndGetFlow(router, "https://app.example.com/settings");
    expect(flow.returnTo).toBe("https://app.example.com/settings");
  });

  it("supports prompt via config", async () => {
    const impl = makeBackendMock();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, prompt: "login", fetchImpl: impl as unknown as typeof fetch },
      onLogin: vi.fn(),
    });
    const flow = await loginAndGetFlow(router);
    expect(flow.location.searchParams.get("prompt")).toBe("login");
  });
});

describe("GET /api/reducates-account/callback", () => {
  function makeRouter(impl: ReturnType<typeof makeBackendMock>) {
    const onLogin = vi.fn(async () => undefined);
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin,
      redirects: { afterLogin: "/home", onError: "/login?error=sso" },
    });
    return { router, onLogin };
  }

  function callbackRequest(cookie: string, query: string): Request {
    return new Request(`https://app.example.com/api/reducates-account/callback${query}`, {
      headers: cookie ? { cookie } : {},
    });
  }

  it("exchanges the code, calls onLogin with parsed userinfo and tokens, and redirects", async () => {
    const impl = makeBackendMock();
    const { router, onLogin } = makeRouter(impl);
    const flow = await loginAndGetFlow(router);

    const response = await router.GET(
      callbackRequest(flow.cookie, `?code=abc123&state=${flow.state}`),
    );
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/home");

    expect(onLogin).toHaveBeenCalledOnce();
    const arg = (onLogin.mock.calls[0] as unknown[])[0] as { userinfo: unknown; tokens: unknown; request: Request };
    expect(arg.userinfo).toMatchObject({ sub: "user-sub-1", email: "ada@example.com" });
    expect(arg.tokens).toMatchObject({ accessToken: "at-1", refreshToken: "rt-1" });
    expect(arg.request).toBeInstanceOf(Request);

    // exchange used the config redirect_uri and the PKCE verifier
    const tokenCall = (impl.mock.calls.find((call) => String(call[0]).endsWith("/oauth/token")) ?? []) as unknown as FetchCall;
    const form = new URLSearchParams(String(tokenCall[1]?.body ?? ""));
    expect(form.get("code")).toBe("abc123");
    expect(form.get("code_verifier")).toBe(flow.verifier);
    expect(form.get("redirect_uri")).toBe(CONFIG.redirectUri);
  });

  it("ignores a redirect_uri passed in the callback query (config wins)", async () => {
    const impl = makeBackendMock();
    const { router } = makeRouter(impl);
    const flow = await loginAndGetFlow(router);
    const response = await router.GET(
      callbackRequest(flow.cookie, `?code=abc&state=${flow.state}&redirect_uri=https://evil.com/cb`),
    );
    expect(response.status).toBe(302);
    const tokenCall = (impl.mock.calls.find((call) => String(call[0]).endsWith("/oauth/token")) ?? []) as unknown as FetchCall;
    expect(new URLSearchParams(String(tokenCall[1]?.body ?? "")).get("redirect_uri")).toBe(CONFIG.redirectUri);
  });

  it("clears the single-use flow cookie and checked cookie on success", async () => {
    const impl = makeBackendMock();
    const { router } = makeRouter(impl);
    const flow = await loginAndGetFlow(router);
    const response = await router.GET(callbackRequest(flow.cookie, `?code=abc&state=${flow.state}`));
    const clears = setCookieLines(response).filter((line) => line.includes("Max-Age=0"));
    expect(clears.map((line) => line.split("=")[0])).toEqual([
      flow.cookie.split("=")[0],
      "reducates_account_sso_checked",
    ]);
  });

  it("rejects a mismatched state", async () => {
    const impl = makeBackendMock();
    const { router, onLogin } = makeRouter(impl);
    const flow = await loginAndGetFlow(router);
    const response = await router.GET(callbackRequest(flow.cookie, "?code=abc&state=tampered"));
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/login?error=sso");
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("rejects a callback without the state cookie (deleted after first use)", async () => {
    const impl = makeBackendMock();
    const { router, onLogin } = makeRouter(impl);
    const flow = await loginAndGetFlow(router);
    const response = await router.GET(callbackRequest("", `?code=abc&state=${flow.state}`));
    expect(response.headers.get("location")).toBe("/login?error=sso");
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("a replayed code exchange fails against the single-use server code and lands on onError", async () => {
    const impl = makeBackendMock({ token: 400, tokenBody: { error: "invalid_grant", error_description: "code already redeemed" } });
    const { router, onLogin } = makeRouter(impl);
    const flow = await loginAndGetFlow(router);
    const response = await router.GET(callbackRequest(flow.cookie, `?code=abc&state=${flow.state}`));
    expect(response.headers.get("location")).toBe("/login?error=sso");
    expect(onLogin).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalled();
  });

  it("lets every tab finish its own sign-in, in any order", async () => {
    const impl = makeBackendMock();
    const { router, onLogin } = makeRouter(impl);
    const flows = [
      await loginAndGetFlow(router, "/one"),
      await loginAndGetFlow(router, "/two"),
      await loginAndGetFlow(router, "/three"),
    ];
    const jar = flows.map((flow) => flow.cookie).join("; ");

    for (const flow of [flows[1]!, flows[2]!, flows[0]!]) {
      const response = await router.GET(callbackRequest(jar, `?code=abc&state=${flow.state}`));
      expect(response.headers.get("location")).toBe(flow.returnTo);
      const cleared = setCookieLines(response).filter((line) => line.startsWith(FLOW_PREFIX));
      expect(cleared.map((line) => line.split("=")[0])).toEqual([flow.cookie.split("=")[0]]);
      const tokenCall = impl.mock.calls.filter((call) => String(call[0]).endsWith("/oauth/token")).at(-1) as unknown as FetchCall;
      expect(new URLSearchParams(String(tokenCall[1]?.body)).get("code_verifier")).toBe(flow.verifier);
    }
    expect(onLogin).toHaveBeenCalledTimes(3);
  });

  it("does not take a silent check in one tab for the sign-in in another", async () => {
    const { router } = makeRouter(makeBackendMock());
    const silent = await router.GET(new Request("https://app.example.com/api/reducates-account/silent?next=%2Fpricing"));
    const login = await loginAndGetFlow(router);
    const jar = `${flowCookieOf(silent)}; ${login.cookie}`;

    const failed = await router.GET(callbackRequest(jar, `?error=login_required&state=${login.state}`));
    expect(failed.headers.get("location")).toBe("/login?error=sso");
    const checked = await router.GET(callbackRequest(jar, `?error=login_required&state=${flowOf(silent).state}`));
    expect(checked.headers.get("location")).toBe("/pricing");
  });

  it("leaves other sign-ins alone when a callback matches none", async () => {
    const { router } = makeRouter(makeBackendMock());
    const flow = await loginAndGetFlow(router);
    for (const query of ["?code=abc&state=tampered", `?code=abc&state=${flow.state.slice(0, 16)}x`, "?error=access_denied", "?code=abc"]) {
      const response = await router.GET(callbackRequest(flow.cookie, query));
      expect(response.headers.get("location")).toBe("/login?error=sso");
      expect(setCookieLines(response)).toEqual([]);
    }
  });

  it.each(["not-json", "null", "{}", '["only-state"]', "[1,2,3]"])("rejects a damaged flow cookie (%s)", async (value) => {
    const { router, onLogin } = makeRouter(makeBackendMock());
    const flow = await loginAndGetFlow(router);
    const cookie = `${flow.cookie.split("=")[0]}=${encodeURIComponent(value)}`;
    const response = await router.GET(callbackRequest(cookie, `?code=abc&state=${flow.state}`));
    expect(response.headers.get("location")).toBe("/login?error=sso");
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("forgets the oldest sign-ins before the cookies outgrow the request header", async () => {
    const { router } = makeRouter(makeBackendMock());
    const start = async (jar: string[], next: string) => {
      const response = await router.GET(
        new Request(`https://app.example.com/api/reducates-account/login?next=${encodeURIComponent(next)}`, {
          headers: { cookie: ["theme=dark", ...jar].join("; ") },
        }),
      );
      const gone = setCookieLines(response).filter((line) => line.includes("Max-Age=0")).map((line) => line.split("=")[0]);
      return [...jar.filter((pair) => !gone.includes(pair.split("=")[0])), flowCookieOf(response)];
    };

    let short: string[] = [];
    let long: string[] = [];
    for (let i = 0; i < 14; i++) {
      short = await start(short, "/dashboard");
      long = await start(long, `/search?q=${"a".repeat(1500)}`);
    }
    expect(short).toHaveLength(10);
    expect(long.length).toBeGreaterThanOrEqual(2);
    expect(long.join("; ").length).toBeLessThan(6000);
  });

  it("gives up the destination rather than the sign-in when a cookie cannot hold it", async () => {
    const { router } = makeRouter(makeBackendMock());
    const flow = await loginAndGetFlow(router, `/search?q=${"a".repeat(5000)}`);
    expect(flow.returnTo).toBeUndefined();
    const response = await router.GET(callbackRequest(flow.cookie, `?code=abc&state=${flow.state}`));
    expect(response.headers.get("location")).toBe("/home");
  });

  it("redirects to onError without echoing provider error details", async () => {
    const impl = makeBackendMock();
    const { router, onLogin } = makeRouter(impl);
    const response = await router.GET(new Request("https://app.example.com/api/reducates-account/callback?error=access_denied&error_description=secret-detail"));
    expect(response.status).toBe(302);
    const location = response.headers.get("location")!;
    expect(location).toBe("/login?error=sso");
    expect(location).not.toContain("access_denied");
    expect(location).not.toContain("secret-detail");
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("merges Set-Cookie headers returned by onLogin into the redirect", async () => {
    const impl = makeBackendMock();
    const onLogin = vi.fn(
      async () => new Response(null, { headers: { "set-cookie": "app_session=s3; Path=/; HttpOnly" } }),
    );
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin,
      redirects: { afterLogin: "/home" },
    });
    const flow = await loginAndGetFlow(router);
    const response = await router.GET(callbackRequest(flow.cookie, `?code=abc&state=${flow.state}`));
    const names = setCookieLines(response).map((line) => line.split("=")[0]);
    expect(names).toContain("app_session");
    expect(names).toContain(flow.cookie.split("=")[0]); // the flow cookie is still cleared
  });

  it("redirects to the destination kept with the flow", async () => {
    const impl = makeBackendMock();
    const { router } = makeRouter(impl);
    const flow = await loginAndGetFlow(router, "/dashboard");
    const response = await router.GET(
      callbackRequest(flow.cookie, `?code=abc&state=${flow.state}`),
    );
    expect(response.headers.get("location")).toBe("/dashboard");
  });

  it("handles silent login_required cleanly with checked cookie and no warning", async () => {
    const impl = makeBackendMock();
    const onLogin = vi.fn();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin,
      redirects: { afterLogin: "/home", onError: "/auth/sso-error" },
      silentCooldownSec: 180,
    });
    const start = await router.GET(new Request("https://app.example.com/api/reducates-account/silent?next=%2Fpricing"));
    const response = await router.GET(
      callbackRequest(
        `${flowCookieOf(start)}; reducates_account_sso_epoch=epoch-42`,
        `?error=login_required&state=${flowOf(start).state}`,
      ),
    );
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/pricing");
    expect(onLogin).not.toHaveBeenCalled();
    expect(warnSpy).not.toHaveBeenCalled();

    const lines = setCookieLines(response);
    expect(lines.some((line) => line.startsWith(FLOW_PREFIX) && line.includes("Max-Age=0"))).toBe(true);
    const checked = lines.find((line) => line.startsWith("reducates_account_sso_checked="));
    expect(checked).toBeDefined();
    expect(checked).toContain("reducates_account_sso_checked=epoch-42");
    expect(checked).toContain("Max-Age=180");
    expect(checked).toContain("Path=/");
    expect(checked).toContain("HttpOnly");
    expect(checked).toContain("SameSite=Lax");
    expect(checked).toContain("Secure");
    expect(checked).not.toContain("Domain=");
  });

  it("falls back to checked=0 and afterLogin when hint and returnTo are absent on silent login_required", async () => {
    const impl = makeBackendMock();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin: vi.fn(),
      redirects: { afterLogin: "/home", onError: "/auth/sso-error" },
    });
    const start = await router.GET(new Request("https://app.example.com/api/reducates-account/silent"));
    const response = await router.GET(
      callbackRequest(flowCookieOf(start), `?error=login_required&state=${flowOf(start).state}`),
    );
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/home");
    const checked = setCookieLines(response).find((line) => line.startsWith("reducates_account_sso_checked="));
    expect(checked).toContain("reducates_account_sso_checked=0");
    expect(checked).toContain("Max-Age=300");
  });

  it("redirects login_required without silent cookie to onError", async () => {
    const impl = makeBackendMock();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin: vi.fn(),
      redirects: { afterLogin: "/home", onError: "/auth/sso-error" },
    });
    const response = await router.GET(
      new Request("https://app.example.com/api/reducates-account/callback?error=login_required&state=s1"),
    );
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/auth/sso-error");
    expect(warnSpy).toHaveBeenCalled();
  });
});

describe("GET /api/reducates-account/register and GET /api/reducates-account/silent", () => {
  it("redirects /register with prompt=create and flow cookies", async () => {
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: makeBackendMock() as unknown as typeof fetch },
      onLogin: vi.fn(),
    });
    const response = await router.GET(new Request("https://app.example.com/api/reducates-account/register?next=%2Fwelcome"));
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!);
    expect(location.searchParams.get("prompt")).toBe("create");
    expect(location.searchParams.get("response_mode")).toBeNull();
    const flow = flowOf(response);
    expect(flow.state).toMatch(/^[0-9a-f]{64}$/);
    expect(flow.verifier).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(flow.returnTo).toBe("/welcome");
    expect(flow.silent).toBe(false);
  });

  it("redirects /silent with prompt=none, response_mode=query, and a flow marked silent", async () => {
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: makeBackendMock() as unknown as typeof fetch },
      onLogin: vi.fn(),
      cookies: { domain: "app.example.com" },
    });
    const response = await router.GET(new Request("https://app.example.com/api/reducates-account/silent?next=%2Fdashboard"));
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!);
    expect(location.searchParams.get("prompt")).toBe("none");
    expect(location.searchParams.get("response_mode")).toBe("query");
    expect(flowOf(response)).toMatchObject({ silent: true, returnTo: "/dashboard" });
  });
});

describe("POST /api/reducates-account/logout", () => {
  it("revokes both tokens best-effort, calls onLogout, sets checked=0, and redirects to signed global logout URL by default", async () => {
    const impl = makeBackendMock();
    const onLogout = vi.fn();
    const onGetTokens = vi.fn(async () => ({ accessToken: "at-1", refreshToken: "rt-1" }));
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin: vi.fn(),
      onLogout,
      onGetTokens,
      redirects: { afterLogout: "/bye" },
      postLogoutRedirectUri: "https://app.example.com/bye",
    });

    const flows = [await loginAndGetFlow(router), await loginAndGetFlow(router)];
    const response = await router.POST(
      new Request("https://app.example.com/api/reducates-account/logout", {
        method: "POST",
        headers: { cookie: flows.map((flow) => flow.cookie).join("; ") },
      }),
    );
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!);
    expect(location.origin + location.pathname).toBe("https://account.example.com/oauth/logout");
    expect(location.searchParams.get("client_id")).toBe("client-id");
    expect(location.searchParams.get("post_logout_redirect_uri")).toBe("https://app.example.com/bye");
    expect(location.searchParams.get("ts")).toMatch(/^\d+$/);
    expect(location.searchParams.get("sig")).toMatch(/^[0-9a-f]{64}$/);

    const revokeCalls = impl.mock.calls.filter((call) => String(call[0]).endsWith("/oauth/revoke")) as unknown as FetchCall[];
    expect(revokeCalls).toHaveLength(2);
    const hints = revokeCalls.map((call) => new URLSearchParams(String(call[1]?.body ?? "")).get("token_type_hint"));
    expect(hints).toEqual(["refresh_token", "access_token"]);
    expect(onLogout).toHaveBeenCalledOnce();
    expect(onGetTokens).toHaveBeenCalledOnce();
    const lines = setCookieLines(response);
    expect(lines.filter((line) => line.includes("Max-Age=0")).map((line) => line.split("=")[0])).toEqual(
      flows.map((flow) => flow.cookie.split("=")[0]),
    );
    const checked = lines.find((line) => line.startsWith("reducates_account_sso_checked="));
    expect(checked).toContain("reducates_account_sso_checked=0");
    expect(checked).toContain("Path=/");
    expect(checked).not.toContain("Domain=");
  });

  it("redirects to afterLogout and still sets checked=0 when globalLogout is false", async () => {
    const impl = makeBackendMock();
    const onLogout = vi.fn();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin: vi.fn(),
      onLogout,
      globalLogout: false,
      redirects: { afterLogout: "/bye" },
    });

    const response = await router.POST(new Request("https://app.example.com/api/reducates-account/logout", { method: "POST" }));
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/bye");
    expect(onLogout).toHaveBeenCalledOnce();
    expect(setCookieLines(response).some((line) => line.startsWith("reducates_account_sso_checked=0"))).toBe(true);
  });

  it("tolerates revoke transport failures and logs a warning", async () => {
    const impl = vi.fn(async (url: string | URL | RequestInfo): Promise<Response> => {
      const target = String(url);
      if (target.endsWith("/oauth/revoke")) return jsonResponse({}, { status: 503 });
      throw new Error(`unexpected fetch: ${target}`);
    });
    const onLogout = vi.fn();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: impl as unknown as typeof fetch },
      onLogin: vi.fn(),
      onLogout,
      onGetTokens: async () => ({ refreshToken: "rt-1" }),
      redirects: { afterLogout: "/bye" },
    });
    const response = await router.POST(new Request("https://app.example.com/api/reducates-account/logout", { method: "POST" }));
    expect(response.status).toBe(302);
    expect(onLogout).toHaveBeenCalledOnce();
    expect(warnSpy).toHaveBeenCalled();
  });

  it("rejects GET /logout with 405 (CSRF: POST-only)", async () => {
    const router = createReducatesAccountRouter({ config: { ...CONFIG, fetchImpl: makeBackendMock() as unknown as typeof fetch }, onLogin: vi.fn() });
    const response = await router.GET(new Request("https://app.example.com/api/reducates-account/logout"));
    expect(response.status).toBe(405);
  });
});

describe("POST /api/reducates-account/webhook", () => {
  const BODY = JSON.stringify({
    id: "01JZZTESTEVENTID000000000",
    type: "user.updated",
    occurred_at: "2026-09-05T08:21:04Z",
    actor: { type: "system" },
    data: { sub: "user-sub-1", name: "Ada", email: "ada@example.com" },
    changed: ["name"],
  });

  function webhookHeaders(overrides: Record<string, string> = {}): Record<string, string> {
    const timestamp = new Date(Date.now() - 5_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const signature = `sha256=${createHmac("sha256", WEBHOOK_SECRET).update(BODY, "utf8").digest("hex")}`;
    return {
      "content-type": "application/json",
      "x-reducates-account-event-id": "01JZZTESTEVENTID000000000",
      "x-reducates-account-delivery-id": "01JZZTESTDELIVERY00000000",
      "x-reducates-account-event-type": "user.updated",
      "x-reducates-account-timestamp": timestamp,
      "x-reducates-account-signature": signature,
      ...overrides,
    };
  }

  function webhookRequest(headers: Record<string, string>, body: string = BODY): Request {
    return new Request("https://app.example.com/api/reducates-account/webhook", { method: "POST", headers, body });
  }

  function makeWebhookRouter(handlers: {
    onEvent?: Record<string, (event: never) => Promise<void> | void>;
    isDuplicateEvent?: (eventId: string) => Promise<boolean> | boolean;
    onUnknownEvent?: (event: never) => Promise<void> | void;
  }) {
    const onLogin = vi.fn();
    const router = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: makeBackendMock() as unknown as typeof fetch },
      onLogin,
      webhook: { secrets: [WEBHOOK_SECRET] },
      onEvent: handlers.onEvent as never,
      onUnknownEvent: handlers.onUnknownEvent as never,
      isDuplicateEvent: handlers.isDuplicateEvent,
    });
    return { router, onLogin };
  }

  it("verifies and dispatches to the typed handler, returning 200", async () => {
    const onUpdated = vi.fn();
    const { router } = makeWebhookRouter({ onEvent: { "user.updated": onUpdated } });
    const response = await router.POST(webhookRequest(webhookHeaders()));
    expect(response.status).toBe(200);
    expect(onUpdated).toHaveBeenCalledOnce();
    const event = onUpdated.mock.calls[0]![0] as { type: string; eventId: string; changed: string[]; data: { sub: string } };
    expect(event.type).toBe("user.updated");
    expect(event.eventId).toBe("01JZZTESTEVENTID000000000");
    expect(event.changed).toEqual(["name"]);
    expect(event.data.sub).toBe("user-sub-1");
  });

  it("answers 200 silently on an invalid signature without dispatching", async () => {
    const onUpdated = vi.fn();
    const { router } = makeWebhookRouter({ onEvent: { "user.updated": onUpdated } });
    const response = await router.POST(
      webhookRequest(webhookHeaders({ "x-reducates-account-signature": "sha256=" + "0".repeat(64) })),
    );
    expect(response.status).toBe(200);
    expect(onUpdated).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalled();
  });

  it("answers 200 silently when the timestamp is stale", async () => {
    const onUpdated = vi.fn();
    const { router } = makeWebhookRouter({ onEvent: { "user.updated": onUpdated } });
    const stale = new Date(Date.now() - 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const response = await router.POST(webhookRequest(webhookHeaders({ "x-reducates-account-timestamp": stale })));
    expect(response.status).toBe(200);
    expect(onUpdated).not.toHaveBeenCalled();
  });

  it("skips duplicate event ids (200, no dispatch)", async () => {
    const onUpdated = vi.fn();
    const isDuplicateEvent = vi.fn(async () => true);
    const { router } = makeWebhookRouter({ onEvent: { "user.updated": onUpdated }, isDuplicateEvent });
    const response = await router.POST(webhookRequest(webhookHeaders()));
    expect(response.status).toBe(200);
    expect(onUpdated).not.toHaveBeenCalled();
    expect(isDuplicateEvent).toHaveBeenCalledWith("01JZZTESTEVENTID000000000");
  });

  it("returns 500 when a handler throws so the server retries", async () => {
    const onUpdated = vi.fn(async () => {
      throw new Error("db down");
    });
    const { router } = makeWebhookRouter({ onEvent: { "user.updated": onUpdated } });
    const response = await router.POST(webhookRequest(webhookHeaders()));
    expect(response.status).toBe(500);
    expect(onUpdated).toHaveBeenCalledOnce();
    expect(errorSpy).toHaveBeenCalled();
  });

  it("routes unknown event types to onUnknownEvent", async () => {
    const unknownBody = JSON.stringify({ type: "webhook.test", data: { message: "hello" } });
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const signature = `sha256=${createHmac("sha256", WEBHOOK_SECRET).update(unknownBody, "utf8").digest("hex")}`;
    const onUnknownEvent = vi.fn();
    const { router } = makeWebhookRouter({ onUnknownEvent });
    const response = await router.POST(
      new Request("https://app.example.com/api/reducates-account/webhook", {
        method: "POST",
        headers: webhookHeaders({
          "x-reducates-account-event-type": "webhook.test",
          "x-reducates-account-timestamp": timestamp,
          "x-reducates-account-signature": signature,
        }),
        body: unknownBody,
      }),
    );
    expect(response.status).toBe(200);
    expect(onUnknownEvent).toHaveBeenCalledOnce();
    expect((onUnknownEvent.mock.calls[0]![0] as { type: string }).type).toBe("webhook.test");
  });

  it("answers 200 with no handler registered for the type", async () => {
    const { router } = makeWebhookRouter({});
    const response = await router.POST(webhookRequest(webhookHeaders()));
    expect(response.status).toBe(200);
  });

  it("requires the event id header (200 silent when absent)", async () => {
    const onUpdated = vi.fn();
    const { router } = makeWebhookRouter({ onEvent: { "user.updated": onUpdated } });
    const headers = webhookHeaders();
    delete headers["x-reducates-account-event-id"];
    const response = await router.POST(webhookRequest(headers));
    expect(response.status).toBe(200);
    expect(onUpdated).not.toHaveBeenCalled();
  });

  it("rejects GET /webhook with 405", async () => {
    const { router } = makeWebhookRouter({});
    const response = await router.GET(new Request("https://app.example.com/api/reducates-account/webhook"));
    expect(response.status).toBe(405);
  });
});

describe("routing", () => {
  const router = createReducatesAccountRouter({
    config: { ...CONFIG, fetchImpl: makeBackendMock() as unknown as typeof fetch },
    onLogin: vi.fn(),
  });

  it("returns 404 for unknown paths", async () => {
    expect((await router.GET(new Request("https://app.example.com/api/other"))).status).toBe(404);
    expect((await router.POST(new Request("https://app.example.com/api/other", { method: "POST" }))).status).toBe(404);
  });

  it("returns 405 for wrong methods", async () => {
    expect((await router.POST(new Request("https://app.example.com/api/reducates-account/login", { method: "POST" }))).status).toBe(405);
    expect((await router.POST(new Request("https://app.example.com/api/reducates-account/register", { method: "POST" }))).status).toBe(405);
    expect((await router.POST(new Request("https://app.example.com/api/reducates-account/silent", { method: "POST" }))).status).toBe(405);
    expect((await router.POST(new Request("https://app.example.com/api/reducates-account/callback", { method: "POST" }))).status).toBe(405);
    expect((await router.GET(new Request("https://app.example.com/api/reducates-account/logout"))).status).toBe(405);
  });

  it("honors custom paths", async () => {
    const custom = createReducatesAccountRouter({
      config: { ...CONFIG, fetchImpl: makeBackendMock() as unknown as typeof fetch },
      onLogin: vi.fn(),
      paths: { login: "/auth/sso/login", callback: "/auth/sso/callback", logout: "/auth/sso/logout", webhook: "/auth/sso/webhook" },
    });
    const response = await custom.GET(new Request("https://app.example.com/auth/sso/login"));
    expect(response.status).toBe(302);
    expect((await custom.GET(new Request("https://app.example.com/api/reducates-account/login"))).status).toBe(404);
  });
});


it("starts login on the default path with the registered callback", async () => {
  const redirectUri = "https://app.example.com/api/reducates-account/callback";
  const router = createReducatesAccountRouter({
    config: { ...CONFIG, redirectUri },
    onLogin: vi.fn(),
  });

  const response = await router.GET(new Request("https://app.example.com/api/reducates-account/login"));
  expect(response.status).toBe(302);
  expect(new URL(response.headers.get("location")!).searchParams.get("redirect_uri")).toBe(redirectUri);
  expect(response.headers.get("set-cookie")).toContain("Path=/api/reducates-account");

  const registerResponse = await router.GET(new Request("https://app.example.com/api/reducates-account/register"));
  expect(registerResponse.status).toBe(302);
  expect(new URL(registerResponse.headers.get("location")!).searchParams.get("prompt")).toBe("create");

  const silentResponse = await router.GET(new Request("https://app.example.com/api/reducates-account/silent"));
  expect(silentResponse.status).toBe(302);
  const silentLocation = new URL(silentResponse.headers.get("location")!);
  expect(silentLocation.searchParams.get("prompt")).toBe("none");
  expect(silentLocation.searchParams.get("response_mode")).toBe("query");
  expect(flowOf(silentResponse).silent).toBe(true);
});

import { utf8ToBytes } from "../bytes";
import { createRaccountClient, type RaccountClient } from "../client/client";
import type { TokenPair, UserInfo } from "../client/dto";
import { RaccountError } from "../client/errors";
import { resolveConfig, type RaccountSsoOptions } from "../config";
import { createPkceChallengePair, createState, timingSafeEqual } from "../flow/pkce";
import { redact } from "../redact";
import {
  parseRaccountWebhook,
  RACCOUNT_EVENT_TYPES,
  type RaccountEventType,
  type UnknownWebhookEvent,
  type WebhookEvent,
} from "../webhooks/payload";
import { accountWebhookHeader } from "../webhooks/headers";
import { verifyRaccountWebhook } from "../webhooks/verifier";
import {
  appendSetCookies,
  buildClearFlowCookies,
  buildFlowCookies,
  readFlowCookies,
  type FlowCookieOptions,
} from "./cookies";

export interface RaccountRouterPaths {
  login?: string;
  callback?: string;
  logout?: string;
  webhook?: string;
}

const DEFAULT_PATHS: Required<RaccountRouterPaths> = {
  login: "/api/raccount/login",
  callback: "/api/raccount/callback",
  logout: "/api/raccount/logout",
  webhook: "/api/raccount/webhook",
};

/** Called after a successful code exchange. Establish the app session here; return a `Response` whose `Set-Cookie` headers get merged into the redirect. */
export type RaccountOnLogin = (input: {
  userinfo: UserInfo;
  tokens: TokenPair;
  request: Request;
}) => Promise<Response | void> | Response | void;

export interface RaccountRouterOptions {
  config: RaccountSsoOptions;
  /** Required: create the local session from `userinfo` / `tokens`. */
  onLogin: RaccountOnLogin;
  /** Tear the local session down during logout. */
  onLogout?: (request: Request) => Promise<void> | void;
  /** Supply the current tokens so logout can revoke them server-side. */
  onGetTokens?: (request: Request) => Promise<{ accessToken?: string; refreshToken?: string } | null | undefined>;
  /** Handlers per known event type. A throwing handler makes the router answer 500 so Reducates Account retries. */
  onEvent?: {
    [K in RaccountEventType]?: (event: Extract<WebhookEvent, { type: K }>) => Promise<void> | void;
  };
  /** Catch-all for event types this SDK version does not know. */
  onUnknownEvent?: (event: UnknownWebhookEvent) => Promise<void> | void;
  /** Persist `X-RAccount-Event-Id` (e.g. Redis SET NX) and return true for deliveries already processed. */
  isDuplicateEvent?: (eventId: string) => Promise<boolean> | boolean;
  redirects?: {
    afterLogin?: string;
    afterLogout?: string;
    onError?: string;
  };
  cookies?: {
    secure?: boolean;
    sameSite?: "lax" | "strict" | "none";
    domain?: string;
  };
  /** Required for the webhook route: `[current, ...previous]` endpoint secrets. */
  webhook?: {
    secrets: string[];
    toleranceSec?: number;
  };
  paths?: RaccountRouterPaths;
}

export interface RaccountRouter {
  GET(request: Request): Promise<Response>;
  POST(request: Request): Promise<Response>;
}

/**
 * Creates the `GET`/`POST` route handlers for a single Next.js App Router catch-all
 * (`src/app/api/raccount/[...raccount]/route.ts`), based only on standard
 * `Request`/`Response` — runs on Node, Bun, and Edge runtimes.
 *
 * Routes (defaults): `GET …/login`, `GET …/callback`, `POST …/logout`, `POST …/webhook`.
 */
export function createRaccountRouter(options: RaccountRouterOptions): RaccountRouter {
  const { serverUrl, clientId, clientSecret, redirectUri, scopes, prompt, allowInsecure, fetchImpl, http } =
    resolveConfig(options.config);
  const client: RaccountClient = createRaccountClient({
    serverUrl,
    clientId,
    clientSecret,
    redirectUri,
    scopes,
    prompt,
    allowInsecure,
    fetchImpl,
    http,
  });

  const redirects = {
    afterLogin: options.redirects?.afterLogin ?? "/",
    afterLogout: options.redirects?.afterLogout ?? "/",
    onError: options.redirects?.onError ?? "/login?error=sso",
  };
  const paths = { ...DEFAULT_PATHS, ...options.paths };
  const webhook = options.webhook;

  function cookieOptionsFor(url: URL): FlowCookieOptions {
    const cookiePath = paths.callback.slice(0, paths.callback.lastIndexOf("/")) || "/";
    return {
      secure: options.cookies?.secure ?? url.protocol === "https:",
      sameSite: options.cookies?.sameSite,
      domain: options.cookies?.domain,
      path: cookiePath,
    };
  }

  function redirect(location: string, setCookies: string[]): Response {
    const headers = new Headers({ location });
    appendSetCookies(headers, setCookies);
    return new Response(null, { status: 302, headers });
  }

  /**
   * Accepts only same-site destinations: relative paths (never `//`, `\`, `/\`)
   * or absolute URLs whose origin matches the request. Everything else falls back.
   */
  function sanitizeReturnTo(value: string | null, requestUrl: URL, fallback: string): string {
    if (value === null || value === "") return fallback;
    if (value.startsWith("//") || value.startsWith("\\") || value.startsWith("/\\")) return fallback;
    if (value.startsWith("/")) return value;
    try {
      const candidate = new URL(value);
      if (candidate.origin === requestUrl.origin) return value;
    } catch {
      // not an absolute URL — fall through to the fallback
    }
    return fallback;
  }

  async function handleLogin(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const state = createState();
    const { verifier, challenge } = await createPkceChallengePair();

    const requested = url.searchParams.get("next");
    const returnTo = requested ? sanitizeReturnTo(requested, url, redirects.afterLogin) : redirects.afterLogin;
    const storeReturnTo = requested !== null && returnTo !== redirects.afterLogin ? returnTo : undefined;

    const cookies = buildFlowCookies({ state, verifier, returnTo: storeReturnTo }, cookieOptionsFor(url));
    return redirect(client.authorizationUrl({ state, codeChallenge: challenge }), cookies);
  }

  async function handleCallback(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const cookieOptions = cookieOptionsFor(url);
    const clearCookies = buildClearFlowCookies(cookieOptions);

    const providerError = url.searchParams.get("error");
    if (providerError) {
      console.warn(`@reducates-account/sdk: authorize endpoint returned an error (${redact(providerError)}); redirecting to ${redirects.onError}.`);
      return redirect(redirects.onError, clearCookies);
    }

    const flow = readFlowCookies(request);
    const providedState = url.searchParams.get("state") ?? "";
    const stateMatches =
      typeof flow.state === "string" &&
      timingSafeEqual(utf8ToBytes(flow.state), utf8ToBytes(providedState)) &&
      flow.state.length === providedState.length;
    const code = url.searchParams.get("code");

    if (!stateMatches) {
      console.warn("@reducates-account/sdk: callback state cookie missing or mismatched; rejecting the callback.");
      return redirect(redirects.onError, clearCookies);
    }
    if (!code || typeof flow.verifier !== "string") {
      console.warn("@reducates-account/sdk: callback is missing a code or the PKCE verifier cookie.");
      return redirect(redirects.onError, clearCookies);
    }

    try {
      const tokens = await client.exchangeCode(code, flow.verifier);
      const userinfo = await client.userinfo(tokens.accessToken);
      const loginResponse = await options.onLogin({ userinfo, tokens, request });

      const target = sanitizeReturnTo(flow.returnTo ?? null, url, redirects.afterLogin);
      const headers = new Headers({ location: target });
      appendSetCookies(headers, clearCookies);
      if (loginResponse instanceof Response) {
        appendSetCookies(headers, loginResponse.headers.getSetCookie());
      }
      return new Response(null, { status: 302, headers });
    } catch (error) {
      if (error instanceof RaccountError) {
        // InvalidGrantError means the token family was revoked — the user must re-authenticate.
        console.warn(`@reducates-account/sdk: login flow failed (${error.name}: ${error.message}).`);
      } else {
        console.error("@reducates-account/sdk: unexpected error during the login callback.", error);
      }
      return redirect(redirects.onError, clearCookies);
    }
  }

  async function handleLogout(request: Request): Promise<Response> {
    const url = new URL(request.url);
    try {
      const tokens = await options.onGetTokens?.(request);
      if (tokens?.refreshToken) {
        try {
          await client.revoke(tokens.refreshToken, "refresh_token");
        } catch (error) {
          console.warn(`@reducates-account/sdk: refresh token revocation failed (${(error as Error).message}).`);
        }
      }
      if (tokens?.accessToken) {
        try {
          await client.revoke(tokens.accessToken, "access_token");
        } catch (error) {
          console.warn(`@reducates-account/sdk: access token revocation failed (${(error as Error).message}).`);
        }
      }
    } catch (error) {
      console.error("@reducates-account/sdk: onGetTokens threw during logout; continuing with local logout.", error);
    }

    await options.onLogout?.(request);
    return redirect(redirects.afterLogout, buildClearFlowCookies(cookieOptionsFor(url)));
  }

  async function handleWebhook(request: Request): Promise<Response> {
    // Read the raw body BEFORE any parsing — the HMAC is computed over these exact bytes.
    const rawBody = await request.text();
    const ok = () => new Response(null, { status: 200 });

    const eventId = accountWebhookHeader(request.headers, "event-id");
    if (!eventId) {
      console.warn("@reducates-account/sdk: webhook delivery without an event id; ignoring silently.");
      return ok();
    }

    if (!webhook || webhook.secrets.length === 0) {
      console.error(`@reducates-account/sdk: webhook route hit but no webhook.secrets are configured (event ${eventId}).`);
      return new Response(null, { status: 500 });
    }

    const verification = await verifyRaccountWebhook({
      rawBody,
      headers: request.headers,
      secrets: webhook.secrets,
      toleranceSec: webhook.toleranceSec,
    });
    if (!verification.ok) {
      // Answer 200 and stay silent: no signal to attackers, and no server retry storm.
      console.warn(`@reducates-account/sdk: webhook ${eventId} failed verification (${verification.reason}).`);
      return ok();
    }

    if (options.isDuplicateEvent && (await options.isDuplicateEvent(eventId))) {
      return ok();
    }

    const event = parseRaccountWebhook(rawBody, request.headers);
    if (event === null) {
      console.error(`@reducates-account/sdk: webhook ${eventId} has a valid signature but an unparseable body; requesting retry.`);
      return new Response(null, { status: 500 });
    }

    try {
      if ((RACCOUNT_EVENT_TYPES as readonly string[]).includes(event.type)) {
        const handler = options.onEvent?.[event.type as RaccountEventType] as
          | ((event: WebhookEvent) => Promise<void> | void)
          | undefined;
        if (handler) await handler(event);
      } else {
        await options.onUnknownEvent?.(event as UnknownWebhookEvent);
      }
      return ok();
    } catch (error) {
      // 500 so Reducates Account retries the delivery (at-least-once semantics).
      console.error(`@reducates-account/sdk: webhook handler for ${event.type} (event ${eventId}) threw; answering 500.`, error);
      return new Response(null, { status: 500 });
    }
  }

  async function dispatch(request: Request, method: "GET" | "POST"): Promise<Response> {
    const { pathname } = new URL(request.url);
    const methodNotAllowed = () => new Response(null, { status: 405, headers: { allow: method === "GET" ? "POST" : "GET" } });

    if (pathname === paths.login) return method === "GET" ? handleLogin(request) : methodNotAllowed();
    if (pathname === paths.callback) return method === "GET" ? handleCallback(request) : methodNotAllowed();
    if (pathname === paths.logout) return method === "POST" ? handleLogout(request) : methodNotAllowed();
    if (pathname === paths.webhook) return method === "POST" ? handleWebhook(request) : methodNotAllowed();
    return new Response(null, { status: 404 });
  }

  return {
    GET: (request) => dispatch(request, "GET"),
    POST: (request) => dispatch(request, "POST"),
  };
}

/** Mount under /api/reducates-account. Keep the legacy router mounted during the callback cutover. */
export function createReducatesAccountRouter(options: RaccountRouterOptions): RaccountRouter {
  return createRaccountRouter({
    ...options,
    paths: {
      login: "/api/reducates-account/login",
      callback: "/api/reducates-account/callback",
      logout: "/api/reducates-account/logout",
      webhook: "/api/reducates-account/webhook",
      ...options.paths,
    },
  });
}

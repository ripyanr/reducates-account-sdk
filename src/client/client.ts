import { hexFromBytes, utf8ToBytes } from "../bytes";
import { resolveConfig, type ResolvedConfig, type ReducatesAccountSsoOptions } from "../config";
import { redact } from "../redact";
import {
  parseIntrospectionResult,
  parseDirectoryPage,
  parseLauncherApps,
  parseTokenResponse,
  parseUserInfo,
  type DirectoryUserPage,
  type IntrospectionResult,
  type LauncherApp,
  type PingResult,
  type TokenPair,
  type UserInfo,
} from "./dto";
import {
  ConfigurationInvalidError,
  InvalidGrantError,
  RateLimitedError,
  RequestFailedError,
  TokenExchangeFailedError,
  UserInfoFailedError,
} from "./errors";

/** Query parameters for one directory page. */
export interface DirectoryPageParams {
  cursor?: string;
  updatedSince?: string | Date;
  /** 1–200 (server default 100). */
  limit?: number;
}

/**
 * Framework-agnostic Reducates Account client. Every method is async and throws a typed
 * `ReducatesAccountError` subtype — see `src/client/errors.ts` for the full mapping.
 */
export interface ReducatesAccountClient {
  ping(): Promise<PingResult>;
  /** Pure string builder — no network round-trip. */
  authorizationUrl(params: {
    state: string;
    codeChallenge: string;
    prompt?: string;
    redirectUri?: string;
    responseMode?: string;
  }): string;
  /** Pure string builder returning the IdP account URL (or a normalized path under the IdP origin). */
  accountUrl(path?: string): string;
  /** Builds a signed RP-initiated global single logout URL using Web Crypto HMAC-SHA256. */
  buildSignedLogoutUrl(params?: { postLogoutRedirectUri?: string; timestampSec?: number }): Promise<string>;
  exchangeCode(code: string, verifier: string, redirectUri?: string): Promise<TokenPair>;
  refresh(refreshToken: string): Promise<TokenPair>;
  clientCredentialsToken(scope?: string): Promise<TokenPair>;
  introspect(token: string, hint?: string): Promise<IntrospectionResult>;
  /** Best-effort revocation: returns `false` on 400/401 instead of throwing. */
  revoke(token: string, hint?: string): Promise<boolean>;
  userinfo(accessToken: string): Promise<UserInfo>;
  directoryPage(accessToken: string, params?: DirectoryPageParams): Promise<DirectoryUserPage>;
  /** The launcher entries `sub` can open. One attempt with a 5 s timeout, ignoring `http`. */
  launcher(sub: string): Promise<LauncherApp[]>;
  /** Pure string builder: the `<reducates-launcher>` element script on the IdP. */
  launcherScriptUrl(): string;
}

function isResolvedConfig(options: ReducatesAccountSsoOptions | ResolvedConfig): options is ResolvedConfig {
  return "paths" in options && "http" in options && "fetchImpl" in options;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Linear backoff with additive jitter, matching the PHP SDK: backoffMs × attempt + rand[0,50] ms. */
function backoffDelayMs(backoffMs: number, attempt: number): number {
  return backoffMs * attempt + Math.floor(Math.random() * 51);
}

function parseRetryAfterMs(raw: string | null): number | undefined {
  if (raw === null || raw.trim() === "") return undefined;
  const seconds = Number(raw);
  return Number.isFinite(seconds) ? Math.round(seconds * 1000) : undefined;
}

function basicAuthorization(clientId: string, clientSecret: string): string {
  return `Basic ${btoa(`${clientId}:${clientSecret}`)}`;
}

async function readJson(response: Response): Promise<Record<string, unknown> | null> {
  try {
    const body: unknown = await response.json();
    return typeof body === "object" && body !== null ? (body as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * Creates a Reducates Account API client. Accepts raw options (validated immediately, so
 * configuration mistakes surface before the first request) or a pre-resolved config.
 */
export function createReducatesAccountClient(options: ReducatesAccountSsoOptions | ResolvedConfig): ReducatesAccountClient {
  const config: ResolvedConfig = isResolvedConfig(options) ? options : resolveConfig(options);
  const { serverUrl, paths, http } = config;

  /**
   * Transport with retry: connection errors and 5xx responses are retried up to
   * `http.attempts` times; 429 throws `RateLimitedError` immediately; 4xx is never retried.
   */
  async function send(
    path: string,
    init: RequestInit,
    context: string,
    { attempts, timeoutMs }: { attempts: number; timeoutMs: number } = http,
  ): Promise<Response> {
    const url = `${serverUrl}${path}`;

    for (let attempt = 1; attempt <= attempts; attempt++) {
      let response: Response;
      try {
        response = await config.fetchImpl(url, {
          ...init,
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (error) {
        if (attempt < attempts) {
          await sleep(backoffDelayMs(http.backoffMs, attempt));
          continue;
        }
        const reason = error instanceof Error ? error.message : String(error);
        console.warn(`reducates-account-sso: ${context} could not reach the server (${reason}).`);
        throw new RequestFailedError(`Could not reach the Reducates Account server: ${reason}`);
      }

      if (response.status === 429) {
        throw new RateLimitedError("Reducates Account rate limited the request; back off before retrying.", {
          retryAfterMs: parseRetryAfterMs(response.headers.get("retry-after")),
          requestId: response.headers.get("x-request-id") ?? undefined,
        });
      }

      if (response.status >= 500) {
        if (attempt < attempts) {
          await sleep(backoffDelayMs(http.backoffMs, attempt));
          continue;
        }
        const requestId = response.headers.get("x-request-id");
        console.warn(
          `reducates-account-sso: ${context} failed (HTTP ${response.status}, request id ${requestId ?? "n/a"}).`,
        );
        throw new RequestFailedError(`Reducates Account server error (HTTP ${response.status}).`, {
          status: response.status,
          requestId: requestId ?? undefined,
        });
      }

      return response;
    }

    throw new RequestFailedError(`Could not reach the Reducates Account server: ${serverUrl}`);
  }

  /** RFC 6749 error mapping for the token and introspection endpoints. */
  function assertOAuthResponse(response: Response, body: Record<string, unknown> | null): void {
    if (response.status !== 400 && response.status !== 401) return;
    const errorCode = typeof body?.error === "string" ? body.error : "invalid_request";
    const errorDescription =
      typeof body?.error_description === "string"
        ? body.error_description
        : "The token endpoint rejected the request.";
    if (errorCode === "invalid_grant") {
      throw new InvalidGrantError(errorDescription);
    }
    throw new TokenExchangeFailedError(errorCode, errorDescription);
  }

  async function tokenRequest(form: URLSearchParams, context: string): Promise<Record<string, unknown> | null> {
    const response = await send(
      paths.token,
      {
        method: "POST",
        headers: {
          authorization: basicAuthorization(config.clientId, config.clientSecret),
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
        },
        body: form,
      },
      context,
    );
    const body = await readJson(response);
    assertOAuthResponse(response, body);
    if (!response.ok) {
      throw new RequestFailedError(`Reducates Account token endpoint error (HTTP ${response.status}).`, {
        status: response.status,
        requestId: response.headers.get("x-request-id") ?? undefined,
      });
    }
    return body;
  }

  async function bearerGet(path: string, accessToken: string, context: string): Promise<Response> {
    return send(
      path,
      { method: "GET", headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" } },
      context,
    );
  }

  return {
    async ping(): Promise<PingResult> {
      const response = await send(paths.ping, { method: "GET", headers: { accept: "application/json" } }, "ping");
      const body = await readJson(response);
      if (response.status !== 200 || body?.status !== "ok") {
        throw new RequestFailedError(`Reducates Account ping failed (HTTP ${response.status}).`, {
          status: response.status,
          requestId: response.headers.get("x-request-id") ?? undefined,
        });
      }
      return { status: "ok" };
    },

    authorizationUrl({ state, codeChallenge, prompt, redirectUri, responseMode }): string {
      const params = new URLSearchParams();
      params.set("response_type", "code");
      params.set("client_id", config.clientId);
      const effectiveRedirectUri = redirectUri ?? config.redirectUri;
      if (effectiveRedirectUri) params.set("redirect_uri", effectiveRedirectUri);
      params.set("scope", config.scopes.join(" "));
      params.set("state", state);
      params.set("code_challenge", codeChallenge);
      params.set("code_challenge_method", "S256");
      const effectivePrompt = prompt ?? config.prompt;
      if (effectivePrompt) params.set("prompt", effectivePrompt);
      if (responseMode) params.set("response_mode", responseMode);
      return `${serverUrl}${paths.authorize}?${params.toString()}`;
    },

    accountUrl(path?: string): string {
      if (!path || path.trim() === "") return `${serverUrl}${paths.account}`;
      const normalizedPath = path.startsWith("/") ? path : `/${path}`;
      return `${serverUrl}${normalizedPath}`;
    },

    async buildSignedLogoutUrl(params = {}): Promise<string> {
      const ts = params.timestampSec ?? Math.floor(Date.now() / 1000);
      const postLogout = params.postLogoutRedirectUri ?? "";
      const payload = `logout\n${config.clientId}\n${postLogout}\n${ts}`;
      const key = await crypto.subtle.importKey(
        "raw",
        utf8ToBytes(config.clientSecret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const mac = await crypto.subtle.sign("HMAC", key, utf8ToBytes(payload));
      const sig = hexFromBytes(new Uint8Array(mac));

      const query = new URLSearchParams();
      query.set("client_id", config.clientId);
      if (postLogout !== "") query.set("post_logout_redirect_uri", postLogout);
      query.set("ts", String(ts));
      query.set("sig", sig);
      return `${serverUrl}${paths.logout}?${query.toString()}`;
    },

    async exchangeCode(code, verifier, redirectUri): Promise<TokenPair> {
      const form = new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier });
      const effectiveRedirectUri = redirectUri ?? config.redirectUri;
      if (effectiveRedirectUri) form.set("redirect_uri", effectiveRedirectUri);
      const body = await tokenRequest(form, "code exchange");
      return parseTokenResponse(body);
    },

    async refresh(refreshToken): Promise<TokenPair> {
      const form = new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken });
      const body = await tokenRequest(form, "token refresh");
      return parseTokenResponse(body);
    },

    async clientCredentialsToken(scope): Promise<TokenPair> {
      const form = new URLSearchParams({ grant_type: "client_credentials" });
      if (scope) form.set("scope", scope);
      const body = await tokenRequest(form, "client credentials token");
      return parseTokenResponse(body);
    },

    async introspect(token, hint = "access_token"): Promise<IntrospectionResult> {
      const form = new URLSearchParams({ token, token_type_hint: hint });
      const response = await send(
        paths.introspect,
        {
          method: "POST",
          headers: {
            authorization: basicAuthorization(config.clientId, config.clientSecret),
            "content-type": "application/x-www-form-urlencoded",
            accept: "application/json",
          },
          body: form,
        },
        "introspection",
      );
      const body = await readJson(response);
      assertOAuthResponse(response, body);
      if (!response.ok) {
        throw new RequestFailedError(`Reducates Account introspection error (HTTP ${response.status}).`, {
          status: response.status,
          requestId: response.headers.get("x-request-id") ?? undefined,
        });
      }
      return parseIntrospectionResult(body);
    },

    async revoke(token, hint = "refresh_token"): Promise<boolean> {
      const form = new URLSearchParams({ token, token_type_hint: hint });
      const response = await send(
        paths.revoke,
        {
          method: "POST",
          headers: {
            authorization: basicAuthorization(config.clientId, config.clientSecret),
            "content-type": "application/x-www-form-urlencoded",
            accept: "application/json",
          },
          body: form,
        },
        "revocation",
      );
      return response.status !== 400 && response.status !== 401;
    },

    async userinfo(accessToken): Promise<UserInfo> {
      const response = await bearerGet(paths.userinfo, accessToken, "userinfo");
      if (response.status === 401 || response.status === 403) {
        const body = await readJson(response);
        const detail = typeof body?.detail === "string" ? body.detail : "The userinfo endpoint rejected the token.";
        throw new UserInfoFailedError(detail, response.status);
      }
      if (!response.ok) {
        throw new RequestFailedError(`Reducates Account userinfo request failed (HTTP ${response.status}).`, {
          status: response.status,
          requestId: response.headers.get("x-request-id") ?? undefined,
        });
      }
      return parseUserInfo(await readJson(response));
    },

    async directoryPage(accessToken, params = {}): Promise<DirectoryUserPage> {
      if (params.limit !== undefined && (!Number.isInteger(params.limit) || params.limit < 1 || params.limit > 200)) {
        throw new ConfigurationInvalidError(`Directory page limit must be an integer between 1 and 200, got ${params.limit}.`);
      }
      const query = new URLSearchParams();
      if (params.updatedSince !== undefined) {
        query.set("updated_since", params.updatedSince instanceof Date ? params.updatedSince.toISOString() : params.updatedSince);
      }
      if (params.cursor) query.set("cursor", params.cursor);
      if (params.limit !== undefined) query.set("limit", String(params.limit));
      const queryString = query.toString();
      const response = await bearerGet(
        `${paths.directory}${queryString ? `?${queryString}` : ""}`,
        accessToken,
        "directory fetch",
      );
      if (!response.ok) {
        console.warn(
          `reducates-account-sso: directory fetch failed (HTTP ${response.status}, token ${redact(accessToken)}).`,
        );
        throw new RequestFailedError(`Reducates Account directory request failed (HTTP ${response.status}).`, {
          status: response.status,
          requestId: response.headers.get("x-request-id") ?? undefined,
        });
      }
      return parseDirectoryPage(await readJson(response));
    },

    async launcher(sub): Promise<LauncherApp[]> {
      const response = await send(
        paths.launcher,
        {
          method: "POST",
          headers: {
            authorization: basicAuthorization(config.clientId, config.clientSecret),
            "content-type": "application/x-www-form-urlencoded",
            accept: "application/json",
          },
          body: new URLSearchParams({ sub }),
        },
        "launcher",
        { attempts: 1, timeoutMs: 5_000 },
      );
      const apps = response.ok ? parseLauncherApps(await readJson(response)) : null;
      if (apps === null) {
        throw new RequestFailedError(`Reducates Account launcher request failed (HTTP ${response.status}).`, {
          status: response.status,
          requestId: response.headers.get("x-request-id") ?? undefined,
        });
      }
      return apps;
    },

    launcherScriptUrl(): string {
      return `${serverUrl}${paths.launcherScript}`;
    },
  };
}

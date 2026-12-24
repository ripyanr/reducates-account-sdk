import { ConfigurationInvalidError } from "./client/errors";

/** Canonical Reducates Account endpoint paths. Override only if your server is proxied under a different prefix. */
export interface EndpointPaths {
  authorize: string;
  token: string;
  introspect: string;
  revoke: string;
  logout: string;
  account: string;
  security: string;
  danger: string;
  forgotPassword: string;
  userinfo: string;
  ping: string;
  directory: string;
  launcher: string;
  launcherScript: string;
}

export const DEFAULT_ENDPOINT_PATHS: EndpointPaths = {
  authorize: "/oauth/authorize",
  token: "/oauth/token",
  introspect: "/oauth/introspect",
  revoke: "/oauth/revoke",
  logout: "/oauth/logout",
  account: "/account",
  security: "/account/security",
  danger: "/account/danger",
  forgotPassword: "/forgot-password",
  userinfo: "/api/v1/userinfo",
  ping: "/api/v1/ping",
  directory: "/api/v1/directory/users",
  launcher: "/oauth/launcher",
  launcherScript: "/launcher/launcher.js",
};

/** HTTP transport tuning. Defaults: 3 attempts, 200 ms base backoff, 10 s timeout. */
export interface HttpOptions {
  attempts?: number;
  backoffMs?: number;
  timeoutMs?: number;
}

/** Options accepted by `createReducatesAccountClient` / `createReducatesAccountRouter`. */
export interface ReducatesAccountSsoOptions {
  /** Base URL of the Reducates Account server, e.g. `https://account.example.com`. Must be HTTPS. */
  serverUrl: string;
  clientId: string;
  clientSecret: string;
  /** Registered redirect URI — resolved server-side only, never read from a request. */
  redirectUri?: string;
  /** Requested scopes. Default `["profile", "email"]`. */
  scopes?: string[];
  /** Optional `prompt` parameter forwarded to the authorize endpoint. */
  prompt?: string;
  /** Display name of the identity provider. Defaults to `"Reducates Account"`. */
  providerName?: string;
  /**
   * Permit plain HTTP for local development. Only honored when the server URL host is
   * loopback (`localhost`, `127.x.x.x`, `::1`). Never enable in production.
   */
  allowInsecure?: boolean;
  /** Fetch implementation — inject a mock in tests. Defaults to the global `fetch`. */
  fetchImpl?: typeof fetch;
  http?: HttpOptions;
}

export interface ResolvedConfig {
  readonly serverUrl: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri?: string;
  readonly scopes: string[];
  readonly prompt?: string;
  readonly providerName: string;
  readonly allowInsecure: boolean;
  readonly fetchImpl: typeof fetch;
  readonly http: Required<HttpOptions>;
  readonly paths: EndpointPaths;
}

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "localhost" || host === "::1" || /^127(\.\d{1,3}){3}$/.test(host);
}

/**
 * Validates options and fills in defaults. Throws `ConfigurationInvalidError` with an
 * actionable message when something is missing or the server URL is not HTTPS
 * (plain HTTP is allowed only with `allowInsecure` on a loopback host, for development).
 */
export function resolveConfig(options: ReducatesAccountSsoOptions): ResolvedConfig {
  if (!options.serverUrl || options.serverUrl.trim() === "") {
    throw new ConfigurationInvalidError("ReducatesAccountSsoOptions.serverUrl is required (e.g. https://account.example.com).");
  }

  let url: URL;
  try {
    url = new URL(options.serverUrl);
  } catch {
    throw new ConfigurationInvalidError(
      `ReducatesAccountSsoOptions.serverUrl must be a valid absolute URL, got ${JSON.stringify(options.serverUrl)}.`,
    );
  }

  const scheme = url.protocol.replace(":", "").toLowerCase();
  const allowInsecure = options.allowInsecure === true;
  if (scheme !== "https" && !(allowInsecure && isLoopbackHost(url.hostname))) {
    throw new ConfigurationInvalidError(
      `ReducatesAccountSsoOptions.serverUrl must use HTTPS (got \`${scheme}://\`). ` +
        "Plain HTTP is only allowed in local development with allowInsecure enabled on a loopback host.",
    );
  }

  if (!options.clientId || options.clientId.trim() === "") {
    throw new ConfigurationInvalidError("ReducatesAccountSsoOptions.clientId is not configured.");
  }
  if (!options.clientSecret || options.clientSecret.trim() === "") {
    throw new ConfigurationInvalidError("ReducatesAccountSsoOptions.clientSecret is not configured.");
  }

  const http = options.http ?? {};
  return {
    serverUrl: options.serverUrl.replace(/\/+$/, ""),
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    redirectUri: options.redirectUri,
    scopes: options.scopes && options.scopes.length > 0 ? [...options.scopes] : ["profile", "email"],
    prompt: options.prompt && options.prompt !== "" ? options.prompt : undefined,
    providerName: options.providerName?.trim() || "Reducates Account",
    allowInsecure,
    fetchImpl: options.fetchImpl ?? fetch,
    http: {
      attempts: Math.max(1, http.attempts ?? 3),
      backoffMs: Math.max(0, http.backoffMs ?? 200),
      timeoutMs: http.timeoutMs ?? 10_000,
    },
    paths: DEFAULT_ENDPOINT_PATHS,
  };
}

/**
 * Builds SDK options from `REDUCATES_ACCOUNT_SSO_*` environment variables.
 * Throws a single `ConfigurationInvalidError` listing every missing variable.
 *
 * | Variable | Required | Notes |
 * |---|---|---|
 * | `REDUCATES_ACCOUNT_SSO_SERVER_URL` | yes | HTTPS (or loopback HTTP in dev) |
 * | `REDUCATES_ACCOUNT_SSO_CLIENT_ID` | yes | |
 * | `REDUCATES_ACCOUNT_SSO_CLIENT_SECRET` | yes | |
 * | `REDUCATES_ACCOUNT_SSO_REDIRECT_URI` | no | needed for the login flow |
 * | `REDUCATES_ACCOUNT_SSO_ALLOW_INSECURE` | no | `1`/`true`, dev only, loopback only |
 * | `REDUCATES_ACCOUNT_SSO_SCOPES` | no | space-separated |
 * | `REDUCATES_ACCOUNT_SSO_PROMPT` | no | forwarded to `/oauth/authorize` |
 * | `REDUCATES_ACCOUNT_SSO_PROVIDER_NAME` | no | identity provider display name |
 */
export function loadReducatesAccountConfigFromEnv(
  env: Record<string, string | undefined> = process.env,
): ReducatesAccountSsoOptions {
  const get = (suffix: string) => env[`REDUCATES_ACCOUNT_SSO_${suffix}`];
  const missing = ["SERVER_URL", "CLIENT_ID", "CLIENT_SECRET"]
    .filter((suffix) => !get(suffix)?.trim())
    .map((suffix) => `REDUCATES_ACCOUNT_SSO_${suffix}`);
  if (missing.length > 0) {
    throw new ConfigurationInvalidError(
      `Missing required environment variable(s): ${missing.join(", ")}. ` +
        "Set them in your environment (see the README's environment variable table).",
    );
  }

  const scopes = get("SCOPES")?.trim();
  const insecure = get("ALLOW_INSECURE");
  const allowInsecure = insecure === "1" || insecure === "true";

  return {
    serverUrl: get("SERVER_URL")!,
    clientId: get("CLIENT_ID")!,
    clientSecret: get("CLIENT_SECRET")!,
    redirectUri: get("REDIRECT_URI") || undefined,
    scopes: scopes ? scopes.split(/\s+/) : undefined,
    prompt: get("PROMPT") || undefined,
    providerName: get("PROVIDER_NAME")?.trim() || undefined,
    allowInsecure,
  };
}

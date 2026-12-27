/**
 * Cookie names holding the single-use login flow state, for routes you build yourself.
 *
 * These names hold one sign-in per browser: tabs that sign in at once overwrite each other.
 * `createReducatesAccountRouter` keeps every sign-in in a cookie of its own instead.
 */
export const FLOW_COOKIE_NAMES = {
  state: "reducates_account_sso_state",
  verifier: "reducates_account_sso_verifier",
  returnTo: "reducates_account_sso_return_to",
} as const;

/** Login-flow cookie lifetime: state must be redeemed within 10 minutes. */
export const FLOW_COOKIE_MAX_AGE_SEC = 600;

/** Cookies are scoped to the default route prefix; adjust when overriding router paths. */
export const DEFAULT_FLOW_COOKIE_PATH = "/api/reducates-account";

export interface FlowCookieOptions {
  /** Set to `true` in production (the router defaults it from the request scheme). */
  secure?: boolean;
  sameSite?: "lax" | "strict" | "none";
  domain?: string;
  maxAge?: number;
  path?: string;
}

const SAME_SITE_CAPITALIZED: Record<NonNullable<FlowCookieOptions["sameSite"]>, string> = {
  lax: "Lax",
  strict: "Strict",
  none: "None",
};

/** Serializes one `Set-Cookie` line. Flow cookies are always `HttpOnly`. */
export function serializeCookie(name: string, value: string, options: FlowCookieOptions = {}): string {
  const { secure, domain } = options;
  const sameSite = options.sameSite ?? "lax";
  const maxAge = options.maxAge ?? FLOW_COOKIE_MAX_AGE_SEC;
  const path = options.path ?? DEFAULT_FLOW_COOKIE_PATH;

  const parts = [`${name}=${encodeURIComponent(value)}`, `Max-Age=${maxAge}`, `Path=${path}`];
  if (domain) parts.push(`Domain=${domain}`);
  if (secure) parts.push("Secure");
  parts.push("HttpOnly", `SameSite=${SAME_SITE_CAPITALIZED[sameSite]}`);
  return parts.join("; ");
}

/** Parses a `Cookie` request header into a name→value map (decoded). */
export function parseCookies(header: string | null | undefined): Record<string, string> {
  if (!header) return {};
  const cookies: Record<string, string> = {};
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator <= 0) continue;
    const name = pair.slice(0, separator).trim();
    const rawValue = pair.slice(separator + 1).trim();
    if (name === "") continue;
    try {
      cookies[name] = decodeURIComponent(rawValue);
    } catch {
      cookies[name] = rawValue;
    }
  }
  return cookies;
}

export interface LoginFlowCookieValues {
  state: string;
  verifier: string;
  returnTo?: string;
}

/** Builds the `Set-Cookie` lines storing the login flow state (single-use, 600 s). */
export function buildFlowCookies(flow: LoginFlowCookieValues, options: FlowCookieOptions = {}): string[] {
  const cookies = [
    serializeCookie(FLOW_COOKIE_NAMES.state, flow.state, options),
    serializeCookie(FLOW_COOKIE_NAMES.verifier, flow.verifier, options),
  ];
  if (flow.returnTo !== undefined) {
    cookies.push(serializeCookie(FLOW_COOKIE_NAMES.returnTo, flow.returnTo, options));
  }
  return cookies;
}

/** Reads the login flow cookies from a request. */
export function readFlowCookies(request: Request): Partial<LoginFlowCookieValues> {
  const cookies = parseCookies(request.headers.get("cookie"));
  const flow: Partial<LoginFlowCookieValues> = {};
  if (typeof cookies[FLOW_COOKIE_NAMES.state] === "string") flow.state = cookies[FLOW_COOKIE_NAMES.state];
  if (typeof cookies[FLOW_COOKIE_NAMES.verifier] === "string") flow.verifier = cookies[FLOW_COOKIE_NAMES.verifier];
  if (typeof cookies[FLOW_COOKIE_NAMES.returnTo] === "string") flow.returnTo = cookies[FLOW_COOKIE_NAMES.returnTo];
  return flow;
}

/** Builds `Set-Cookie` lines expiring every flow cookie (same name/path/domain attributes). */
export function buildClearFlowCookies(options: FlowCookieOptions = {}): string[] {
  return [
    FLOW_COOKIE_NAMES.state,
    FLOW_COOKIE_NAMES.verifier,
    FLOW_COOKIE_NAMES.returnTo,
  ].map((name) => serializeCookie(name, "", { ...options, maxAge: 0 }));
}

/** Appends multiple `Set-Cookie` lines onto a `Headers` instance. */
export function appendSetCookies(headers: Headers, cookies: string[]): void {
  for (const cookie of cookies) headers.append("set-cookie", cookie);
}

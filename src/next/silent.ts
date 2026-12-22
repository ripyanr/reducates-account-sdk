import { parseCookies, serializeCookie } from "./cookies";

/** Cookie names used for silent SSO cooldown and optional same-site epoch hint checks. */
export const SILENT_SSO_COOKIES = {
  checked: "raccount_sso_checked",
  hint: "raccount_sso_epoch",
} as const;

const DEFAULT_SILENT_COOLDOWN_SEC = 300;

const DEFAULT_EXCLUDE_PREFIXES = [
  "/api/",
  "/_next/",
  "/raccount/",
  "/reducates-account/",
  "/login",
  "/register",
  "/auth/sso-error",
  "/webhooks/",
  "/internal/",
  "/health",
  "/up",
] as const;

const DEFAULT_EXCLUDE_EXACT_PATHS = ["/api", "/raccount", "/reducates-account"] as const;

const STATIC_ASSET_EXTENSIONS = [
  ".css",
  ".js",
  ".map",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".svg",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".json",
  ".xml",
  ".txt",
  ".pdf",
  ".zip",
  ".webmanifest",
] as const;

const BOT_USER_AGENT_PATTERN =
  /bot|crawl|spider|slurp|mediapartners|facebookexternalhit|twitterbot|linkedinbot|whatsapp|telegrambot|slackbot|discordbot|curl|wget|python-requests|go-http-client|headlesschrome|lighthouse/i;

export interface SilentCheckedCookieOptions {
  maxAgeSec?: number;
  secure?: boolean;
  path?: string;
  cookieName?: string;
  sameSite?: "lax" | "strict" | "none";
}

export interface SilentSsoCheckOptions {
  enabled?: boolean;
  hasSession?: boolean;
  sessionCookieNames?: string[];
  checkedCookieName?: string;
  hintCookieName?: string;
  excludePrefixes?: string[];
  excludePaths?: string[];
}

/** Builds a host-only `Set-Cookie` header for the silent SSO cooldown cookie. */
export function buildSilentCheckedCookie(value: string, options: SilentCheckedCookieOptions = {}): string {
  const cookieName = options.cookieName ?? SILENT_SSO_COOKIES.checked;
  return serializeCookie(cookieName, value, {
    maxAge: options.maxAgeSec ?? DEFAULT_SILENT_COOLDOWN_SEC,
    secure: options.secure,
    path: options.path ?? "/",
    sameSite: options.sameSite ?? "lax",
    domain: undefined,
  });
}

/** Builds a host-only `Set-Cookie` header that clears the silent SSO cooldown cookie. */
export function buildClearSilentCheckedCookie(options: SilentCheckedCookieOptions = {}): string {
  const cookieName = options.cookieName ?? SILENT_SSO_COOKIES.checked;
  return serializeCookie(cookieName, "", {
    maxAge: 0,
    secure: options.secure,
    path: options.path ?? "/",
    sameSite: options.sameSite ?? "lax",
    domain: undefined,
  });
}

/** Returns true when a top-level HTML navigation should trigger a silent SSO check. */
export function shouldAttemptSilentSso(request: Request, options: SilentSsoCheckOptions = {}): boolean {
  if (options.enabled === false || options.hasSession === true) return false;
  if (request.method !== "GET") return false;

  const { pathname } = new URL(request.url);
  if ((DEFAULT_EXCLUDE_EXACT_PATHS as readonly string[]).includes(pathname)) return false;
  if (options.excludePaths?.includes(pathname)) return false;

  const excludePrefixes = options.excludePrefixes
    ? [...DEFAULT_EXCLUDE_PREFIXES, ...options.excludePrefixes]
    : DEFAULT_EXCLUDE_PREFIXES;
  if (excludePrefixes.some((prefix) => pathname.startsWith(prefix))) return false;

  const lowerPath = pathname.toLowerCase();
  if (STATIC_ASSET_EXTENSIONS.some((ext) => lowerPath.endsWith(ext))) return false;

  const { headers } = request;
  if (headers.has("rsc") || headers.has("next-router-state-tree") || headers.has("next-router-prefetch")) {
    return false;
  }
  if (headers.get("purpose")?.trim().toLowerCase() === "prefetch") return false;
  if (headers.get("x-requested-with")?.trim().toLowerCase() === "xmlhttprequest") return false;

  const secFetchMode = headers.get("sec-fetch-mode");
  if (secFetchMode !== null && secFetchMode.trim() !== "" && secFetchMode.trim().toLowerCase() !== "navigate") {
    return false;
  }

  const accept = headers.get("accept");
  if (accept !== null && accept.trim() !== "" && !accept.toLowerCase().includes("text/html")) {
    return false;
  }

  const userAgent = headers.get("user-agent");
  if (userAgent !== null && BOT_USER_AGENT_PATTERN.test(userAgent)) return false;

  const cookies = parseCookies(headers.get("cookie"));
  if (options.sessionCookieNames?.some((name) => Boolean(cookies[name]))) return false;

  const checkedCookieName = options.checkedCookieName ?? SILENT_SSO_COOKIES.checked;
  const hintCookieName = options.hintCookieName ?? SILENT_SSO_COOKIES.hint;
  const checked = cookies[checkedCookieName];
  const hint = cookies[hintCookieName];

  if (hint && hint !== checked) return true;
  return !checked;
}

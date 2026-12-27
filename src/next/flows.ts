import { utf8ToBytes } from "../bytes";
import { timingSafeEqual } from "../flow/pkce";
import { parseCookies, serializeCookie, type FlowCookieOptions } from "./cookies";

/**
 * The sign-ins that are under way in one browser, each in a cookie of its own.
 *
 * Tabs that are opened at once all start a sign-in. With one cookie for all of
 * them, only the last could finish. The cookie is named after the state, which
 * Reducates Account sends back with the callback.
 */
export const FLOW_COOKIE_PREFIX = "reducates_account_sso_flow_";

/** Beyond these the oldest go first, or the cookies would outgrow the request header. */
const MAX_FLOWS = 10;
const MAX_TOTAL_LENGTH = 6000;

/** Browsers drop a cookie of more than 4096 bytes, attributes included. */
const MAX_COOKIE_LENGTH = 3800;

export interface LoginFlow {
  state: string;
  verifier: string;
  silent: boolean;
  returnTo?: string;
}

function cookieName(state: string): string {
  return FLOW_COOKIE_PREFIX + state.slice(0, 16);
}

/** The `name=value` pairs of the flows a request carries. A browser sends the oldest first. */
function flowPairs(request: Request): string[] {
  return (request.headers.get("cookie") ?? "")
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => pair.startsWith(FLOW_COOKIE_PREFIX) && pair.includes("="));
}

function clear(name: string, options: FlowCookieOptions): string {
  return serializeCookie(name, "", { ...options, maxAge: 0 });
}

/** The `Set-Cookie` lines that keep a new flow and drop the oldest where there are too many. */
export function buildStartFlowCookies(request: Request, flow: LoginFlow, options: FlowCookieOptions): string[] {
  const build = (returnTo?: string) =>
    serializeCookie(cookieName(flow.state), JSON.stringify([flow.state, flow.verifier, flow.silent, returnTo]), options);

  let own = build(flow.returnTo);
  // The sign-in matters more than the page it leads to.
  if (own.length > MAX_COOKIE_LENGTH) own = build();

  const pairs = flowPairs(request);
  let total = own.length + pairs.reduce((sum, pair) => sum + pair.length + 2, 0);
  const dropped: string[] = [];
  while (pairs.length > 0 && (pairs.length >= MAX_FLOWS || total > MAX_TOTAL_LENGTH)) {
    const oldest = pairs.shift()!;
    total -= oldest.length + 2;
    dropped.push(clear(oldest.slice(0, oldest.indexOf("=")), options));
  }
  return [...dropped, own];
}

/** The flow a callback belongs to; null when this browser did not start it or it was finished before. */
export function readFlow(request: Request): LoginFlow | null {
  const state = new URL(request.url).searchParams.get("state");
  if (!state) return null;

  let stored: unknown;
  try {
    stored = JSON.parse(parseCookies(request.headers.get("cookie"))[cookieName(state)] ?? "null");
  } catch {
    return null;
  }
  if (!Array.isArray(stored)) return null;

  const [knownState, verifier, silent, returnTo] = stored as unknown[];
  if (typeof knownState !== "string" || typeof verifier !== "string") return null;
  if (!timingSafeEqual(utf8ToBytes(knownState), utf8ToBytes(state))) return null;

  return { state, verifier, silent: silent === true, returnTo: typeof returnTo === "string" ? returnTo : undefined };
}

export function buildClearFlowCookie(flow: LoginFlow, options: FlowCookieOptions): string {
  return clear(cookieName(flow.state), options);
}

/** Ends every flow of this browser. */
export function buildClearAllFlowCookies(request: Request, options: FlowCookieOptions): string[] {
  return flowPairs(request).map((pair) => clear(pair.slice(0, pair.indexOf("=")), options));
}

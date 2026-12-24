// @reducates-account/sdk/next — Next.js App Router layer.
// Server-side only: never import this module from client components and never
// expose its inputs via NEXT_PUBLIC_* variables.

export {
  createReducatesAccountRouter,
  type ReducatesAccountOnLogin,
  type ReducatesAccountRouter,
  type ReducatesAccountRouterOptions,
  type ReducatesAccountRouterPaths,
} from "./next/router";
export {
  createLauncherAccessHandler,
  createLauncherHandler,
  type LauncherAccessHandlerOptions,
  type LauncherHandlerOptions,
} from "./next/launcher";
export {
  buildClearFlowCookies,
  buildFlowCookies,
  DEFAULT_FLOW_COOKIE_PATH,
  FLOW_COOKIE_MAX_AGE_SEC,
  FLOW_COOKIE_NAMES,
  parseCookies,
  readFlowCookies,
  serializeCookie,
  type FlowCookieOptions,
  type LoginFlowCookieValues,
} from "./next/cookies";
export { SealedCookieSession, type SealedSessionOptions } from "./next/session";
export {
  buildClearSilentCheckedCookie,
  buildSilentCheckedCookie,
  shouldAttemptSilentSso,
  SILENT_SSO_COOKIES,
  type SilentCheckedCookieOptions,
  type SilentSsoCheckOptions,
} from "./next/silent";

# Changelog

## 0.6.1 (2026-12-27)

- **Fixed:** tabs that sign in at once through `createReducatesAccountRouter` can all finish. They shared one set of cookies (`reducates_account_sso_state`, `_verifier`, `_return_to`, `_silent`), so only the last one worked. Every sign-in now has its own cookie, `reducates_account_sso_flow_<id>`; the oldest are dropped beyond 10 or about 6 KB.
- **Fixed:** a callback that matches no sign-in no longer clears the cookies of the others, and a silent check in one tab is no longer mistaken for the sign-in in another.
- A sign-in that is under way while you deploy this version has to be started again. `buildFlowCookies`, `readFlowCookies` and `buildClearFlowCookies` are unchanged and still hold one sign-in per browser.
- Documented the SDK's place in the Reducates ecosystem, added `SECURITY.md` and `docs/README.md`. The package remains MIT-licensed.

## 0.6.0 (2026-12-23)

- **Breaking:** every `raccount` name is now `reducatesAccount` / `reducates-account`, with no aliases for the old names:
  - `createRaccountClient`, `createRaccountRouter`, `loadRaccountConfigFromEnv`, `parseRaccountWebhook` and `verifyRaccountWebhook` are now `createReducatesAccountClient`, `createReducatesAccountRouter`, `loadReducatesAccountConfigFromEnv`, `parseReducatesAccountWebhook` and `verifyReducatesAccountWebhook`.
  - `RaccountError`, `RACCOUNT_EVENT_TYPES` and all `Raccount*` types are now `ReducatesAccountError`, `REDUCATES_ACCOUNT_EVENT_TYPES` and `ReducatesAccount*`.
  - Default router paths moved from `/api/raccount/*` to `/api/reducates-account/*`. Register the new redirect URI and webhook URL before deploying.
  - Cookies `raccount_sso_*` are now `reducates_account_sso_*`. The hint cookie must match the name set on the Reducates Account server.
- **Breaking:** removed the `RACCOUNT_SSO_*` environment fallbacks and support for `X-RAccount-*` webhook headers.

## 0.5.0 (2026-12-22)

- Added app launcher support: `client.launcher(sub)` (`POST /oauth/launcher`, one attempt, 5 s timeout), `client.launcherScriptUrl()`, the `LauncherApp` type and `verifyLauncherAccessRequest`.
- Added `createLauncherHandler` and `createLauncherAccessHandler` to `@reducates-account/sdk/next`.
- Added `launcher` and `launcherScript` to `EndpointPaths` / `DEFAULT_ENDPOINT_PATHS`.

## 0.4.0 (2026-12-22)

- Added `logout`, `account`, `security`, `danger`, and `forgotPassword` entries to `EndpointPaths` / `DEFAULT_ENDPOINT_PATHS`, plus optional `providerName` config (`REDUCATES_ACCOUNT_SSO_PROVIDER_NAME`).
- Added `responseMode` support on `authorizationUrl`, `accountUrl(path?)`, and Edge-safe Web Crypto `buildSignedLogoutUrl({ postLogoutRedirectUri?, timestampSec? })` on `RaccountClient`.
- Added `@reducates-account/sdk/next` silent SSO utilities (`SILENT_SSO_COOKIES`, `shouldAttemptSilentSso`, `buildSilentCheckedCookie`, `buildClearSilentCheckedCookie`).
- Extended `createRaccountRouter` and `createReducatesAccountRouter` with `GET …/register` (`prompt=create`), `GET …/silent` (`prompt=none&response_mode=query`), clean silent `login_required` callback handling, and signed global `POST …/logout`.

## 0.1.0 (2026-09-14)

Initial release.

- Core client (`createRaccountClient`): ping, authorization URL builder, authorization-code + PKCE exchange, refresh, client-credentials, introspection, best-effort revocation, userinfo, and cursor-paginated directory access — with PHP-SDK-parity retry policy (connection errors and 5xx only, 3 attempts, linear backoff with jitter) and typed errors (`InvalidGrantError`, `RateLimitedError`, …).
- PKCE helpers (`createPkceChallengePair`, `pkceChallengeFromVerifier`, `createState`) and an Edge-safe `timingSafeEqual`.
- Webhooks: `verifyRaccountWebhook` (HMAC-SHA256 over the raw body, multi-secret rotation, ±300 s timestamp tolerance) and a defensive discriminated-union payload parser with unknown-type pass-through.
- Next.js layer (`raccount-sso/next`): `createRaccountRouter` (login / callback / logout / webhook route handlers on standard `Request`/`Response`), single-use flow cookies, and an optional `SealedCookieSession` (AES-256-GCM, cookie-name-bound AAD, key rotation).
- Config validation with HTTPS enforcement (loopback + `allowInsecure` for development) and `loadRaccountConfigFromEnv()`.

Zero runtime dependencies; Node.js 20+, Bun, and Edge runtimes.

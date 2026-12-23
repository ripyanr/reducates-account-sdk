# Changelog

## Unreleased

- Documented the SDK's place in the Reducates ecosystem, added `SECURITY.md` and `docs/README.md`. The package remains MIT-licensed.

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

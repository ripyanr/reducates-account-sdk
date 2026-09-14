# Changelog

## 0.1.0 (2026-09-14)

Initial release.

- Core client (`createRaccountClient`): ping, authorization URL builder, authorization-code + PKCE exchange, refresh, client-credentials, introspection, best-effort revocation, userinfo, and cursor-paginated directory access — with PHP-SDK-parity retry policy (connection errors and 5xx only, 3 attempts, linear backoff with jitter) and typed errors (`InvalidGrantError`, `RateLimitedError`, …).
- PKCE helpers (`createPkceChallengePair`, `pkceChallengeFromVerifier`, `createState`) and an Edge-safe `timingSafeEqual`.
- Webhooks: `verifyRaccountWebhook` (HMAC-SHA256 over the raw body, multi-secret rotation, ±300 s timestamp tolerance) and a defensive discriminated-union payload parser with unknown-type pass-through.
- Next.js layer (`raccount-sso/next`): `createRaccountRouter` (login / callback / logout / webhook route handlers on standard `Request`/`Response`), single-use flow cookies, and an optional `SealedCookieSession` (AES-256-GCM, cookie-name-bound AAD, key rotation).
- Config validation with HTTPS enforcement (loopback + `allowInsecure` for development) and `loadRaccountConfigFromEnv()`.

Zero runtime dependencies; Node.js 20+, Bun, and Edge runtimes.

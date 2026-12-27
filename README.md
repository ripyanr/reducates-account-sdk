# @reducates-account/sdk

SDK for **Reducates Account**: single sign-on, tokens, webhooks, directory, and app launcher for
Node.js and Next.js applications. Written in TypeScript, with ready-made App Router route handlers.

Use this package in Node and Next.js applications that sign users in through
[Reducates Account](https://github.com/ripyanr/reducates-account) (`account.reducates.com`).
Laravel applications should use [`reducates-account/sdk`](https://github.com/ripyanr/reducates-account-sdk-laravel).
The identity server itself is a separate private repository; this SDK is the public client library.

- **Zero runtime dependencies** — uses only the global `fetch` and Web Crypto APIs, so it runs on Node.js 20+, Bun, and Edge runtimes.
- **Pure OAuth 2.0, not OIDC** — identity comes from `/api/v1/userinfo`; tokens are validated with `/oauth/introspect`.
- Behavioral parity with the PHP SDK ([`reducates-account/sdk`](https://github.com/ripyanr/reducates-account-sdk-laravel)).

```bash
pnpm add @reducates-account/sdk   # or npm install @reducates-account/sdk / bun add @reducates-account/sdk
```

| Subpath | What you get |
|---|---|
| `@reducates-account/sdk` | `createReducatesAccountClient`, PKCE helpers, webhook verifier/parser, launcher access verifier, config + env loader, typed errors |
| `@reducates-account/sdk/next` | `createReducatesAccountRouter` (login / callback / logout / webhook route handlers), app launcher handlers, flow-cookie helpers, `SealedCookieSession` |

---

## Quickstart (standalone Next.js)

**1. Set environment variables** (see the [table](#environment-variables) below):

```bash
REDUCATES_ACCOUNT_SSO_SERVER_URL=https://account.example.com
REDUCATES_ACCOUNT_SSO_CLIENT_ID=...
REDUCATES_ACCOUNT_SSO_CLIENT_SECRET=...
REDUCATES_ACCOUNT_SSO_REDIRECT_URI=https://your-app.example.com/api/reducates-account/callback
REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET=...            # only if you receive webhooks
REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET_PREVIOUS=...   # only during secret rotation
REDUCATES_ACCOUNT_SSO_SESSION_SECRET=...            # only if you use SealedCookieSession (≥32 bytes)
```

**2. Create the catch-all route** at `src/app/api/reducates-account/[...reducatesAccount]/route.ts`:

```ts
import { loadReducatesAccountConfigFromEnv } from "@reducates-account/sdk";
import { createReducatesAccountRouter, SealedCookieSession } from "@reducates-account/sdk/next";

const session = new SealedCookieSession({
  cookieName: "app_session",
  secrets: [process.env.REDUCATES_ACCOUNT_SSO_SESSION_SECRET!],
});

const router = createReducatesAccountRouter({
  config: loadReducatesAccountConfigFromEnv(),
  onLogin: async ({ userinfo, tokens, request }) => {
    const envelope = await session.seal(JSON.stringify({ sub: userinfo.sub, at: tokens.accessToken }));
    return new Response(null, { headers: { "set-cookie": `app_session=${envelope}; Path=/; HttpOnly; SameSite=Lax` } });
  },
  onLogout: async (request) => {
    return new Response(null, { headers: { "set-cookie": "app_session=; Path=/; Max-Age=0" } });
  },
  onGetTokens: async () => null, // read your session store here to revoke tokens
  webhook: { secrets: process.env.REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET ? [process.env.REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET] : [] },
});

export const GET = router.GET;
export const POST = router.POST;
```

**3. Point a "Sign in" link** at `/api/reducates-account/login?next=/dashboard`. Done — logout is `POST /api/reducates-account/logout`, webhooks arrive at `POST /api/reducates-account/webhook`.

The SDK never manages your application session: `onLogin({ userinfo, tokens, request })` decides what a "session" is. It may return a `Response` whose `Set-Cookie` headers are merged into the login redirect.

---

## Recipe: Better Auth 1.7+ (e.g. Evman)

If your app already uses [Better Auth](https://better-auth.com), let it own the interactive flow via the `genericOAuth` plugin — this SDK then powers webhooks and utility access. Verified against better-auth **1.7.2**.

**Server** (`src/core/auth/server.ts`):

```ts
import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins";

export const auth = betterAuth({
  account: {
    encryptOAuthTokens: true, // encrypt stored OAuth tokens (AES-256-GCM)
    accountLinking: { trustedProviders: ["reducates-account"] }, // auto-link on verified email
  },
  plugins: [
    genericOAuth({
      config: [{
        providerId: "reducates-account",
        clientId: env.REDUCATES_ACCOUNT_SSO_CLIENT_ID,
        clientSecret: env.REDUCATES_ACCOUNT_SSO_CLIENT_SECRET,
        authorizationUrl: `${env.REDUCATES_ACCOUNT_SSO_SERVER_URL}/oauth/authorize`,
        tokenUrl: `${env.REDUCATES_ACCOUNT_SSO_SERVER_URL}/oauth/token`,
        userInfoUrl: `${env.REDUCATES_ACCOUNT_SSO_SERVER_URL}/api/v1/userinfo`,
        scopes: ["profile", "email"],
        authentication: "basic", // HTTP Basic client auth
        // pkce: true is the default; prompt: "login" is available if needed
      }],
    }),
  ],
});
```

**Client** — no client plugin needed in 1.7 (`genericOAuth` reuses the core social endpoints):

```ts
await authClient.signIn.social({ provider: "reducates-account", callbackURL: "/dashboard" });
```

**Register the callback URL in the Reducates Account admin panel (exact match):**

```
https://your-app.example.com/api/auth/callback/reducates-account
```

`trustedProviders: ["reducates-account"]` lets Better Auth link a Reducates Account identity to an existing local account when the Reducates Account email is verified (parity with the PHP SDK's `require_verified_email` + `auto_link_verified_email`). Remove it if you want explicit linking only.

### Better Auth webhook handler

Keep using this SDK for the webhook route (raw body + HMAC + dedup). Map events onto your `account` / `user` tables:

```ts
import { createReducatesAccountRouter } from "@reducates-account/sdk/next";
import { getRedisConnection } from "@/core/cache/redis";
import { db } from "@/core/db";
import { account, authSession, user } from "@/core/db/schema/identity";

const router = createReducatesAccountRouter({
  config: loadReducatesAccountConfigFromEnv(),
  onLogin: async () => {}, // Better Auth owns the interactive flow
  webhook: {
    secrets: [env.REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET, env.REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET_PREVIOUS].filter(Boolean),
  },
  isDuplicateEvent: async (eventId) => {
    const redis = getRedisConnection();
    // keep the key longer than the server's 6 h retry horizon
    const claimed = await redis.set(`reducates-account:webhook:${eventId}`, "1", "EX", 7 * 24 * 3600, "NX");
    return claimed !== "OK"; // already seen → duplicate
  },
  onEvent: {
    "user.signed_out": async ({ data }) => {
      // Back-channel logout: end local sessions for this Reducates Account subject.
      const rows = await db.select().from(account)
        .where(and(eq(account.providerId, "reducates-account"), eq(account.accountId, data.sub ?? "")));
      for (const row of rows) await db.delete(authSession).where(eq(authSession.userId, row.userId));
    },
    "user.suspended": async ({ data }) => {
      const rows = await db.select().from(account)
        .where(and(eq(account.providerId, "reducates-account"), eq(account.accountId, data.sub ?? "")));
      for (const row of rows) await db.update(user).set({ isActive: false }).where(eq(user.id, row.userId));
    },
    "user.deleted": async ({ data }) => {
      const rows = await db.select().from(account)
        .where(and(eq(account.providerId, "reducates-account"), eq(account.accountId, data.sub ?? "")));
      for (const row of rows) await db.update(user).set({ isActive: false }).where(eq(user.id, row.userId));
    },
    "user.updated": async ({ data }) => { /* refresh your user snapshot (name/email/picture) */ },
    "user.reactivated": async ({ data }) => { /* set isActive = true + refresh snapshot */ },
    "user.created": async ({ data }) => { /* optional: pre-provision a shadow user */ },
  },
});
export const POST = router.POST;
```

> A throwing handler answers **500** so Reducates Account retries (at-least-once delivery: 30 s, 2 m, 10 m, 1 h, 3 h, 6 h). Always dedup on `X-Reducates-Account-Event-Id` — retries reuse the same event id with a new delivery id.

---

## The client

```ts
import { createReducatesAccountClient, loadReducatesAccountConfigFromEnv } from "@reducates-account/sdk";

const client = createReducatesAccountClient({ ...loadReducatesAccountConfigFromEnv(), redirectUri: "https://app.example.com/api/reducates-account/callback" });

await client.ping();                       // { status: "ok" }
const url = client.authorizationUrl({ state, codeChallenge }); // pure string builder
const tokens = await client.exchangeCode(code, verifier);      // authorization_code + PKCE
const pair = await client.refresh(tokens.refreshToken!);       // rotated refresh token
const info = await client.userinfo(pair.accessToken);          // scope-filtered claims
const m2m = await client.clientCredentialsToken("sync:read");  // machine token for directory
const page = await client.directoryPage(m2m.accessToken, { updatedSince: since, limit: 200 });
const intro = await client.introspect(someToken);
const revoked = await client.revoke(refreshToken);             // false on 400/401, never throws
```

Transport behavior (PHP-SDK parity): connection errors and 5xx are retried up to 3 attempts with `200 ms × attempt + 0–50 ms` jitter; **4xx is never retried**; 429 throws `RateLimitedError` (with `retryAfterMs` from a numeric `Retry-After`) without retrying. The token and introspection endpoints map HTTP 400/401 + `error: "invalid_grant"` to `InvalidGrantError`, other errors to `TokenExchangeFailedError`.

### Errors

| Error | When | What your app should do |
|---|---|---|
| `ConfigurationInvalidError` | Missing/invalid options, non-HTTPS URL (outside dev loopback), bad directory `limit` | Fix configuration; thrown before any network call |
| `RequestFailedError` | Connection errors / 5xx after 3 attempts (`.status`, `.requestId` available) | Show a generic error; safe to retry later |
| `RateLimitedError` | HTTP 429 (`.retryAfterMs` when `Retry-After` is numeric) | Back off at least `retryAfterMs`; never auto-retry in-process |
| `InvalidGrantError` | Token family revoked: rotated/replayed refresh token, expired code (subclass of `TokenExchangeFailedError`) | **Log the user out and send them to login. Do not retry** — the grant is dead |
| `TokenExchangeFailedError` | 400/401 from the token/introspection endpoint (`.errorCode`, `.errorDescription`) | Check `errorCode` (`invalid_client` → credentials, `invalid_request` → bug); do not retry |
| `UserInfoFailedError` | 401/403 from userinfo (`.status`) | Access token expired or scope missing → refresh or re-auth |

## App launcher

The `<reducates-launcher>` element, served by Reducates Account, lists the Reducates products the signed-in user can open. Your app provides two routes: one the element reads, and one Reducates Account probes to ask whether a user has access.

**List route** (`src/app/api/reducates-account/launcher/route.ts`), called by the browser with your session:

```ts
import { loadReducatesAccountConfigFromEnv } from "@reducates-account/sdk";
import { createLauncherHandler } from "@reducates-account/sdk/next";

export const GET = createLauncherHandler({
  config: loadReducatesAccountConfigFromEnv(),
  getSub: async (request) => {
    const session = await getSession(request);        // your session lookup
    if (!session) return null;                        // guest: 401
    return (await findReducatesAccountId(session.userId)) ?? ""; // "": signed in, not linked
  },
});
```

It answers `200 { apps }`, `401` for guests, `200 { apps: [] }` without a linked identity, and `502 { apps: [] }` when Reducates Account cannot answer.

**Access route** (`src/app/api/reducates-account/launcher/access/route.ts`), called by Reducates Account with a signed body. It needs no session, so exempt it from session and CSRF middleware:

```ts
import { loadReducatesAccountConfigFromEnv } from "@reducates-account/sdk";
import { createLauncherAccessHandler } from "@reducates-account/sdk/next";

export const POST = createLauncherAccessHandler({
  config: loadReducatesAccountConfigFromEnv(),
  resolvePath: async (sub) => {
    const user = await findUserByReducatesAccountId(sub);
    if (user?.isBlocked) return null;                 // null: the product is hidden
    return user?.isStaff ? "/dashboard" : "/portal";
  },
});
```

`resolvePath` also receives subjects that have never signed in to your app, so decide what they get. A path must start with a single `/` and contain no backslash or control characters; anything else counts as no access. The launcher is navigation only, so keep enforcing access in the app itself.

**Element**, on pages for signed-in users. `client.launcherScriptUrl()` gives the script URL on the server (pass your CSP nonce to the script tag):

```tsx
<script src={client.launcherScriptUrl()} nonce={nonce} defer />
<reducates-launcher src="/api/reducates-account/launcher" />   {/* optional: theme="light" | "dark" */}
```

Outside the `./next` handlers, `client.launcher(sub)` returns `LauncherApp[]` (`{ key, name, url, icon }`) with a single attempt and a 5 second timeout, and `verifyLauncherAccessRequest({ body, clientId, clientSecret })` returns `{ sub }`, or `null` for a bad signature or a timestamp more than 300 seconds off.

## PKCE helpers

```ts
import { createPkceChallengePair, createState } from "@reducates-account/sdk";

const { verifier, challenge } = await createPkceChallengePair(); // S256, RFC 7636
const state = createState();                                     // 64 hex chars
```

`timingSafeEqual(a, b)` is also exported (XOR loop over `Uint8Array`, Edge-safe, no `node:crypto`).

## Webhooks

Verify deliveries with the raw request body read **before** any parsing:

```ts
import { verifyReducatesAccountWebhook } from "@reducates-account/sdk";

const result = await verifyReducatesAccountWebhook({
  rawBody: await request.text(),        // exact bytes that were signed
  headers: request.headers,
  secrets: [current, previous],         // rotation-safe: any secret may match
  toleranceSec: 300,                    // default ±300 s on X-Reducates-Account-Timestamp
});
if (!result.ok) { /* result.reason: missing/malformed-signature, signature-mismatch, missing/bad/stale-timestamp */ }
```

| Header | Meaning |
|---|---|
| `X-Reducates-Account-Event-Id` | ULID idempotency key — same across retries; dedup on it |
| `X-Reducates-Account-Delivery-Id` | Unique per delivery attempt series |
| `X-Reducates-Account-Event-Type` | `user.created / user.updated / user.suspended / user.reactivated / user.deleted / user.signed_out` |
| `X-Reducates-Account-Timestamp` | ISO-8601 instant, must be within ±300 s |
| `X-Reducates-Account-Signature` | `sha256=<hex>` HMAC-SHA256 of the raw body with the endpoint secret |

`user.suspended` carries a `data.reason` code (`admin_action` | `policy_violation`); `user.deleted` carries no PII; `user.signed_out` is a back-channel logout (end the local session for `data.sub` — tokens are **not** revoked). Unknown event types pass through as `UnknownWebhookEvent`, so new server-side events never crash handlers.

The router's webhook route already implements the recommended policy: invalid signature / stale timestamp / duplicate → **200 with an empty body** (silent, no retry storm); handler threw → **500** (retry).

## `createReducatesAccountRouter` reference

```ts
import { createReducatesAccountRouter } from "@reducates-account/sdk/next";

const router = createReducatesAccountRouter({
  config,                    // ReducatesAccountSsoOptions (required)
  onLogin,                   // (required) build your session; may return a Response whose Set-Cookie is merged
  onLogout?,                 // tear the session down during POST /logout
  onGetTokens?,              // return tokens so logout can revoke them server-side (best-effort)
  onEvent?,                  // per-event-type handlers (typed)
  onUnknownEvent?,           // catch-all for unknown types
  isDuplicateEvent?,         // async dedup check on X-Reducates-Account-Event-Id (Redis/DB)
  redirects: { afterLogin = "/", afterLogout = "/", onError = "/login?error=sso" },
  cookies: { secure?, sameSite?, domain? },   // secure defaults to the request scheme
  webhook: { secrets, toleranceSec? },        // required for the webhook route
  paths: { login, callback, logout, webhook },// defaults /api/reducates-account/{login,callback,logout,webhook}
});
```

Security properties (all covered by the test suite):

- **State**: 32 random bytes (64 hex), single-use — the cookie is cleared the moment the callback reads it — compared in constant time, TTL 600 s.
- **Several tabs**: each sign-in has a cookie of its own (`reducates_account_sso_flow_…`), so tabs that sign in at once can all finish. At most 10 are kept; the oldest go first.
- **PKCE S256 always**; verifier never leaves the server (httpOnly cookie, never a query parameter).
- **Cookies**: `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS, `Max-Age=600`, scoped to the route prefix. Tokens are never placed in JS-readable cookies.
- **Open-redirect protection**: `?next=` accepts only relative paths (`/…`, never `//` or `\`) or same-origin absolute URLs; everything else falls back to `afterLogin`.
- **`redirect_uri` comes only from server-side config** — never from a query parameter or cookie.
- **Logout is POST-only** (CSRF) and revokes refresh + access tokens best-effort before clearing your session.
- **`./next` is server-only**: never import it from a client component and never read config from `NEXT_PUBLIC_REDUCATES_ACCOUNT_*` variables — those are exposed to the browser.

## `SealedCookieSession`

Optional AES-256-GCM sealed-value helper (Web Crypto) for apps without a framework auth layer. Envelope `r1.<kid>.<iv>.<ct>`: versioned, fresh IV per seal, AAD-bound to the cookie name, key = SHA-256(secret ≥ 32 bytes), multi-secret rotation. `unseal()` returns `null` for anything tampered or foreign — it never throws.

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `REDUCATES_ACCOUNT_SSO_SERVER_URL` | yes | Reducates Account base URL. Must be HTTPS (`http://` only for loopback hosts with `_ALLOW_INSECURE`) |
| `REDUCATES_ACCOUNT_SSO_CLIENT_ID` | yes | OAuth client id |
| `REDUCATES_ACCOUNT_SSO_CLIENT_SECRET` | yes | OAuth client secret |
| `REDUCATES_ACCOUNT_SSO_REDIRECT_URI` | for login flow | Must exactly match the URI registered in Reducates Account |
| `REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET` | for webhooks | Current endpoint secret |
| `REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET_PREVIOUS` | rotation only | Previous secret, accepted until rotation completes |
| `REDUCATES_ACCOUNT_SSO_ALLOW_INSECURE` | no, dev only | `1`/`true` — allow `http://` to loopback hosts |
| `REDUCATES_ACCOUNT_SSO_SCOPES` | no | Space-separated; default `profile email` |
| `REDUCATES_ACCOUNT_SSO_PROMPT` | no | `prompt` parameter for `/oauth/authorize` |
| `REDUCATES_ACCOUNT_SSO_SESSION_SECRET` | only with `SealedCookieSession` | ≥32-byte random string |

## Reducates Account admin checklist

Before the SDK can talk to your Reducates Account server, an operator must:

1. **Register an OAuth client** (confidential) — note the client id/secret (64 hex chars each).
2. **Register the redirect URI exactly**: `https://your-app.example.com/api/reducates-account/callback` (or `/api/auth/callback/reducates-account` for the Better Auth recipe). Redirect URIs are exact-match, HTTPS-only in production.
3. **Assign scopes**: `profile`, `email` for login; `sync:read` additionally for directory access.
4. **Register the webhook endpoint** `https://your-app.example.com/api/reducates-account/webhook` with a strong secret, subscribe to the `user.*` events you handle, and use secret **rotation** (current + previous) when changing it.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `RateLimitedError` | More than 60 token requests/min per client or 60 API calls/min per token | Back off `retryAfterMs`; cache M2M tokens until near expiry |
| `InvalidGrantError` on refresh | Refresh token was already rotated (reuse revokes the whole family) or revoked | Log the user out and restart login — never retry |
| `TokenExchangeFailedError` `invalid_client` | Wrong client id/secret | Compare `REDUCATES_ACCOUNT_SSO_CLIENT_ID/SECRET` with the admin panel |
| Webhook `signature-mismatch` | Endpoint secret out of sync, or the body was re-encoded before verifying | Verify against the **raw** body; check rotation env vars |
| Webhook `stale-timestamp` | Clock skew > 300 s, or genuine replay | Sync NTP; rely on event-id dedup as the authoritative replay guard |
| Login returns to `onError` instantly | Flow cookie missing (blocked, or older than 10 minutes?) or `redirect_uri` mismatch | Ensure cookies are sent; the redirect URI must match the registered one exactly |
| `ConfigurationInvalidError: … must use HTTPS` | Plain-HTTP server URL in production | Use HTTPS, or `REDUCATES_ACCOUNT_SSO_ALLOW_INSECURE=1` with a loopback host in dev only |

## Directory sync (client only)

Cursor-paginated, ordered by `updated_at` ascending; walk until `nextCursor === null`. Users deleted on the server never appear in the feed — deletions arrive only as `user.deleted` webhooks. Overlap your `updatedSince` windows; gaps lose records.

```ts
const m2m = await client.clientCredentialsToken("sync:read");
let cursor: string | undefined;
do {
  const page = await client.directoryPage(m2m.accessToken, { cursor, updatedSince, limit: 200 });
  await syncUsers(page.data);
  cursor = page.nextCursor ?? undefined;
} while (cursor);
```

## Security

See [SECURITY.md](./SECURITY.md). Report vulnerabilities privately.

## License

[MIT](./LICENSE). This client library is MIT-licensed. The Reducates Account
identity server and the other Reducates product repositories are proprietary.


## Release

Run `pnpm install --frozen-lockfile`, `pnpm test`, and `pnpm typecheck` from the release checkout. Run `npm pack --dry-run` to build and inspect the package. The archive should contain the root and `/next` entry points for both ESM and CommonJS, with their declarations.

Stage `@reducates-account/sdk@<version>` from the verified checkout using `npm stage publish`. Review and approve the staged publish as a package maintainer. Once the public registry serves that version, test a clean installation before switching applications. Keep existing `raccount-sso` and `reducates-account-sso` releases available during migration.

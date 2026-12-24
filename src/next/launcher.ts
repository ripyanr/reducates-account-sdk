import { createReducatesAccountClient } from "../client/client";
import type { LauncherApp } from "../client/dto";
import { resolveConfig, type ReducatesAccountSsoOptions } from "../config";
import { verifyLauncherAccessRequest } from "../launcher/access";

export interface LauncherHandlerOptions {
  config: ReducatesAccountSsoOptions;
  /**
   * The Reducates Account subject of the request's session: `null` for a guest (401), and
   * `""` for a signed-in user with no linked Reducates Account identity (empty list).
   */
  getSub: (request: Request) => Promise<string | null> | string | null;
}

export interface LauncherAccessHandlerOptions {
  config: ReducatesAccountSsoOptions;
  /**
   * The path this user should open, or `null` for no access. Return `null` for a linked
   * account that is suspended or deleted. A user who has never signed in here is passed
   * through too, so apply your rule for unknown subjects.
   */
  resolvePath: (sub: string) => Promise<string | null> | string | null;
}

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } });
}

/** A single leading `/`, with no backslash or control characters. */
function isSafePath(path: unknown): path is string {
  return typeof path === "string" && /^\/(?!\/)/.test(path) && !/[\\\p{Cc}]/u.test(path);
}

/**
 * `GET` handler for the launcher element (e.g. `src/app/api/reducates-account/launcher/route.ts`).
 * Answers `200 {apps}`, `401` for guests, or `502 {apps: []}` when Reducates Account
 * cannot answer.
 */
export function createLauncherHandler(options: LauncherHandlerOptions): (request: Request) => Promise<Response> {
  const client = createReducatesAccountClient(resolveConfig(options.config));

  return async (request) => {
    const sub = await options.getSub(request);
    if (sub === null || sub === undefined) return json({ apps: [] }, 401);
    if (sub === "") return json({ apps: [] });

    let apps: LauncherApp[];
    try {
      apps = await client.launcher(sub);
    } catch (error) {
      console.warn(`@reducates-account/sdk: launcher list failed (${(error as Error).message}).`);
      return json({ apps: [] }, 502);
    }
    return json({ apps });
  };
}

/**
 * `POST` handler for the server-to-server access probe
 * (e.g. `src/app/api/reducates-account/launcher/access/route.ts`). Authenticated by the request
 * signature, so it needs no session and must be exempt from session and CSRF middleware.
 */
export function createLauncherAccessHandler(
  options: LauncherAccessHandlerOptions,
): (request: Request) => Promise<Response> {
  const { clientId, clientSecret } = resolveConfig(options.config);

  return async (request) => {
    const verified = await verifyLauncherAccessRequest({ body: await request.text(), clientId, clientSecret });
    if (verified === null) return json({ error: "invalid_signature" }, 401);

    const path = await options.resolvePath(verified.sub);
    return json(isSafePath(path) ? { access: true, path } : { access: false, path: null });
  };
}

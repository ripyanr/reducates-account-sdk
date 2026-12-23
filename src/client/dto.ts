/**
 * Token response from `/oauth/token`. `expiresIn` defaults to 900 (the server's
 * standard access-token lifetime) and `refreshToken` is `null` when the grant
 * yields none (e.g. client credentials).
 */
export interface TokenPair {
  readonly accessToken: string;
  readonly refreshToken: string | null;
  readonly expiresIn: number;
  readonly scopes: string[];
  readonly issuedAt: Date;
  expiresAt(): Date;
}

/** Claims from `/api/v1/userinfo`. Claims outside the granted scopes are absent keys — never null. */
export interface UserInfo {
  readonly sub: string;
  readonly name?: string;
  readonly picture?: string;
  readonly gender?: string;
  readonly birthdate?: string;
  readonly phoneNumber?: string;
  readonly locale?: string;
  readonly zoneinfo?: string;
  readonly updatedAt?: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
}

/** Response from `/oauth/introspect`. */
export interface IntrospectionResult {
  readonly active: boolean;
  readonly tokenType?: string;
  readonly clientId?: string;
  readonly scopes: string[];
  readonly exp?: number;
  readonly iat?: number;
  readonly sub?: string;
}

export const DIRECTORY_USER_STATUSES = ["active", "suspended", "pending_deletion"] as const;

/** A directory record from `/api/v1/directory/users`. */
export interface DirectoryUser {
  readonly sub: string;
  readonly name: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly status: (typeof DIRECTORY_USER_STATUSES)[number];
  readonly updatedAt: string;
}

/** One page of the directory feed. Walk `nextCursor` until it is `null`. */
export interface DirectoryUserPage {
  readonly data: DirectoryUser[];
  readonly nextCursor: string | null;
}

/** One product in the app launcher, as returned by `/oauth/launcher`. */
export interface LauncherApp {
  readonly key: string;
  readonly name: string;
  readonly url: string;
  readonly icon: string;
  readonly section?: string;
}

/** Successful `/api/v1/ping` response. */
export interface PingResult {
  readonly status: "ok";
}

type JsonRecord = Record<string, unknown>;

function asRecord(value: unknown): JsonRecord | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as JsonRecord) : null;
}

function str(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function bool(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function splitScope(value: unknown): string[] {
  const raw = typeof value === "string" ? value.trim() : "";
  return raw === "" ? [] : raw.split(/\s+/);
}

class TokenPairImpl implements TokenPair {
  readonly accessToken: string;
  readonly refreshToken: string | null;
  readonly expiresIn: number;
  readonly scopes: string[];
  readonly issuedAt: Date;

  constructor(accessToken: string, refreshToken: string | null, expiresIn: number, scopes: string[]) {
    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
    this.expiresIn = expiresIn;
    this.scopes = scopes;
    this.issuedAt = new Date();
  }

  expiresAt(): Date {
    return new Date(this.issuedAt.getTime() + this.expiresIn * 1000);
  }
}

export function parseTokenResponse(body: unknown): TokenPair {
  const record = asRecord(body) ?? {};
  const refreshToken = "refresh_token" in record ? str(record.refresh_token) ?? null : null;
  const expiresIn = num(record.expires_in) ?? 900;
  return new TokenPairImpl(
    str(record.access_token) ?? "",
    refreshToken,
    expiresIn,
    splitScope(record.scope),
  );
}

export function parseUserInfo(body: unknown): UserInfo {
  const record = asRecord(body) ?? {};
  const info: Record<string, unknown> = { sub: str(record.sub) ?? "" };

  const claimMap: Array<[string, string]> = [
    ["name", "name"],
    ["picture", "picture"],
    ["gender", "gender"],
    ["birthdate", "birthdate"],
    ["phone_number", "phoneNumber"],
    ["locale", "locale"],
    ["zoneinfo", "zoneinfo"],
    ["updated_at", "updatedAt"],
    ["email", "email"],
  ];
  for (const [wire, field] of claimMap) {
    if (wire in record) info[field] = str(record[wire]);
  }
  if ("email_verified" in record) info.emailVerified = bool(record.email_verified);

  return info as unknown as UserInfo;
}

export function parseIntrospectionResult(body: unknown): IntrospectionResult {
  const record = asRecord(body) ?? {};
  const result: Record<string, unknown> = {
    active: bool(record.active) ?? false,
    scopes: splitScope(record.scope),
  };
  if ("token_type" in record) result.tokenType = str(record.token_type);
  if ("client_id" in record) result.clientId = str(record.client_id);
  if ("exp" in record) result.exp = num(record.exp);
  if ("iat" in record) result.iat = num(record.iat);
  if ("sub" in record) result.sub = str(record.sub);
  return result as unknown as IntrospectionResult;
}

function parseDirectoryUser(record: JsonRecord): DirectoryUser {
  const status = str(record.status);
  return {
    sub: str(record.sub) ?? "",
    name: str(record.name) ?? "",
    email: str(record.email) ?? "",
    emailVerified: bool(record.email_verified) ?? false,
    status: DIRECTORY_USER_STATUSES.includes(status as (typeof DIRECTORY_USER_STATUSES)[number])
      ? (status as DirectoryUser["status"])
      : "active",
    updatedAt: str(record.updated_at) ?? "",
  };
}

/** `null` when the body has no `apps` list; incomplete entries are dropped. */
export function parseLauncherApps(body: unknown): LauncherApp[] | null {
  const apps = asRecord(body)?.apps;
  if (!Array.isArray(apps)) return null;
  return apps.flatMap((entry) => {
    const record = asRecord(entry);
    const key = str(record?.key);
    const name = str(record?.name);
    const url = str(record?.url);
    const icon = str(record?.icon);
    const section = str(record?.section)?.trim();
    return key !== undefined && name !== undefined && url !== undefined && icon !== undefined
      ? [{ key, name, url, icon, ...(section ? { section } : {}) }]
      : [];
  });
}

export function parseDirectoryPage(body: unknown): DirectoryUserPage {
  const record = asRecord(body) ?? {};
  const data = Array.isArray(record.data) ? record.data : [];
  return {
    data: data
      .map((entry) => {
        const entryRecord = asRecord(entry);
        return entryRecord ? parseDirectoryUser(entryRecord) : null;
      })
      .filter((entry): entry is DirectoryUser => entry !== null),
    nextCursor: "next_cursor" in record ? str(record.next_cursor) ?? null : null,
  };
}

import { describe, expect, it } from "vitest";
import {
  parseIntrospectionResult,
  parseDirectoryPage,
  parseTokenResponse,
  parseUserInfo,
} from "../src/client/dto";

describe("parseTokenResponse", () => {
  it("parses a full token response", () => {
    const issuedBefore = Date.now();
    const pair = parseTokenResponse({
      access_token: "at",
      refresh_token: "rt",
      expires_in: 900,
      token_type: "Bearer",
      scope: "profile email",
    });
    const issuedAfter = Date.now();

    expect(pair.accessToken).toBe("at");
    expect(pair.refreshToken).toBe("rt");
    expect(pair.expiresIn).toBe(900);
    expect(pair.scopes).toEqual(["profile", "email"]);
    expect(pair.issuedAt.getTime()).toBeGreaterThanOrEqual(issuedBefore);
    expect(pair.issuedAt.getTime()).toBeLessThanOrEqual(issuedAfter);
    expect(pair.expiresAt().getTime()).toBe(pair.issuedAt.getTime() + 900_000);
  });

  it("defaults expires_in to 900 and missing refresh_token to null", () => {
    const pair = parseTokenResponse({ access_token: "at" });
    expect(pair.expiresIn).toBe(900);
    expect(pair.refreshToken).toBeNull();
  });

  it("defaults empty scope to an empty array", () => {
    const pair = parseTokenResponse({ access_token: "at", scope: "  " });
    expect(pair.scopes).toEqual([]);
  });

  it("defaults access_token to an empty string and tolerates non-objects", () => {
    expect(parseTokenResponse(null).accessToken).toBe("");
    expect(parseTokenResponse("nope").accessToken).toBe("");
    expect(parseTokenResponse({}).accessToken).toBe("");
  });

  it("splits scope on any whitespace run", () => {
    const pair = parseTokenResponse({ access_token: "at", scope: "profile\temail  sync:read" });
    expect(pair.scopes).toEqual(["profile", "email", "sync:read"]);
  });
});

describe("parseUserInfo", () => {
  it("maps every known claim", () => {
    const info = parseUserInfo({
      sub: "uuid-1",
      name: "Ada",
      picture: "https://img/x.png",
      gender: "prefer_not_to_say",
      birthdate: "1990-01-01",
      phone_number: "+123",
      locale: "en-US",
      zoneinfo: "Europe/London",
      updated_at: "2026-09-01T00:00:00Z",
      email: "ada@example.com",
      email_verified: true,
    });
    expect(info).toEqual({
      sub: "uuid-1",
      name: "Ada",
      picture: "https://img/x.png",
      gender: "prefer_not_to_say",
      birthdate: "1990-01-01",
      phoneNumber: "+123",
      locale: "en-US",
      zoneinfo: "Europe/London",
      updatedAt: "2026-09-01T00:00:00Z",
      email: "ada@example.com",
      emailVerified: true,
    });
  });

  it("keeps out-of-scope claims absent (undefined, never null)", () => {
    const info = parseUserInfo({ sub: "uuid-1" });
    expect(info.picture).toBeUndefined();
    expect(info.email).toBeUndefined();
    expect("picture" in info).toBe(false);
    expect("email" in info).toBe(false);
  });

  it("defaults sub to an empty string and tolerates non-objects", () => {
    expect(parseUserInfo({}).sub).toBe("");
    expect(parseUserInfo(null).sub).toBe("");
  });

  it("ignores unknown keys", () => {
    const info = parseUserInfo({ sub: "s", bogus_claim: "x" });
    expect((info as unknown as Record<string, unknown>).bogus_claim).toBeUndefined();
  });
});

describe("parseIntrospectionResult", () => {
  it("parses an active introspection", () => {
    const result = parseIntrospectionResult({
      active: true,
      token_type: "access_token",
      client_id: "client-uuid",
      scope: "profile email",
      exp: 1_800_000_000,
      iat: 1_799_999_100,
      sub: "user-uuid",
    });
    expect(result.active).toBe(true);
    expect(result.tokenType).toBe("access_token");
    expect(result.clientId).toBe("client-uuid");
    expect(result.scopes).toEqual(["profile", "email"]);
    expect(result.exp).toBe(1_800_000_000);
    expect(result.iat).toBe(1_799_999_100);
    expect(result.sub).toBe("user-uuid");
  });

  it("parses a minimal inactive introspection", () => {
    const result = parseIntrospectionResult({ active: false });
    expect(result.active).toBe(false);
    expect(result.tokenType).toBeUndefined();
    expect(result.scopes).toEqual([]);
    expect(result.sub).toBeUndefined();
  });

  it("defaults active to false for non-objects", () => {
    expect(parseIntrospectionResult(null).active).toBe(false);
  });
});

describe("parseDirectoryPage", () => {
  it("parses users and cursor", () => {
    const page = parseDirectoryPage({
      data: [
        {
          sub: "u1",
          name: "Ada",
          email: "ada@example.com",
          email_verified: true,
          status: "active",
          updated_at: "2026-09-01T00:00:00Z",
        },
      ],
      next_cursor: "cur-1",
    });
    expect(page.data).toHaveLength(1);
    expect(page.data[0]).toMatchObject({
      sub: "u1",
      name: "Ada",
      email: "ada@example.com",
      emailVerified: true,
      status: "active",
      updatedAt: "2026-09-01T00:00:00Z",
    });
    expect(page.nextCursor).toBe("cur-1");
  });

  it("treats a missing next_cursor as null and missing data as empty", () => {
    const page = parseDirectoryPage({ data: [] });
    expect(page.nextCursor).toBeNull();
    expect(parseDirectoryPage(null).data).toEqual([]);
  });
});

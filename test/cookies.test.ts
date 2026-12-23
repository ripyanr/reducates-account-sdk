import { describe, expect, it } from "vitest";
import {
  buildClearFlowCookies,
  buildFlowCookies,
  FLOW_COOKIE_NAMES,
  parseCookies,
  readFlowCookies,
  serializeCookie,
} from "../src/next/cookies";

describe("serializeCookie", () => {
  it("emits httpOnly, SameSite=Lax, Max-Age, and Path by default", () => {
    const cookie = serializeCookie(FLOW_COOKIE_NAMES.state, "abc");
    expect(cookie).toContain("reducates_account_sso_state=abc");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Max-Age=600");
    expect(cookie).toContain("Path=/api/reducates-account");
    expect(cookie).not.toContain("Secure");
  });

  it("adds Secure, Domain, and custom sameSite when requested", () => {
    const cookie = serializeCookie("name", "value", { secure: true, sameSite: "strict", domain: "app.example.com" });
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Domain=app.example.com");
  });

  it("supports a zero max-age for deletion", () => {
    expect(serializeCookie("name", "", { maxAge: 0 })).toContain("Max-Age=0");
  });
});

describe("parseCookies", () => {
  it("parses multiple cookies", () => {
    expect(parseCookies("a=1; b=two%20words; c=")).toEqual({ a: "1", b: "two words", c: "" });
  });

  it("returns an empty object for a missing header", () => {
    expect(parseCookies(null)).toEqual({});
  });
});

describe("flow cookies", () => {
  it("builds the state, verifier, and returnTo cookies", () => {
    const cookies = buildFlowCookies({ state: "s", verifier: "v", returnTo: "/dash" });
    expect(cookies).toHaveLength(3);
    expect(cookies[0]).toContain("reducates_account_sso_state=s");
    expect(cookies[1]).toContain("reducates_account_sso_verifier=v");
    expect(cookies[2]).toContain("reducates_account_sso_return_to=%2Fdash");
  });

  it("omits the returnTo cookie when absent", () => {
    expect(buildFlowCookies({ state: "s", verifier: "v" })).toHaveLength(2);
  });

  it("builds clearing cookies with Max-Age=0", () => {
    const cookies = buildClearFlowCookies();
    expect(cookies).toHaveLength(3);
    for (const cookie of cookies) {
      expect(cookie).toContain("Max-Age=0");
      expect(cookie).toContain("HttpOnly");
    }
  });

  it("round-trips through readFlowCookies", () => {
    const request = new Request("https://app.example.com/api/reducates-account/callback", {
      headers: { cookie: buildFlowCookies({ state: "s1", verifier: "v1", returnTo: "/x" }).join("; ") },
    });
    expect(readFlowCookies(request)).toEqual({ state: "s1", verifier: "v1", returnTo: "/x" });
  });

  it("returns partial values when cookies are missing", () => {
    const request = new Request("https://app.example.com/api/reducates-account/callback", {
      headers: { cookie: `${FLOW_COOKIE_NAMES.state}=only` },
    });
    expect(readFlowCookies(request)).toEqual({ state: "only" });
  });
});

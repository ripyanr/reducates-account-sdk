import { describe, expect, it } from "vitest";
import {
  buildClearSilentCheckedCookie,
  buildSilentCheckedCookie,
  shouldAttemptSilentSso,
  SILENT_SSO_COOKIES,
} from "../src/next/silent";

function navRequest(path = "/dashboard", init: RequestInit = {}): Request {
  const headers = new Headers(init.headers);
  if (!headers.has("accept")) headers.set("accept", "text/html,application/xhtml+xml");
  if (!headers.has("sec-fetch-mode")) headers.set("sec-fetch-mode", "navigate");
  return new Request(`https://app.example.com${path}`, { method: "GET", ...init, headers });
}

describe("SILENT_SSO_COOKIES", () => {
  it("exports the frozen cookie names", () => {
    expect(SILENT_SSO_COOKIES).toEqual({
      checked: "reducates_account_sso_checked",
      hint: "reducates_account_sso_epoch",
    });
  });
});

describe("buildSilentCheckedCookie / buildClearSilentCheckedCookie", () => {
  it("builds a host-only HttpOnly SameSite=Lax cookie with default 300s TTL", () => {
    const cookie = buildSilentCheckedCookie("0");
    expect(cookie).toContain("reducates_account_sso_checked=0");
    expect(cookie).toContain("Max-Age=300");
    expect(cookie).toContain("Path=/");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).not.toContain("Domain=");
    expect(cookie).not.toContain("Secure");
  });

  it("supports secure, custom maxAgeSec, path, cookieName, and sameSite without emitting Domain", () => {
    const cookie = buildSilentCheckedCookie("epoch-1", {
      maxAgeSec: 120,
      secure: true,
      path: "/app",
      cookieName: "custom_checked",
      sameSite: "strict",
    });
    expect(cookie).toContain("custom_checked=epoch-1");
    expect(cookie).toContain("Max-Age=120");
    expect(cookie).toContain("Path=/app");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).not.toContain("Domain=");
  });

  it("clears the cookie with Max-Age=0 and matching attributes", () => {
    const cookie = buildClearSilentCheckedCookie({ secure: true, path: "/app", cookieName: "custom_checked" });
    expect(cookie).toContain("custom_checked=");
    expect(cookie).toContain("Max-Age=0");
    expect(cookie).toContain("Path=/app");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).not.toContain("Domain=");
  });
});

describe("shouldAttemptSilentSso", () => {
  it("triggers on a first-visit HTML navigation", () => {
    expect(shouldAttemptSilentSso(navRequest("/dashboard"))).toBe(true);
  });

  it("triggers when minimal GET request omits accept and sec-fetch-mode", () => {
    expect(shouldAttemptSilentSso(new Request("https://app.example.com/dashboard"))).toBe(true);
  });

  it("returns false when disabled or when hasSession is true", () => {
    expect(shouldAttemptSilentSso(navRequest(), { enabled: false })).toBe(false);
    expect(shouldAttemptSilentSso(navRequest(), { hasSession: true })).toBe(false);
  });

  it.each(["POST", "PUT", "DELETE", "HEAD", "OPTIONS"])("skips non-GET method %s", (method) => {
    expect(shouldAttemptSilentSso(new Request("https://app.example.com/dashboard", { method }))).toBe(false);
  });

  it.each([
    "/api",
    "/api/users",
    "/_next/static/chunk.js",
    "/reducates-account",
    "/reducates-account/login",
    "/reducates-account",
    "/reducates-account/callback",
    "/login",
    "/register",
    "/auth/sso-error",
    "/webhooks/reducates-account",
    "/internal/ping",
    "/health",
    "/up",
  ])("skips default excluded path %s", (path) => {
    expect(shouldAttemptSilentSso(navRequest(path))).toBe(false);
  });

  it("skips custom excludePaths and excludePrefixes", () => {
    expect(shouldAttemptSilentSso(navRequest("/exact"), { excludePaths: ["/exact"] })).toBe(false);
    expect(shouldAttemptSilentSso(navRequest("/public/landing"), { excludePrefixes: ["/public/"] })).toBe(false);
  });

  it.each([
    "/app.css",
    "/app.js",
    "/app.js.map",
    "/logo.png",
    "/photo.jpg",
    "/photo.jpeg",
    "/anim.gif",
    "/hero.webp",
    "/icon.svg",
    "/favicon.ico",
    "/font.woff",
    "/font.woff2",
    "/font.ttf",
    "/font.eot",
    "/manifest.json",
    "/sitemap.xml",
    "/robots.txt",
    "/doc.pdf",
    "/archive.zip",
    "/site.webmanifest",
  ])("skips static asset %s", (path) => {
    expect(shouldAttemptSilentSso(navRequest(path))).toBe(false);
  });

  it.each([
    ["rsc", "1"],
    ["next-router-state-tree", "%5B%5D"],
    ["next-router-prefetch", "1"],
    ["purpose", "prefetch"],
    ["x-requested-with", "XMLHttpRequest"],
    ["sec-fetch-mode", "cors"],
    ["accept", "application/json"],
    ["accept", "*/*"],
  ])("skips non-navigation header %s: %s", (name, value) => {
    expect(shouldAttemptSilentSso(navRequest("/dashboard", { headers: { [name]: value } }))).toBe(false);
  });

  it.each([
    "Googlebot/2.1",
    "curl/8.5.0",
    "Wget/1.21",
    "python-requests/2.31.0",
    "Go-http-client/2.0",
    "HeadlessChrome/120.0",
    "Chrome-Lighthouse",
    "Slackbot-LinkExpanding 1.0",
    "WhatsApp/2.23",
    "Discordbot/2.0",
    "facebookexternalhit/1.1",
    "Twitterbot/1.0",
    "LinkedInBot/1.0",
    "TelegramBot",
    "Mediapartners-Google",
    "Yahoo! Slurp",
    "SomeCrawler",
    "MySpider",
  ])("skips crawler/bot user-agent %s", (userAgent) => {
    expect(shouldAttemptSilentSso(navRequest("/dashboard", { headers: { "user-agent": userAgent } }))).toBe(false);
  });

  it("skips when any configured sessionCookieName is present and non-empty", () => {
    expect(
      shouldAttemptSilentSso(navRequest("/dashboard", { headers: { cookie: "app_session=tok123" } }), {
        sessionCookieNames: ["other", "app_session"],
      }),
    ).toBe(false);
    expect(
      shouldAttemptSilentSso(navRequest("/dashboard", { headers: { cookie: "app_session=" } }), {
        sessionCookieNames: ["app_session"],
      }),
    ).toBe(true);
  });

  it("skips during active cooldown when checked cookie is set and hint matches or is absent", () => {
    expect(
      shouldAttemptSilentSso(navRequest("/dashboard", { headers: { cookie: "reducates_account_sso_checked=0" } })),
    ).toBe(false);
    expect(
      shouldAttemptSilentSso(
        navRequest("/dashboard", { headers: { cookie: "" } }),
      ),
    ).toBe(true);
    expect(
      shouldAttemptSilentSso(
        navRequest("/dashboard", {
          headers: { cookie: "reducates_account_sso_checked=epoch-a; reducates_account_sso_epoch=epoch-a" },
        }),
      ),
    ).toBe(false);
  });

  it("bypasses cooldown when epoch hint differs from checked cookie", () => {
    expect(
      shouldAttemptSilentSso(
        navRequest("/dashboard", {
          headers: { cookie: "reducates_account_sso_checked=epoch-a; reducates_account_sso_epoch=epoch-b" },
        }),
      ),
    ).toBe(true);
    expect(
      shouldAttemptSilentSso(
        navRequest("/dashboard", {
          headers: { cookie: "reducates_account_sso_checked=0; reducates_account_sso_epoch=epoch-b" },
        }),
      ),
    ).toBe(true);
    expect(
      shouldAttemptSilentSso(
        navRequest("/dashboard", {
          headers: { cookie: "custom_checked=old; custom_hint=new" },
        }),
        { checkedCookieName: "custom_checked", hintCookieName: "custom_hint" },
      ),
    ).toBe(true);
  });
});

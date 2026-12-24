import { describe, expect, it } from "vitest";
import { ConfigurationInvalidError } from "../src/client/errors";
import { loadReducatesAccountConfigFromEnv, resolveConfig } from "../src/config";

const BASE = {
  serverUrl: "https://account.example.com",
  clientId: "client-id",
  clientSecret: "client-secret",
};

describe("resolveConfig", () => {
  it("resolves a minimal valid config with defaults", () => {
    const config = resolveConfig(BASE);
    expect(config.serverUrl).toBe("https://account.example.com");
    expect(config.clientId).toBe("client-id");
    expect(config.clientSecret).toBe("client-secret");
    expect(config.scopes).toEqual(["profile", "email"]);
    expect(config.allowInsecure).toBe(false);
    expect(config.http).toEqual({ attempts: 3, backoffMs: 200, timeoutMs: 10_000 });
    expect(config.paths.authorize).toBe("/oauth/authorize");
    expect(config.paths.token).toBe("/oauth/token");
    expect(config.paths.introspect).toBe("/oauth/introspect");
    expect(config.paths.revoke).toBe("/oauth/revoke");
    expect(config.paths.logout).toBe("/oauth/logout");
    expect(config.paths.account).toBe("/account");
    expect(config.paths.security).toBe("/account/security");
    expect(config.paths.danger).toBe("/account/danger");
    expect(config.paths.forgotPassword).toBe("/forgot-password");
    expect(config.paths.userinfo).toBe("/api/v1/userinfo");
    expect(config.paths.ping).toBe("/api/v1/ping");
    expect(config.paths.directory).toBe("/api/v1/directory/users");
    expect(config.providerName).toBe("Reducates Account");
  });

  it("trims custom providerName and falls back to default when blank", () => {
    expect(resolveConfig({ ...BASE, providerName: "  Acme ID  " }).providerName).toBe("Acme ID");
    expect(resolveConfig({ ...BASE, providerName: "   " }).providerName).toBe("Reducates Account");
  });

  it("strips a trailing slash from serverUrl", () => {
    expect(resolveConfig({ ...BASE, serverUrl: "https://account.example.com/" }).serverUrl).toBe(
      "https://account.example.com",
    );
  });

  it("rejects a non-HTTPS server URL", () => {
    expect(() => resolveConfig({ ...BASE, serverUrl: "http://account.example.com" })).toThrow(
      ConfigurationInvalidError,
    );
  });

  it("allows plain HTTP for loopback hosts when allowInsecure is set", () => {
    expect(() =>
      resolveConfig({ ...BASE, serverUrl: "http://localhost:8000", allowInsecure: true }),
    ).not.toThrow();
    expect(() =>
      resolveConfig({ ...BASE, serverUrl: "http://127.0.0.1:8000", allowInsecure: true }),
    ).not.toThrow();
  });

  it("rejects plain HTTP for non-loopback hosts even with allowInsecure", () => {
    expect(() =>
      resolveConfig({ ...BASE, serverUrl: "http://staging.example.com", allowInsecure: true }),
    ).toThrow(/HTTPS/);
  });

  it("rejects allowInsecure loopback over https-less unusual hosts", () => {
    expect(() =>
      resolveConfig({ ...BASE, serverUrl: "http://[::1]:8000", allowInsecure: true }),
    ).not.toThrow();
    expect(() =>
      resolveConfig({ ...BASE, serverUrl: "http://192.168.1.10:8000", allowInsecure: true }),
    ).toThrow(/HTTPS/);
  });

  it("rejects an unparseable or empty serverUrl", () => {
    expect(() => resolveConfig({ ...BASE, serverUrl: "" })).toThrow(ConfigurationInvalidError);
    expect(() => resolveConfig({ ...BASE, serverUrl: "not a url" })).toThrow(
      ConfigurationInvalidError,
    );
  });

  it("rejects missing clientId / clientSecret with actionable messages", () => {
    expect(() => resolveConfig({ ...BASE, clientId: "" })).toThrow(/clientId/);
    expect(() => resolveConfig({ ...BASE, clientSecret: "" })).toThrow(/clientSecret/);
  });

  it("floors attempts at 1", () => {
    expect(resolveConfig({ ...BASE, http: { attempts: 0 } }).http.attempts).toBe(1);
  });
});

describe("loadReducatesAccountConfigFromEnv", () => {
  const FULL_ENV = {
    REDUCATES_ACCOUNT_SSO_SERVER_URL: "https://account.example.com",
    REDUCATES_ACCOUNT_SSO_CLIENT_ID: "client-id",
    REDUCATES_ACCOUNT_SSO_CLIENT_SECRET: "client-secret",
    REDUCATES_ACCOUNT_SSO_REDIRECT_URI: "https://app.example.com/api/reducates-account/callback",
    REDUCATES_ACCOUNT_SSO_WEBHOOK_SECRET: "whsec",
  };

  it("reads the required variables", () => {
    const options = loadReducatesAccountConfigFromEnv(FULL_ENV);
    expect(options.serverUrl).toBe("https://account.example.com");
    expect(options.clientId).toBe("client-id");
    expect(options.clientSecret).toBe("client-secret");
    expect(options.redirectUri).toBe("https://app.example.com/api/reducates-account/callback");
    expect(() => resolveConfig(options)).not.toThrow();
  });

  it("treats an empty optional variable as unset", () => {
    const options = loadReducatesAccountConfigFromEnv({
      ...FULL_ENV,
      REDUCATES_ACCOUNT_SSO_CLIENT_ID: "new-client",
      REDUCATES_ACCOUNT_SSO_PROMPT: "",
    });
    expect(options.clientId).toBe("new-client");
    expect(options.clientSecret).toBe("client-secret");
    expect(options.prompt).toBeUndefined();
  });

  it("lists every missing variable in a single error", () => {
    expect(() => loadReducatesAccountConfigFromEnv({})).toThrow(/REDUCATES_ACCOUNT_SSO_SERVER_URL/);
    try {
      loadReducatesAccountConfigFromEnv({});
      expect.unreachable("should have thrown");
    } catch (error) {
      const message = (error as Error).message;
      expect(message).toContain("REDUCATES_ACCOUNT_SSO_SERVER_URL");
      expect(message).toContain("REDUCATES_ACCOUNT_SSO_CLIENT_ID");
      expect(message).toContain("REDUCATES_ACCOUNT_SSO_CLIENT_SECRET");
    }
  });

  it("parses allowInsecure flags and optional scopes", () => {
    const options = loadReducatesAccountConfigFromEnv({
      ...FULL_ENV,
      REDUCATES_ACCOUNT_SSO_SERVER_URL: "http://localhost:8000",
      REDUCATES_ACCOUNT_SSO_ALLOW_INSECURE: "true",
      REDUCATES_ACCOUNT_SSO_SCOPES: "profile email sync:read",
      REDUCATES_ACCOUNT_SSO_PROMPT: "login",
    });
    expect(options.allowInsecure).toBe(true);
    expect(options.scopes).toEqual(["profile", "email", "sync:read"]);
    expect(options.prompt).toBe("login");
    expect(
      loadReducatesAccountConfigFromEnv({ ...FULL_ENV, REDUCATES_ACCOUNT_SSO_ALLOW_INSECURE: "1" }).allowInsecure,
    ).toBe(true);
    expect(
      loadReducatesAccountConfigFromEnv({ ...FULL_ENV, REDUCATES_ACCOUNT_SSO_ALLOW_INSECURE: "0" }).allowInsecure,
    ).toBe(false);
  });

  it("reads providerName and fails fast when SERVER_URL is missing", () => {
    expect(
      loadReducatesAccountConfigFromEnv({
        ...FULL_ENV,
        REDUCATES_ACCOUNT_SSO_PROVIDER_NAME: "  My IdP  ",
      }).providerName,
    ).toBe("My IdP");
    expect(
      loadReducatesAccountConfigFromEnv({
        ...FULL_ENV,
        REDUCATES_ACCOUNT_SSO_PROVIDER_NAME: "   ",
      }).providerName,
    ).toBeUndefined();
    expect(() =>
      loadReducatesAccountConfigFromEnv({
        REDUCATES_ACCOUNT_SSO_CLIENT_ID: "client-id",
        REDUCATES_ACCOUNT_SSO_CLIENT_SECRET: "client-secret",
      }),
    ).toThrow(ConfigurationInvalidError);
    expect(() =>
      loadReducatesAccountConfigFromEnv({
        REDUCATES_ACCOUNT_SSO_CLIENT_ID: "client-id",
        REDUCATES_ACCOUNT_SSO_CLIENT_SECRET: "client-secret",
      }),
    ).toThrow(/REDUCATES_ACCOUNT_SSO_SERVER_URL/);
  });

  it("reads process.env when no env argument is given", () => {
    process.env.REDUCATES_ACCOUNT_SSO_SERVER_URL = "https://env.example.com";
    process.env.REDUCATES_ACCOUNT_SSO_CLIENT_ID = "env-client";
    process.env.REDUCATES_ACCOUNT_SSO_CLIENT_SECRET = "env-secret";
    try {
      expect(loadReducatesAccountConfigFromEnv().serverUrl).toBe("https://env.example.com");
    } finally {
      delete process.env.REDUCATES_ACCOUNT_SSO_SERVER_URL;
      delete process.env.REDUCATES_ACCOUNT_SSO_CLIENT_ID;
      delete process.env.REDUCATES_ACCOUNT_SSO_CLIENT_SECRET;
    }
  });
});

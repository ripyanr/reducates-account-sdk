import { describe, expect, it } from "vitest";
import { SealedCookieSession } from "../src/next/session";
import { ConfigurationInvalidError } from "../src/client/errors";

const SECRET = "session-secret-0123456789abcdef0123456789"; // 39 bytes
const OLD_SECRET = "old-session-secret-0123456789abcdef01234"; // 39 bytes

describe("SealedCookieSession", () => {
  it("round-trips a value", async () => {
    const session = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET] });
    const envelope = await session.seal('{"userId":"u1"}');
    expect(typeof envelope).toBe("string");
    await expect(session.unseal(envelope)).resolves.toBe('{"userId":"u1"}');
  });

  it("uses a fresh random IV per seal", async () => {
    const session = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET] });
    const a = await session.seal("same");
    const b = await session.seal("same");
    expect(a).not.toBe(b);
  });

  it("returns null for a tampered envelope", async () => {
    const session = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET] });
    const envelope = await session.seal("payload");
    const parts = envelope.split(".");
    const tampered = `${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]!.slice(0, -2)}aa`;
    await expect(session.unseal(tampered)).resolves.toBeNull();
  });

  it("returns null for structural garbage", async () => {
    const session = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET] });
    await expect(session.unseal("garbage")).resolves.toBeNull();
    await expect(session.unseal("r1.only-two")).resolves.toBeNull();
    await expect(session.unseal(undefined)).resolves.toBeNull();
    await expect(session.unseal(null)).resolves.toBeNull();
  });

  it("binds the ciphertext to the cookie name (AAD)", async () => {
    const sealing = new SealedCookieSession({ cookieName: "cookie_a", secrets: [SECRET] });
    const opening = new SealedCookieSession({ cookieName: "cookie_b", secrets: [SECRET] });
    const envelope = await sealing.seal("payload");
    await expect(opening.unseal(envelope)).resolves.toBeNull();
  });

  it("unseals values sealed under a previous secret during rotation", async () => {
    const oldSession = new SealedCookieSession({ cookieName: "app_session", secrets: [OLD_SECRET] });
    const envelope = await oldSession.seal("legacy");
    const rotated = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET, OLD_SECRET] });
    await expect(rotated.unseal(envelope)).resolves.toBe("legacy");
  });

  it("fails once the previous secret is dropped", async () => {
    const oldSession = new SealedCookieSession({ cookieName: "app_session", secrets: [OLD_SECRET] });
    const envelope = await oldSession.seal("legacy");
    const rotated = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET] });
    await expect(rotated.unseal(envelope)).resolves.toBeNull();
  });

  it("rejects secrets shorter than 32 bytes", () => {
    expect(() => new SealedCookieSession({ cookieName: "s", secrets: ["short"] })).toThrow(
      ConfigurationInvalidError,
    );
    expect(() => new SealedCookieSession({ cookieName: "s", secrets: [SECRET, "also-short"] })).toThrow(
      ConfigurationInvalidError,
    );
  });

  it("exposes the envelope version prefix for cookie-size diagnostics", async () => {
    const session = new SealedCookieSession({ cookieName: "app_session", secrets: [SECRET] });
    const envelope = await session.seal("x");
    expect(envelope.startsWith("r1.")).toBe(true);
  });
});

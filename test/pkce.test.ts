import { describe, expect, it } from "vitest";
import {
  createPkceChallengePair,
  createState,
  pkceChallengeFromVerifier,
  timingSafeEqual,
} from "../src/flow/pkce";
import { utf8ToBytes } from "../src/bytes";

describe("pkceChallengeFromVerifier", () => {
  it("matches the RFC 7636 appendix B test vector", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = await pkceChallengeFromVerifier(verifier);
    expect(challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });
});

describe("createPkceChallengePair", () => {
  it("produces an 86-char base64url verifier and a 43-char base64url challenge", async () => {
    const { verifier, challenge } = await createPkceChallengePair();
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await pkceChallengeFromVerifier(verifier)).toBe(challenge);
  });

  it("produces a fresh pair every call", async () => {
    const a = await createPkceChallengePair();
    const b = await createPkceChallengePair();
    expect(a.verifier).not.toBe(b.verifier);
    expect(a.challenge).not.toBe(b.challenge);
  });
});

describe("createState", () => {
  it("produces 64 lowercase hex characters", () => {
    expect(createState()).toMatch(/^[0-9a-f]{64}$/);
  });

  it("is unique across many calls", () => {
    const states = new Set(Array.from({ length: 100 }, () => createState()));
    expect(states.size).toBe(100);
  });
});

describe("timingSafeEqual", () => {
  it("returns true for equal byte sequences", () => {
    expect(timingSafeEqual(utf8ToBytes("secret"), utf8ToBytes("secret"))).toBe(true);
  });

  it("returns false for different byte sequences of equal length", () => {
    expect(timingSafeEqual(utf8ToBytes("secret"), utf8ToBytes("secreu"))).toBe(false);
  });

  it("returns false for different lengths", () => {
    expect(timingSafeEqual(utf8ToBytes("secret"), utf8ToBytes("secrets"))).toBe(false);
    expect(timingSafeEqual(new Uint8Array(0), new Uint8Array(1))).toBe(false);
  });

  it("returns true for two empty sequences", () => {
    expect(timingSafeEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
  });
});

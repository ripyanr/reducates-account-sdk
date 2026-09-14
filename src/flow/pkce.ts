import { bytesToBase64Url, hexFromBytes, sha256Bytes, utf8ToBytes } from "../bytes";

/** Number of random bytes behind a PKCE verifier (86 base64url characters, RFC 7636 compliant). */
const PKCE_VERIFIER_BYTES = 64;

/** Number of random bytes behind a state value (64 hex characters). */
const STATE_BYTES = 32;

export interface PkceChallengePair {
  /** 86-character base64url string (64 random bytes, padding stripped). */
  readonly verifier: string;
  /** base64url(SHA-256(verifier)) without padding — always 43 characters. */
  readonly challenge: string;
}

/**
 * Generates a PKCE pair for the authorization request.
 * Verifier: base64url without padding of 64 random bytes.
 * Challenge: base64url without padding of SHA-256(verifier) — method S256.
 */
export async function createPkceChallengePair(): Promise<PkceChallengePair> {
  const randomBytes = crypto.getRandomValues(new Uint8Array(PKCE_VERIFIER_BYTES));
  const verifier = bytesToBase64Url(randomBytes);
  return { verifier, challenge: await pkceChallengeFromVerifier(verifier) };
}

/** Derives the S256 code challenge for an existing verifier. */
export async function pkceChallengeFromVerifier(verifier: string): Promise<string> {
  const digest = await sha256Bytes(utf8ToBytes(verifier));
  return bytesToBase64Url(digest);
}

/** Generates a single-use OAuth state value: 64 lowercase hex characters (32 random bytes). */
export function createState(): string {
  return hexFromBytes(crypto.getRandomValues(new Uint8Array(STATE_BYTES)));
}

/**
 * Constant-time equality over two byte sequences (XOR loop — Edge-compatible,
 * no `node:crypto`). Length mismatch returns false immediately.
 */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

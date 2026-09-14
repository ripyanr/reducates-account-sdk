import { base64UrlToBytes, bytesToBase64Url, hexFromBytes, sha256Bytes, utf8ToBytes } from "../bytes";
import { ConfigurationInvalidError } from "../client/errors";

const ENVELOPE_VERSION = "r1";
const IV_BYTES = 12;
const MIN_SECRET_BYTES = 32;
const KID_HEX_LENGTH = 8;

export interface SealedSessionOptions {
  /** Cookie name the envelope will be stored under — sealed into the AAD, so envelopes are not portable across names. */
  cookieName: string;
  /** `[current, ...previous]` — each secret must be ≥32 bytes; earlier secrets stay readable during rotation. */
  secrets: string[];
}

interface DerivedSecret {
  kid: string;
  key: CryptoKey;
}

/**
 * Optional sealed-value helper for apps without a framework auth layer: encrypts a
 * string (e.g. a JSON session payload) with AES-256-GCM via Web Crypto into a
 * versioned envelope safe to store in a cookie:
 *
 * `r1.<kid>.<iv>.<ciphertext+tag>` (base64url, dot-separated)
 *
 * - key = SHA-256(secret); kid = first 8 hex chars of SHA-256(secret)
 * - fresh random 12-byte IV per seal
 * - AAD binds the envelope to `<cookieName>|r1|<kid>` — sealed values cannot be
 *   replayed under a different cookie name
 * - unseal accepts any configured secret (kid-matched first) for zero-downtime rotation
 */
export class SealedCookieSession {
  private readonly cookieName: string;
  private readonly secrets: string[];
  private readonly cache = new Map<string, DerivedSecret>();

  constructor(options: SealedSessionOptions) {
    this.cookieName = options.cookieName;
    const secrets = options.secrets ?? [];
    if (secrets.length === 0) {
      throw new ConfigurationInvalidError("SealedCookieSession requires at least one secret (≥32 bytes).");
    }
    for (const secret of secrets) {
      if (utf8ToBytes(secret).length < MIN_SECRET_BYTES) {
        throw new ConfigurationInvalidError(
          `SealedCookieSession secrets must be at least ${MIN_SECRET_BYTES} bytes; got ${utf8ToBytes(secret).length}. ` +
            "Use a long random string (e.g. 32+ hex characters).",
        );
      }
    }
    this.secrets = [...secrets];
  }

  private async derivedFor(secret: string): Promise<DerivedSecret> {
    const cached = this.cache.get(secret);
    if (cached) return cached;

    const keyBytes = await sha256Bytes(utf8ToBytes(secret));
    const derived: DerivedSecret = {
      kid: hexFromBytes(keyBytes).slice(0, KID_HEX_LENGTH),
      key: await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt", "decrypt"]),
    };
    this.cache.set(secret, derived);
    return derived;
  }

  private aadFor(kid: string): Uint8Array<ArrayBuffer> {
    return utf8ToBytes(`${this.cookieName}|${ENVELOPE_VERSION}|${kid}`);
  }

  /** Seals a value with the current (first) secret. */
  async seal(value: string): Promise<string> {
    const current = await this.derivedFor(this.secrets[0]!);
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: this.aadFor(current.kid) },
        current.key,
        utf8ToBytes(value),
      ),
    );
    return [ENVELOPE_VERSION, current.kid, bytesToBase64Url(iv), bytesToBase64Url(ciphertext)].join(".");
  }

  /** Unseals an envelope. Returns `null` for tampered, foreign, or undecryptable input — never throws. */
  async unseal(envelope: string | null | undefined): Promise<string | null> {
    if (typeof envelope !== "string" || envelope === "") return null;
    const parts = envelope.split(".");
    if (parts.length !== 4 || parts[0] !== ENVELOPE_VERSION) return null;
    const kid = parts[1]!;
    const ivPart = parts[2]!;
    const ciphertextPart = parts[3]!;

    let iv: Uint8Array<ArrayBuffer>;
    let ciphertext: Uint8Array<ArrayBuffer>;
    try {
      iv = base64UrlToBytes(ivPart);
      ciphertext = base64UrlToBytes(ciphertextPart);
    } catch {
      return null;
    }
    if (iv.length !== IV_BYTES || ciphertext.length === 0) return null;

    // Derive every secret once (cached), then attempt decryption kid-match-first.
    const derived = await Promise.all(this.secrets.map((secret) => this.derivedFor(secret)));
    const ordered = [
      ...derived.filter((entry) => entry.kid === kid),
      ...derived.filter((entry) => entry.kid !== kid),
    ];

    for (const candidate of ordered) {
      try {
        const plaintext = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: this.aadFor(candidate.kid) },
          candidate.key,
          ciphertext,
        );
        return new TextDecoder().decode(plaintext);
      } catch {
        // wrong secret or tampered envelope — try the next candidate
      }
    }
    return null;
  }
}

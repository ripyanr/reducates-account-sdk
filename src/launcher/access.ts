import { hmacSha256Hex, utf8ToBytes } from "../bytes";
import { timingSafeEqual } from "../flow/pkce";

const DEFAULT_TOLERANCE_SEC = 300;

const SIGNATURE_PATTERN = /^[0-9a-f]{64}$/;

export interface VerifyLauncherAccessInput {
  /** The probe's JSON body `{ sub, ts, sig }`, either parsed or as the raw string. */
  body: unknown;
  clientId: string;
  clientSecret: string;
  /** Current unix time in seconds. Defaults to the system clock. */
  nowSec?: number;
  /** Accepted clock difference in either direction. Default 300. */
  toleranceSec?: number;
}

function parseBody(body: unknown): Record<string, unknown> | null {
  let value = body;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      return null;
    }
  }
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/**
 * Verifies a launcher access probe from Reducates Account: `sig` must be the lowercase hex
 * HMAC-SHA256 of `launcher-access\n{clientId}\n{sub}\n{ts}` under the client secret
 * (constant-time compare) and `ts` must be within the tolerance. Returns `null` otherwise.
 */
export async function verifyLauncherAccessRequest(
  input: VerifyLauncherAccessInput,
): Promise<{ sub: string } | null> {
  const { clientId, clientSecret, toleranceSec = DEFAULT_TOLERANCE_SEC } = input;
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const { sub, ts, sig } = parseBody(input.body) ?? {};

  if (!clientId || !clientSecret) return null;
  if (typeof sub !== "string" || sub === "") return null;
  if (typeof ts !== "number" || !Number.isSafeInteger(ts)) return null;
  if (typeof sig !== "string" || !SIGNATURE_PATTERN.test(sig)) return null;
  // Negated so that a NaN clock or tolerance rejects.
  if (!(Math.abs(nowSec - ts) <= toleranceSec)) return null;

  const expected = await hmacSha256Hex(clientSecret, `launcher-access\n${clientId}\n${sub}\n${ts}`);
  return timingSafeEqual(utf8ToBytes(expected), utf8ToBytes(sig)) ? { sub } : null;
}

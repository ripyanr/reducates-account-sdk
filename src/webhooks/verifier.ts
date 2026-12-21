import { hexFromBytes, utf8ToBytes } from "../bytes";
import { timingSafeEqual } from "../flow/pkce";
import { accountWebhookHeader, type HeaderSource } from "./headers";

export type WebhookVerifyFailure =
  | "missing-signature"
  | "malformed-signature"
  | "signature-mismatch"
  | "missing-timestamp"
  | "bad-timestamp"
  | "stale-timestamp";

export type WebhookVerifyResult = { ok: true } | { ok: false; reason: WebhookVerifyFailure };

/** Default timestamp tolerance: deliveries older/further than ±300 s are rejected. */
export const DEFAULT_WEBHOOK_TOLERANCE_SEC = 300;

export interface VerifyWebhookInput {
  /** The RAW request body exactly as received — HMAC is computed over these bytes. */
  rawBody: string;
  headers: HeaderSource;
  /** All accepted endpoint secrets: `[current, ...previous]` for seamless rotation. */
  secrets: string[];
  toleranceSec?: number;
}

const SIGNATURE_PATTERN = /^sha256=[0-9a-f]{64}$/;

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    utf8ToBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, utf8ToBytes(message));
  return hexFromBytes(new Uint8Array(mac));
}

/**
 * Verifies an Reducates Account webhook delivery: `X-RAccount-Signature` must be
 * `sha256=` + lowercase hex HMAC-SHA256 of the raw body under one of `secrets`
 * (constant-time compare), and `X-RAccount-Timestamp` must be an ISO-8601
 * instant within ±`toleranceSec` (default 300) of now.
 *
 * Signature validity alone is NOT replay protection — always dedup on the
 * `X-RAccount-Event-Id` header (the server retries with the same event id).
 */
export async function verifyRaccountWebhook(input: VerifyWebhookInput): Promise<WebhookVerifyResult> {
  const { rawBody, headers, secrets, toleranceSec = DEFAULT_WEBHOOK_TOLERANCE_SEC } = input;

  const signature = accountWebhookHeader(headers, "signature");
  if (signature === null || signature === "") return { ok: false, reason: "missing-signature" };
  if (!SIGNATURE_PATTERN.test(signature)) return { ok: false, reason: "malformed-signature" };
  const providedHex = signature.slice("sha256=".length);

  let matched = false;
  for (const secret of secrets) {
    const expectedHex = await hmacSha256Hex(secret, rawBody);
    if (timingSafeEqual(utf8ToBytes(expectedHex), utf8ToBytes(providedHex))) {
      matched = true;
      break;
    }
  }
  if (!matched) return { ok: false, reason: "signature-mismatch" };

  const timestamp = accountWebhookHeader(headers, "timestamp");
  if (timestamp === null || timestamp === "") return { ok: false, reason: "missing-timestamp" };
  const parsed = Date.parse(timestamp);
  if (Number.isNaN(parsed)) return { ok: false, reason: "bad-timestamp" };
  if (Math.abs(Date.now() - parsed) > toleranceSec * 1000) return { ok: false, reason: "stale-timestamp" };

  return { ok: true };
}

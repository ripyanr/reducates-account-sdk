import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { verifyReducatesAccountWebhook } from "../src/webhooks/verifier";

const SECRET = "whsec_0123456789abcdef0123456789abcdef";
const PREVIOUS_SECRET = "whsec_old456789abcdef0123456789abcdef";
const NEW_SECRET = "whsec_new456789abcdef0123456789abcdef";

const BODY = JSON.stringify({
  id: "01JZZTESTEVENTID000000000",
  type: "user.updated",
  occurred_at: "2026-09-05T08:21:04Z",
  actor: { type: "system" },
  data: { sub: "uuid-sub", name: "Ada" },
  changed: ["name"],
});

function sign(body: string, secret: string): string {
  return `sha256=${createHmac("sha256", secret).update(body, "utf8").digest("hex")}`;
}

function timestampHeader(skewSeconds: number): string {
  return new Date(Date.now() + skewSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function headers(overrides: Record<string, string | null>): Record<string, string> {
  const headers: Record<string, string> = {
    "x-reducates-account-signature": sign(BODY, SECRET),
    "x-reducates-account-timestamp": timestampHeader(0),
    ...overrides,
  } as Record<string, string>;
  for (const [key, value] of Object.entries(headers)) if (value === null) delete headers[key];
  return headers;
}

describe("verifyReducatesAccountWebhook", () => {
  it("accepts a correctly signed fresh delivery", async () => {
    const result = await verifyReducatesAccountWebhook({ rawBody: BODY, headers: headers({}), secrets: [SECRET] });
    expect(result).toEqual({ ok: true });
  });

  it("accepts the previous secret during rotation", async () => {
    const result = await verifyReducatesAccountWebhook({
      rawBody: BODY,
      headers: headers({ "x-reducates-account-signature": sign(BODY, PREVIOUS_SECRET) }),
      secrets: [NEW_SECRET, PREVIOUS_SECRET],
    });
    expect(result).toEqual({ ok: true });
  });

  it("rejects a signature from a wrong secret", async () => {
    const result = await verifyReducatesAccountWebhook({
      rawBody: BODY,
      headers: headers({ "x-reducates-account-signature": sign(BODY, "wrong-secret-wrong-secret-wrong!") }),
      secrets: [SECRET],
    });
    expect(result).toEqual({ ok: false, reason: "signature-mismatch" });
  });

  it("rejects a signature computed over a different body", async () => {
    const result = await verifyReducatesAccountWebhook({
      rawBody: `${BODY} `,
      headers: headers({}),
      secrets: [SECRET],
    });
    expect(result).toEqual({ ok: false, reason: "signature-mismatch" });
  });

  it("rejects uppercase hex signatures as malformed", async () => {
    const signature = sign(BODY, SECRET).toUpperCase();
    const result = await verifyReducatesAccountWebhook({
      rawBody: BODY,
      headers: headers({ "x-reducates-account-signature": signature }),
      secrets: [SECRET],
    });
    expect(result).toEqual({ ok: false, reason: "malformed-signature" });
  });

  it("rejects missing and short signatures", async () => {
    expect(
      await verifyReducatesAccountWebhook({ rawBody: BODY, headers: headers({ "x-reducates-account-signature": null }), secrets: [SECRET] }),
    ).toEqual({ ok: false, reason: "missing-signature" });

    expect(
      await verifyReducatesAccountWebhook({
        rawBody: BODY,
        headers: headers({ "x-reducates-account-signature": "sha256=abc123" }),
        secrets: [SECRET],
      }),
    ).toEqual({ ok: false, reason: "malformed-signature" });

    expect(
      await verifyReducatesAccountWebhook({
        rawBody: BODY,
        headers: headers({ "x-reducates-account-signature": sign(BODY, SECRET).replace("sha256=", "") }),
        secrets: [SECRET],
      }),
    ).toEqual({ ok: false, reason: "malformed-signature" });
  });

  it("accepts a timestamp within the tolerance window", async () => {
    expect(
      await verifyReducatesAccountWebhook({
        rawBody: BODY,
        headers: headers({ "x-reducates-account-timestamp": timestampHeader(-299) }),
        secrets: [SECRET],
      }),
    ).toEqual({ ok: true });
  });

  it("rejects stale timestamps (older than 300s)", async () => {
    const result = await verifyReducatesAccountWebhook({
      rawBody: BODY,
      headers: headers({ "x-reducates-account-timestamp": timestampHeader(-301) }),
      secrets: [SECRET],
    });
    expect(result).toEqual({ ok: false, reason: "stale-timestamp" });
  });

  it("rejects far-future timestamps symmetrically", async () => {
    const result = await verifyReducatesAccountWebhook({
      rawBody: BODY,
      headers: headers({ "x-reducates-account-timestamp": timestampHeader(400) }),
      secrets: [SECRET],
    });
    expect(result).toEqual({ ok: false, reason: "stale-timestamp" });
  });

  it("rejects unparseable and missing timestamps", async () => {
    expect(
      await verifyReducatesAccountWebhook({
        rawBody: BODY,
        headers: headers({ "x-reducates-account-timestamp": "not-a-date" }),
        secrets: [SECRET],
      }),
    ).toEqual({ ok: false, reason: "bad-timestamp" });

    expect(
      await verifyReducatesAccountWebhook({ rawBody: BODY, headers: headers({ "x-reducates-account-timestamp": null }), secrets: [SECRET] }),
    ).toEqual({ ok: false, reason: "missing-timestamp" });
  });

  it("honors a custom tolerance", async () => {
    const result = await verifyReducatesAccountWebhook({
      rawBody: BODY,
      headers: headers({ "x-reducates-account-timestamp": timestampHeader(-60) }),
      secrets: [SECRET],
      toleranceSec: 30,
    });
    expect(result).toEqual({ ok: false, reason: "stale-timestamp" });
  });

  it("works with a Headers instance", async () => {
    const h = new Headers();
    h.set("X-Reducates-Account-Signature", sign(BODY, SECRET));
    h.set("X-Reducates-Account-Timestamp", timestampHeader(0));
    const result = await verifyReducatesAccountWebhook({ rawBody: BODY, headers: h, secrets: [SECRET] });
    expect(result).toEqual({ ok: true });
  });
});

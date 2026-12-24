import { describe, expect, it } from "vitest";
import { parseReducatesAccountWebhook } from "../src/webhooks/payload";

const HEADERS = {
  "x-reducates-account-event-id": "01JZZTESTEVENTID000000000",
  "x-reducates-account-delivery-id": "01JZZTESTDELIVERY00000000",
  "x-reducates-account-event-type": "user.updated",
  "x-reducates-account-timestamp": "2026-09-05T08:21:04Z",
};

describe("parseReducatesAccountWebhook", () => {
  it("parses a user.updated event with changed fields", () => {
    const event = parseReducatesAccountWebhook(
      JSON.stringify({
        id: "01JZZTESTEVENTID000000000",
        type: "user.updated",
        occurred_at: "2026-09-05T08:21:04Z",
        actor: { type: "user", id: "uuid-1" },
        data: { sub: "uuid-sub", name: "Ada", email: "ada@example.com", email_verified: true },
        changed: ["name", "email"],
      }),
      HEADERS,
    );
    expect(event).not.toBeNull();
    expect(event!.type).toBe("user.updated");
    expect(event!.eventId).toBe("01JZZTESTEVENTID000000000");
    expect(event!.deliveryId).toBe("01JZZTESTDELIVERY00000000");
    expect(event!.occurredAt).toBe("2026-09-05T08:21:04Z");
    expect(event!.actor).toEqual({ type: "user", id: "uuid-1" });
    expect(event!.data.sub).toBe("uuid-sub");
    expect((event as { changed?: string[] }).changed).toEqual(["name", "email"]);
  });

  it("parses a user.suspended event carrying a reason code", () => {
    const event = parseReducatesAccountWebhook(
      JSON.stringify({
        type: "user.suspended",
        occurred_at: "2026-09-05T08:21:04Z",
        actor: { type: "admin" },
        data: { sub: "uuid-sub", status: "suspended", reason: "policy_violation" },
      }),
      { ...HEADERS, "x-reducates-account-event-type": "user.suspended" },
    );
    expect(event!.type).toBe("user.suspended");
    expect((event as { data: { reason?: string } }).data.reason).toBe("policy_violation");
  });

  it("passes unknown event types through", () => {
    const event = parseReducatesAccountWebhook(
      JSON.stringify({ type: "webhook.test", data: { message: "hello" } }),
      { ...HEADERS, "x-reducates-account-event-type": "webhook.test" },
    );
    expect(event!.type).toBe("webhook.test");
  });

  it("uses the header event id even when the body id differs", () => {
    const event = parseReducatesAccountWebhook(JSON.stringify({ type: "user.created", data: {} }), HEADERS);
    expect(event!.eventId).toBe(HEADERS["x-reducates-account-event-id"]);
  });

  it("accepts a Headers instance and is case-insensitive", () => {
    const headers = new Headers();
    headers.set("X-Reducates-Account-Event-Id", "evt-1");
    headers.set("X-Reducates-Account-Event-Type", "user.deleted");
    headers.set("X-Reducates-Account-Timestamp", "2026-09-05T08:21:04Z");
    const event = parseReducatesAccountWebhook(JSON.stringify({ type: "user.deleted", data: { sub: "s" } }), headers);
    expect(event!.eventId).toBe("evt-1");
    expect(event!.type).toBe("user.deleted");
  });

  it("returns null for invalid JSON or non-object bodies", () => {
    expect(parseReducatesAccountWebhook("not json", HEADERS)).toBeNull();
    expect(parseReducatesAccountWebhook("[]", HEADERS)).toBeNull();
    expect(parseReducatesAccountWebhook("42", HEADERS)).toBeNull();
  });

  it("tolerates a missing data object", () => {
    const event = parseReducatesAccountWebhook(JSON.stringify({ type: "user.signed_out" }), {
      ...HEADERS,
      "x-reducates-account-event-type": "user.signed_out",
    });
    expect(event!.data).toEqual({});
  });
});

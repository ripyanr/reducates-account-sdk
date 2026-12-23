import { accountWebhookHeader, type HeaderSource } from "./headers";

/** Every event type Reducates Account can deliver to a subscribed webhook endpoint. */
export type ReducatesAccountEventType =
  | "user.created"
  | "user.updated"
  | "user.suspended"
  | "user.reactivated"
  | "user.deleted"
  | "user.signed_out";

export const REDUCATES_ACCOUNT_EVENT_TYPES: readonly ReducatesAccountEventType[] = [
  "user.created",
  "user.updated",
  "user.suspended",
  "user.reactivated",
  "user.deleted",
  "user.signed_out",
];

function isReducatesAccountEventType(value: string): value is ReducatesAccountEventType {
  return (REDUCATES_ACCOUNT_EVENT_TYPES as readonly string[]).includes(value);
}

/** Identity fields carried in `data`. `user.deleted` deliveries contain no PII beyond `sub`/`status`. */
export interface WebhookUserData {
  sub?: string;
  name?: string;
  email?: string;
  emailVerified?: boolean;
  picture?: string;
  status?: string;
  /** Suspension reason code (`admin_action` | `policy_violation`) — present on `user.suspended`. */
  reason?: string;
  updatedAt?: string;
  [key: string]: unknown;
}

export interface WebhookActor {
  type?: string;
  id?: string | null;
}

export interface WebhookEventBase {
  /** ULID idempotency key — identical across retries of one event. Use it for dedup. */
  eventId: string;
  /** Unique per delivery attempt series. */
  deliveryId: string | null;
  occurredAt: string | null;
  actor: WebhookActor;
  data: WebhookUserData;
  changed?: string[];
}

export interface UserCreatedEvent extends WebhookEventBase {
  type: "user.created";
}
export interface UserUpdatedEvent extends WebhookEventBase {
  type: "user.updated";
  changed: string[];
}
export interface UserSuspendedEvent extends WebhookEventBase {
  type: "user.suspended";
  data: WebhookUserData & { reason?: string };
}
export interface UserReactivatedEvent extends WebhookEventBase {
  type: "user.reactivated";
}
export interface UserDeletedEvent extends WebhookEventBase {
  type: "user.deleted";
}
export interface UserSignedOutEvent extends WebhookEventBase {
  /** Back-channel logout: end the local session for `data.sub`. Tokens are NOT revoked. */
  type: "user.signed_out";
}
export interface UnknownWebhookEvent extends WebhookEventBase {
  type: string & {};
}

/** Discriminated union of parsed webhook events. Unknown types pass through as `UnknownWebhookEvent`. */
export type WebhookEvent =
  | UserCreatedEvent
  | UserUpdatedEvent
  | UserSuspendedEvent
  | UserReactivatedEvent
  | UserDeletedEvent
  | UserSignedOutEvent
  | UnknownWebhookEvent;

export type KnownWebhookEvent = Exclude<WebhookEvent, UnknownWebhookEvent>;

function str(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/**
 * Defensively parses a webhook delivery. Returns `null` when the body is not a
 * JSON object. Known event types narrow via `event.type`; anything else arrives
 * as `UnknownWebhookEvent` so new server-side types never crash handlers.
 */
export function parseReducatesAccountWebhook(rawBody: string, headers: HeaderSource): WebhookEvent | null {
  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) return null;
  const record = body as Record<string, unknown>;

  const headerType = accountWebhookHeader(headers, "event-type");
  const type = headerType ?? str(record.type) ?? "";

  const actorRecord =
    typeof record.actor === "object" && record.actor !== null && !Array.isArray(record.actor)
      ? (record.actor as Record<string, unknown>)
      : {};
  const dataRecord =
    typeof record.data === "object" && record.data !== null && !Array.isArray(record.data)
      ? (record.data as WebhookUserData)
      : {};

  const base: WebhookEventBase = {
    eventId: accountWebhookHeader(headers, "event-id") ?? "",
    deliveryId: accountWebhookHeader(headers, "delivery-id"),
    occurredAt: str(record.occurred_at) ?? null,
    actor: {
      ...(str(actorRecord.type) !== undefined ? { type: str(actorRecord.type) } : {}),
      ...(actorRecord.id !== undefined ? { id: str(actorRecord.id) ?? null } : {}),
    },
    data: dataRecord,
  };

  const changed = Array.isArray(record.changed)
    ? record.changed.filter((entry): entry is string => typeof entry === "string")
    : undefined;

  if (!isReducatesAccountEventType(type)) {
    const unknown: UnknownWebhookEvent = { ...base, type };
    if (changed !== undefined) unknown.changed = changed;
    return unknown;
  }
  if (type === "user.updated") {
    const event: UserUpdatedEvent = { ...base, type, changed: changed ?? [] };
    return event;
  }
  return { ...base, type } as KnownWebhookEvent;
}

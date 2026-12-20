/** Webhook header sources accepted by the SDK: a `Headers` instance or a plain record. */
export type HeaderSource = Headers | Record<string, string>;

/** Case-insensitive single-header lookup. */
export function headerValue(headers: HeaderSource, name: string): string | null {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name);
  }
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) return value;
  }
  return null;
}

/** Read the current webhook header, falling back to legacy deliveries. */
export function accountWebhookHeader(headers: HeaderSource, field: string): string | null {
  return headerValue(headers, `x-reducates-account-${field}`) ?? headerValue(headers, `x-raccount-${field}`);
}

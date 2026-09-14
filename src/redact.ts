/**
 * Redacts a secret (token, signature, client secret) for logging.
 * Keeps only the first 8 characters; short secrets are masked entirely.
 */
export function redact(secret: string | null | undefined): string {
  if (!secret || secret.length <= 8) return "***";
  return `${secret.slice(0, 8)}…`;
}

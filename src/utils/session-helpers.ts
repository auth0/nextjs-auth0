const SESSION_EXPIRY_LEEWAY_SECONDS = 30;

/**
 * Returns true when the IPSIE session ceiling has been reached.
 * Applies 30s negative leeway for clock skew — the session is treated as
 * expired slightly before the wall-clock ceiling, never after.
 * A missing/undefined value means no ceiling was asserted; returns false.
 */
export function isSessionCeilingReached(sessionExpiresAt?: number): boolean {
  if (sessionExpiresAt == null) return false;
  const now = Math.floor(Date.now() / 1000);
  return now >= sessionExpiresAt - SESSION_EXPIRY_LEEWAY_SECONDS;
}

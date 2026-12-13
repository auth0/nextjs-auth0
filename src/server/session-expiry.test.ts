import { describe, expect, it } from "vitest";

import { AccessTokenErrorCode } from "../errors/oauth-errors.js";
import { isSessionCeilingReached } from "../utils/session-helpers.js";

// ---------------------------------------------------------------------------
// isSessionCeilingReached
//
// Validates Req 2 (treat session as expired at ceiling) and Req 3 (skip
// refresh past ceiling). The guard in getTokenSet and getSessionWithDomainCheck
// both delegate to this helper, so correctness here covers both enforcement points.
// ---------------------------------------------------------------------------

describe("isSessionCeilingReached", () => {
  const now = Math.floor(Date.now() / 1000);

  it("returns false when sessionExpiresAt is undefined — no ceiling, existing behavior unchanged", () => {
    expect(isSessionCeilingReached(undefined)).toBe(false);
  });

  it("returns false when sessionExpiresAt is null — safe default, never treated as expired", () => {
    expect(isSessionCeilingReached(null as unknown as number)).toBe(false);
  });

  it("returns false for a ceiling comfortably in the future (beyond leeway)", () => {
    expect(isSessionCeilingReached(now + 3600)).toBe(false);
  });

  it("returns true for a ceiling in the past", () => {
    expect(isSessionCeilingReached(now - 60)).toBe(true);
  });

  it("returns true for a ceiling within the 30s leeway window (now + 10)", () => {
    // The SDK treats the session as expired slightly before the wall-clock ceiling
    expect(isSessionCeilingReached(now + 10)).toBe(true);
  });

  it("returns false for a ceiling comfortably beyond the leeway (now + 60)", () => {
    // Use 60s rather than 31s to avoid a race where Date.now() ticks 1 second
    // between `now` capture and the internal clock read inside the helper.
    expect(isSessionCeilingReached(now + 60)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// AccessTokenErrorCode.SESSION_EXPIRED — Req 3 error signal
//
// The code surfaced to callers on getTokenSet once the ceiling passes.
// ---------------------------------------------------------------------------

describe("AccessTokenErrorCode.SESSION_EXPIRED", () => {
  it("has the correct string value 'session_expired'", () => {
    expect(AccessTokenErrorCode.SESSION_EXPIRED).toBe("session_expired");
  });
});

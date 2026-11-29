import type * as oauth from "oauth4webapi";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { TransactionState } from "../server/types/transaction.js";
import type { SessionData } from "../types/index.js";
import {
  buildSessionFromCallback,
  isSessionCeilingInPast,
  isSessionCeilingReached,
  mergePopupTokenIntoSession
} from "./session-helpers.js";

const NOW = 1_800_000_000;

function transaction(overrides: Partial<TransactionState> = {}) {
  return {
    responseType: "code",
    state: "state",
    returnTo: "/",
    scope: "openid profile offline_access",
    audience: "https://api.example.com",
    ...overrides
  } as TransactionState;
}

function tokenResponse(
  overrides: Partial<oauth.TokenEndpointResponse> = {}
): oauth.TokenEndpointResponse {
  return {
    access_token: "new-at",
    token_type: "bearer",
    expires_in: 3600,
    scope: "openid",
    ...overrides
  } as oauth.TokenEndpointResponse;
}

function session(overrides: Partial<SessionData> = {}): SessionData {
  return {
    user: { sub: "auth0|1", name: "Old" },
    tokenSet: {
      accessToken: "primary-at",
      refreshToken: "old-rt",
      idToken: "old-id",
      expiresAt: NOW + 100
    },
    internal: { sid: "sid_1", createdAt: NOW - 100 },
    ...overrides
  };
}

describe("session-helpers (coverage)", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe("isSessionCeilingReached", () => {
    it("is false without a ceiling", () => {
      expect(isSessionCeilingReached(undefined)).toBe(false);
    });

    it("is false while the ceiling is more than 30 seconds away", () => {
      expect(isSessionCeilingReached(NOW + 31)).toBe(false);
    });

    it("is true from 30 seconds before the ceiling", () => {
      expect(isSessionCeilingReached(NOW + 30)).toBe(true);
      expect(isSessionCeilingReached(NOW - 1)).toBe(true);
    });
  });

  describe("isSessionCeilingInPast", () => {
    it("is false without a ceiling", () => {
      expect(isSessionCeilingInPast(undefined)).toBe(false);
    });

    it("compares against the ID token iat when it is a number", () => {
      expect(isSessionCeilingInPast(NOW + 10, NOW - 1000)).toBe(false);
      expect(isSessionCeilingInPast(NOW + 10, NOW)).toBe(true);
    });

    it("falls back to the current time when iat is not a number", () => {
      expect(isSessionCeilingInPast(NOW + 31, "not-a-number")).toBe(false);
      expect(isSessionCeilingInPast(NOW + 30, undefined)).toBe(true);
    });
  });

  describe("mergePopupTokenIntoSession", () => {
    it("adds a token for the audience, keeping the primary token set, and keys it by the requested scope", () => {
      const s = session();

      mergePopupTokenIntoSession(s, tokenResponse(), transaction());

      expect(s.accessTokens).toEqual([
        {
          accessToken: "new-at",
          scope: "openid",
          requestedScope: "openid profile offline_access",
          audience: "https://api.example.com",
          expiresAt: NOW + 3600,
          token_type: "bearer"
        }
      ]);
      expect(s.tokenSet.accessToken).toBe("primary-at");
      expect(s.tokenSet.refreshToken).toBe("old-rt");
      expect(s.tokenSet.idToken).toBe("old-id");
      expect(s.user).toEqual({ sub: "auth0|1", name: "Old" });
    });

    it("appends next to the tokens of other audiences", () => {
      const other = {
        accessToken: "other-at",
        audience: "https://other",
        expiresAt: NOW + 5
      };
      const s = session({ accessTokens: [other] });

      mergePopupTokenIntoSession(s, tokenResponse(), transaction());

      expect(s.accessTokens).toHaveLength(2);
      expect(s.accessTokens?.[0]).toBe(other);
      expect(s.accessTokens?.[1].accessToken).toBe("new-at");
    });

    it("replaces the token of the same audience, whatever its scope", () => {
      const s = session({
        accessTokens: [
          {
            accessToken: "stale",
            audience: "https://api.example.com",
            scope: "read:all",
            requestedScope: "read:all",
            expiresAt: NOW + 5
          },
          { accessToken: "keep", audience: "https://other", expiresAt: NOW + 5 }
        ]
      });

      mergePopupTokenIntoSession(s, tokenResponse(), transaction());

      expect(s.accessTokens?.map((t) => t.accessToken)).toEqual([
        "new-at",
        "keep"
      ]);
    });

    it("stores an empty audience when the transaction has none", () => {
      const s = session();

      mergePopupTokenIntoSession(
        s,
        tokenResponse(),
        transaction({ audience: undefined })
      );

      expect(s.accessTokens?.[0].audience).toBe("");
    });

    it("replaces the refresh token only when a new one was issued", () => {
      const withNew = session();
      mergePopupTokenIntoSession(
        withNew,
        tokenResponse({ refresh_token: "new-rt" }),
        transaction()
      );
      expect(withNew.tokenSet.refreshToken).toBe("new-rt");

      const without = session();
      mergePopupTokenIntoSession(without, tokenResponse(), transaction());
      expect(without.tokenSet.refreshToken).toBe("old-rt");
    });

    it("replaces the ID token and merges the claims into the user when issued", () => {
      const s = session();

      mergePopupTokenIntoSession(
        s,
        tokenResponse({ id_token: "new-id" }),
        transaction(),
        { sub: "auth0|1", email: "a@b.c" } as unknown as oauth.IDToken
      );

      expect(s.tokenSet.idToken).toBe("new-id");
      expect(s.user).toEqual({ sub: "auth0|1", name: "Old", email: "a@b.c" });
    });

    it("replaces the ID token but leaves the user alone when no claims were passed", () => {
      const s = session();

      mergePopupTokenIntoSession(
        s,
        tokenResponse({ id_token: "new-id" }),
        transaction()
      );

      expect(s.tokenSet.idToken).toBe("new-id");
      expect(s.user).toEqual({ sub: "auth0|1", name: "Old" });
    });

    it("ignores the claims when the response has no ID token", () => {
      const s = session();

      mergePopupTokenIntoSession(s, tokenResponse(), transaction(), {
        sub: "auth0|1",
        email: "a@b.c"
      } as unknown as oauth.IDToken);

      expect(s.tokenSet.idToken).toBe("old-id");
      expect(s.user).toEqual({ sub: "auth0|1", name: "Old" });
    });
  });

  describe("buildSessionFromCallback", () => {
    const claims = (extra: Record<string, unknown> = {}) =>
      ({ sub: "auth0|1", sid: "sid_9", ...extra }) as unknown as oauth.IDToken;

    it("builds the session from the token response and the transaction", () => {
      const built = buildSessionFromCallback(
        claims(),
        tokenResponse({ id_token: "id", refresh_token: "rt" }),
        transaction()
      );

      expect(built).toEqual({
        user: { sub: "auth0|1", sid: "sid_9" },
        tokenSet: {
          accessToken: "new-at",
          idToken: "id",
          scope: "openid",
          requestedScope: "openid profile offline_access",
          audience: "https://api.example.com",
          refreshToken: "rt",
          expiresAt: NOW + 3600
        },
        internal: { sid: "sid_9", createdAt: NOW }
      });
    });

    it("stamps the session ceiling from a valid session_expiry claim", () => {
      const built = buildSessionFromCallback(
        claims({ session_expiry: NOW + 7200 }),
        tokenResponse(),
        transaction()
      );

      expect(built.internal.sessionExpiresAt).toBe(NOW + 7200);
    });

    it.each([
      ["zero", 0],
      ["negative", -5],
      ["milliseconds", 1_800_000_000_000],
      ["NaN", Number.NaN],
      ["Infinity", Number.POSITIVE_INFINITY],
      ["a string", "1800000000"]
    ])("sets no ceiling when session_expiry is %s", (_label, value) => {
      const built = buildSessionFromCallback(
        claims({ session_expiry: value }),
        tokenResponse(),
        transaction()
      );

      expect("sessionExpiresAt" in built.internal).toBe(false);
    });
  });
});

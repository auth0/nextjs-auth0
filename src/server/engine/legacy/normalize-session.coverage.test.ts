import { describe, expect, it } from "vitest";

import {
  LegacySession,
  normalizeStatefulSession
} from "./normalize-session.js";

describe("normalize-session (coverage)", () => {
  describe("LegacySession", () => {
    it("holds the user claims it is built with, and no tokens", () => {
      const claims = { sub: "auth0|123", sid: "sid_1" };

      const session = new LegacySession(claims);

      expect(session.user).toBe(claims);
      expect(session.idToken).toBeUndefined();
      expect(session.accessToken).toBeUndefined();
      expect(session.refreshToken).toBeUndefined();
    });

    it("converts, as the data of a v3 row, to a v4 session carrying the same user", () => {
      const session = new LegacySession({ sub: "auth0|123", sid: "sid_1" });
      session.accessToken = "at";
      session.accessTokenScope = "openid";
      session.accessTokenExpiresAt = 1700003600;
      session.refreshToken = "rt";
      session.idToken = "it";

      const converted = normalizeStatefulSession({
        header: { iat: 1700000000, uat: 1700000100, exp: 1700086400 },
        data: session
      });

      expect(converted).toEqual({
        user: { sub: "auth0|123", sid: "sid_1" },
        tokenSet: {
          idToken: "it",
          accessToken: "at",
          scope: "openid",
          refreshToken: "rt",
          expiresAt: 1700003600
        },
        internal: { sid: "sid_1", createdAt: 1700000000 }
      });
    });
  });
});

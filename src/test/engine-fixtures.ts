import type { AnonymousStateData, StateData } from "@auth0/auth0-server-js";

import type { SessionData } from "../types/index.js";

const nowSeconds = () => Math.floor(Date.now() / 1000);

/** A session in the engine's shape, created now. */
export function createStateData(overrides: Partial<StateData> = {}): StateData {
  const now = nowSeconds();
  return {
    user: { sub: "auth0|123", sid: "sid_1" },
    idToken: "id-token",
    refreshToken: "refresh-token",
    tokenSets: [
      {
        audience: "https://api.example.com",
        accessToken: "access-token",
        scope: "openid profile",
        expiresAt: now + 3600
      }
    ],
    internal: { sid: "sid_1", createdAt: now },
    ...overrides
  };
}

/** A session in the shape main (v4) wrote to the cookie and to a session store. */
export function createSessionData(
  overrides: Partial<SessionData> = {}
): SessionData {
  const now = nowSeconds();
  return {
    user: { sub: "auth0|123", sid: "sid_1" },
    tokenSet: {
      accessToken: "access-token",
      refreshToken: "refresh-token",
      idToken: "id-token",
      scope: "openid profile",
      expiresAt: now + 3600
    },
    internal: { sid: "sid_1", createdAt: now },
    ...overrides
  };
}

/** The payload a v3 `appSession` cookie held. */
export function createV3Payload(overrides: Record<string, unknown> = {}) {
  return {
    user: { sub: "auth0|123", sid: "sid_1" },
    idToken: "id-token",
    accessToken: "access-token",
    accessTokenScope: "openid profile",
    accessTokenExpiresAt: nowSeconds() + 3600,
    refreshToken: "refresh-token",
    ...overrides
  };
}

export function createAnonymousStateData(
  overrides: Partial<AnonymousStateData> = {}
): AnonymousStateData {
  return {
    sub: "anon@1234",
    sessionToken: "session-token",
    createdAt: nowSeconds(),
    tokenSets: [],
    ...overrides
  };
}

import type { JWTDecryptResult } from "jose";
import { describe, expect, it } from "vitest";

import {
  createSessionData,
  createV3Payload
} from "../../../test/engine-fixtures.js";
import {
  LEGACY_COOKIE_NAME,
  normalizeStatefulSession,
  normalizeStatelessSession,
  type LegacySessionPayload
} from "./normalize-session.js";

describe("LEGACY_COOKIE_NAME", () => {
  it("is v3's `appSession`", () => {
    expect(LEGACY_COOKIE_NAME).toBe("appSession");
  });
});

describe("normalizeStatelessSession", () => {
  const v3Result = (
    payload: Record<string, unknown>,
    header: Record<string, unknown>
  ) =>
    ({
      payload,
      protectedHeader: header
    }) as unknown as JWTDecryptResult<LegacySessionPayload>;

  it("returns the payload unchanged for a v4 cookie (no `iat` in the protected header)", () => {
    const v4 = createSessionData();

    const result = normalizeStatelessSession({
      payload: v4,
      protectedHeader: { alg: "dir", enc: "A256GCM" }
    } as never);

    expect(result).toBe(v4);
  });

  it("converts a v3 cookie, taking `createdAt` from the header's `iat`", () => {
    const payload = createV3Payload();

    const result = normalizeStatelessSession(
      v3Result(payload, {
        alg: "dir",
        enc: "A256GCM",
        iat: 1700,
        uat: 1800,
        exp: 9000
      }) as never
    );

    expect(result).toEqual({
      user: payload.user,
      tokenSet: {
        idToken: payload.idToken,
        accessToken: payload.accessToken,
        scope: payload.accessTokenScope,
        refreshToken: payload.refreshToken,
        expiresAt: payload.accessTokenExpiresAt
      },
      internal: { sid: "sid_1", createdAt: 1700 }
    });
  });

  it("takes the session id from the user's `sid` claim", () => {
    const result = normalizeStatelessSession(
      v3Result(createV3Payload({ user: { sub: "x", sid: "from-claim" } }), {
        iat: 1
      }) as never
    );

    expect(result.internal.sid).toBe("from-claim");
  });

  it("leaves absent v3 fields undefined", () => {
    const result = normalizeStatelessSession(
      v3Result({ user: { sub: "x" } }, { iat: 1 }) as never
    );

    expect(result.tokenSet).toEqual({
      idToken: undefined,
      accessToken: undefined,
      scope: undefined,
      refreshToken: undefined,
      expiresAt: undefined
    });
    expect(result.internal.sid).toBeUndefined();
  });
});

describe("normalizeStatefulSession", () => {
  it("returns a v4 row unchanged", () => {
    const row = createSessionData();

    expect(normalizeStatefulSession(row)).toBe(row);
  });

  it("converts a v3 row `{ header, data }`, taking `createdAt` from `header.iat`", () => {
    const data = createV3Payload();
    const row = {
      header: { iat: 1700, uat: 1800, exp: 9000 },
      data
    } as unknown as LegacySessionPayload;

    expect(normalizeStatefulSession(row)).toEqual({
      user: data.user,
      tokenSet: {
        idToken: data.idToken,
        accessToken: data.accessToken,
        scope: data.accessTokenScope,
        refreshToken: data.refreshToken,
        expiresAt: data.accessTokenExpiresAt
      },
      internal: { sid: "sid_1", createdAt: 1700 }
    });
  });

  it("does not treat a row with a header but no `iat` as v3", () => {
    const row = { ...createSessionData(), header: { uat: 1 } } as never;

    expect(normalizeStatefulSession(row)).toBe(row);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../../../errors/index.js";
import {
  createCookieContext,
  deletedCookies
} from "../../../test/cookie-context.js";
import {
  createSessionData,
  createV3Payload
} from "../../../test/engine-fixtures.js";
import { sign } from "../../../test/sign-cookie.js";
import { generateSecret } from "../../../test/utils.js";
import { encrypt } from "../../utils/encryption.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSecretCheck, type SecretCheck } from "../secret-check.js";
import {
  decryptLegacySessionId,
  deleteLegacyCookies,
  isLegacyJwe,
  readLegacySession,
  readV3SessionId
} from "./legacy-cookies.js";

describe("legacy cookies", () => {
  let secret: string;
  let requireSecret: SecretCheck;
  const inOneHour = () => Math.floor(Date.now() / 1000) + 3600;

  beforeEach(async () => {
    secret = await generateSecret(32);
    requireSecret = createSecretCheck(secret);
    vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("isLegacyJwe", () => {
    it("is true for a JWE without `kid` (v3 and v4 cookies)", async () => {
      const v4 = await encrypt({ a: 1 }, secret, inOneHour());

      expect(isLegacyJwe(v4)).toBe(true);
    });

    it("is false for a JWE with `kid` (the engine's format)", () => {
      const header = Buffer.from(
        JSON.stringify({ alg: "dir", enc: "A256CBC-HS512", kid: "k" })
      ).toString("base64url");

      expect(isLegacyJwe(`${header}....`)).toBe(false);
    });

    it("is false for a value that is not a JWE (a v3 signed id)", () => {
      expect(isLegacyJwe("session-id.signature")).toBe(false);
      expect(isLegacyJwe("")).toBe(false);
    });
  });

  describe("readLegacySession", () => {
    it("returns null when there is no cookie", async () => {
      const { req } = createCookieContext();

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("reads a v4 session from the unchunked `__session` cookie", async () => {
      const v4 = createSessionData();
      const { req } = createCookieContext({
        __session: await encrypt(v4 as never, secret, inOneHour())
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toMatchObject(v4);
    });

    it("joins v4 `__session__N` chunks in order", async () => {
      const v4 = createSessionData({
        user: { sub: "auth0|123", sid: "sid_1", bio: "x".repeat(5000) }
      });
      const value = await encrypt(v4 as never, secret, inOneHour());
      const { req } = createCookieContext({
        __session__1: value.slice(3000),
        __session__0: value.slice(0, 3000)
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toMatchObject(v4);
    });

    it("reads a v3 `appSession` cookie when there is no v4 cookie", async () => {
      const payload = createV3Payload();
      const iat = 1700000000;
      const { req } = createCookieContext({
        appSession: await encrypt(payload, secret, inOneHour(), {
          iat,
          uat: iat,
          exp: inOneHour()
        })
      });

      const session = await readLegacySession(
        req,
        "__session",
        secret,
        requireSecret
      );

      expect(session).toMatchObject({
        user: payload.user,
        tokenSet: { accessToken: payload.accessToken },
        internal: { createdAt: iat }
      });
    });

    it("reads v3 `appSession.N` chunks", async () => {
      const iat = 1700000000;
      const value = await encrypt(
        createV3Payload({ bio: "x".repeat(5000) }),
        secret,
        inOneHour(),
        { iat, uat: iat, exp: inOneHour() }
      );
      const { req } = createCookieContext({
        "appSession.0": value.slice(0, 3000),
        "appSession.1": value.slice(3000)
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toMatchObject({
        internal: { createdAt: iat }
      });
    });

    it("prefers the v4 cookie over a v3 cookie", async () => {
      const v4 = createSessionData({ user: { sub: "v4-user", sid: "s" } });
      const { req } = createCookieContext({
        __session: await encrypt(v4 as never, secret, inOneHour()),
        appSession: await encrypt(createV3Payload(), secret, inOneHour(), {
          iat: 1,
          uat: 1,
          exp: 2
        })
      });

      const session = await readLegacySession(
        req,
        "__session",
        secret,
        requireSecret
      );

      expect(session?.user.sub).toBe("v4-user");
    });

    it("returns null for a cookie encrypted with another secret", async () => {
      const { req } = createCookieContext({
        __session: await encrypt(
          createSessionData() as never,
          await generateSecret(32),
          inOneHour()
        )
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("returns null for an expired cookie", async () => {
      const { req } = createCookieContext({
        __session: await encrypt(
          createSessionData() as never,
          secret,
          Math.floor(Date.now() / 1000) - 3600
        )
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("returns null for an incomplete chunk sequence", async () => {
      const value = await encrypt(
        createSessionData() as never,
        secret,
        inOneHour()
      );
      const { req } = createCookieContext({
        __session__0: value.slice(0, 100),
        __session__2: value.slice(100)
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("adds v4 `__FC_N` connection token sets, and skips one it cannot decrypt", async () => {
      const connection = {
        accessToken: "ct",
        expiresAt: 1,
        connection: "google-oauth2",
        scope: "x"
      };
      const { req } = createCookieContext({
        __session: await encrypt(
          createSessionData() as never,
          secret,
          inOneHour()
        ),
        __FC_0: await encrypt(connection, secret, inOneHour()),
        __FC_1: await encrypt(
          connection,
          await generateSecret(32),
          inOneHour()
        ),
        __FC_other: "ignored"
      });

      const session = await readLegacySession(
        req,
        "__session",
        secret,
        requireSecret
      );

      expect(session?.connectionTokenSets).toHaveLength(1);
      expect(session?.connectionTokenSets?.[0]).toMatchObject(connection);
    });

    it("has no `connectionTokenSets` property when there are none", async () => {
      const { req } = createCookieContext({
        __session: await encrypt(
          createSessionData() as never,
          secret,
          inOneHour()
        )
      });

      expect(
        await readLegacySession(req, "__session", secret, requireSecret)
      ).not.toHaveProperty("connectionTokenSets");
    });
  });

  describe("decryptLegacySessionId", () => {
    it("returns the id from a v4 stateful cookie", async () => {
      const value = await encrypt({ id: "row-1" }, secret, inOneHour());

      expect(await decryptLegacySessionId(value, secret)).toBe("row-1");
    });

    it.each([
      [
        "another secret",
        async () => encrypt({ id: "row-1" }, "x".repeat(32), inOneHour())
      ],
      ["a value that is not a JWE", async () => "garbage"],
      ["an expired cookie", async () => encrypt({ id: "row-1" }, secret, 1)]
    ])("returns null for %s", async (_label, make) => {
      expect(await decryptLegacySessionId(await make(), secret)).toBeNull();
    });
  });

  describe("readV3SessionId", () => {
    it("reads the id from a signed cookie under the session name", async () => {
      const { req } = createCookieContext({
        __session: await sign("__session", "row-1", secret)
      });

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBe("row-1");
    });

    it("reads the id from a signed `appSession` cookie", async () => {
      const { req } = createCookieContext({
        appSession: await sign("appSession", "row-2", secret)
      });

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBe("row-2");
    });

    it("returns null when there is no cookie", async () => {
      const { req } = createCookieContext();

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("returns null when the signature does not verify", async () => {
      const { req } = createCookieContext({
        __session: await sign("__session", "row-1", await generateSecret(32))
      });

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("returns null for a value signed for another cookie name", async () => {
      const { req } = createCookieContext({
        __session: await sign("appSession", "row-1", secret)
      });

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBeNull();
    });

    it("returns null for a compact JWE (a v4 or engine cookie)", async () => {
      const { req } = createCookieContext({
        __session: await encrypt({ id: "row-1" }, secret, inOneHour())
      });

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBeNull();
    });
  });

  describe("blank secret", () => {
    const blank = createSecretCheck("  ");

    it("reads no session and does not throw when there is no cookie", async () => {
      const { req } = createCookieContext();

      expect(await readLegacySession(req, "__session", "  ", blank)).toBeNull();
      expect(await readV3SessionId(req, "__session", "  ", blank)).toBeNull();
    });

    it("throws InvalidConfigurationError once a v4 cookie is present", async () => {
      const { req } = createCookieContext({
        __session: await encrypt(createV3Payload(), secret, inOneHour())
      });

      await expect(
        readLegacySession(req, "__session", "  ", blank)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("throws InvalidConfigurationError once a v3 signed cookie is present", async () => {
      const { req } = createCookieContext({
        __session: await sign("__session", "row-1", secret)
      });

      await expect(
        readV3SessionId(req, "__session", "  ", blank)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("keeps reading with a valid secret", async () => {
      const { req } = createCookieContext({
        __session: await sign("__session", "row-1", secret)
      });

      expect(
        await readV3SessionId(req, "__session", secret, requireSecret)
      ).toBe("row-1");
    });
  });

  describe("deleteLegacyCookies", () => {
    const deleteOptions = { path: "/", httpOnly: true };
    const run = (
      cookies: Record<string, string>,
      options: { sessionName?: string; stateful: boolean }
    ) => {
      const { ctx, res } = createCookieContext(cookies);
      deleteLegacyCookies(
        new NextCookieHandler({
          sessionName: options.sessionName ?? "__session"
        }),
        ctx,
        {
          sessionName: options.sessionName ?? "__session",
          stateful: options.stateful,
          deleteOptions
        }
      );
      return deletedCookies(res).sort();
    };

    it("stateless: deletes `__FC_N`, `appSession` and `appSession.N`", () => {
      expect(
        run(
          {
            __FC_0: "a",
            __FC_12: "b",
            appSession: "c",
            "appSession.0": "d",
            "appSession.1": "e"
          },
          { stateful: false }
        )
      ).toEqual([
        "__FC_0",
        "__FC_12",
        "appSession",
        "appSession.0",
        "appSession.1"
      ]);
    });

    it("stateful: keeps `__FC_N`", () => {
      expect(run({ __FC_0: "a", appSession: "c" }, { stateful: true })).toEqual(
        ["appSession"]
      );
    });

    it("does not delete the session's own cookies", () => {
      expect(
        run(
          { __session: "a", __session__0: "b", __session__1: "c" },
          { stateful: false }
        )
      ).toEqual([]);
    });

    it("does not delete `appSession` when that is the session name", () => {
      expect(
        run(
          { appSession: "a", appSession__0: "b", "appSession.0": "legacy" },
          { sessionName: "appSession", stateful: false }
        )
      ).toEqual(["appSession.0"]);
    });

    it("deletes only names that match exactly", () => {
      expect(
        run(
          {
            __FC_x: "no",
            __FC_: "no",
            __FC_1x: "no",
            "appSession.x": "no",
            appSessionOther: "no"
          },
          { stateful: false }
        )
      ).toEqual([]);
    });

    it("deletes with the attributes it is given", () => {
      const { ctx, res } = createCookieContext({ appSession: "v3" });

      deleteLegacyCookies(
        new NextCookieHandler({ sessionName: "__session" }),
        ctx,
        {
          sessionName: "__session",
          stateful: true,
          deleteOptions: { path: "/app", secure: true }
        }
      );

      expect(res.get("appSession")).toMatchObject({
        path: "/app",
        secure: true,
        maxAge: 0
      });
    });
  });
});

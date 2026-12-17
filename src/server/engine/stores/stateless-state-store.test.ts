import type { StateData } from "@auth0/auth0-server-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../../../errors/index.js";
import {
  createCookieContext,
  deletedCookies,
  requestCookiesFrom,
  writtenCookies
} from "../../../test/cookie-context.js";
import {
  createSessionData,
  createStateData,
  createV3Payload
} from "../../../test/engine-fixtures.js";
import { generateSecret } from "../../../test/utils.js";
import type { SessionData } from "../../../types/index.js";
import { encrypt } from "../../utils/encryption.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSecretCheck } from "../secret-check.js";
import {
  NextStatelessStateStore,
  type NextStatelessStateStoreOptions
} from "./stateless-state-store.js";

const SESSION = "__session";
const deleteOptions = {
  httpOnly: true,
  secure: false,
  sameSite: "lax" as const,
  path: "/"
};

describe("NextStatelessStateStore", () => {
  let secret: string;
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    secret = await generateSecret(32);
    warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.useRealTimers();
    warn.mockRestore();
  });

  function createStore(
    overrides: Partial<NextStatelessStateStoreOptions> = {},
    handlerOptions: { domain?: string; transient?: boolean } = {}
  ) {
    const fromLegacySession = vi.fn(
      (session: SessionData) => ({ legacy: session }) as unknown as StateData
    );
    const store = new NextStatelessStateStore({
      secret,
      requireSecret: createSecretCheck(secret),
      cookieHandler: new NextCookieHandler({
        sessionName: SESSION,
        ...handlerOptions
      }),
      sessionName: SESSION,
      deleteOptions,
      fromLegacySession,
      cookie: { secure: false, sameSite: "lax", path: "/" },
      ...overrides
    });
    return { store, fromLegacySession };
  }

  const inOneHour = () => Math.floor(Date.now() / 1000 + 3600);

  describe("set", () => {
    it("writes the session as `__session__0`, never as the unchunked `__session`", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(Object.keys(writtenCookies(res))).toEqual([`${SESSION}__0`]);
    });

    it("writes the cookie with the configured attributes and the session's max age", async () => {
      const { store } = createStore({
        cookie: { secure: true, sameSite: "strict", path: "/app" },
        inactivityDuration: 600
      });
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(res.get(`${SESSION}__0`)).toMatchObject({
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        path: "/app",
        maxAge: 600
      });
    });

    it("adds the cookie domain to every chunk", async () => {
      const { store } = createStore({}, { domain: "example.com" });
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(res.get(`${SESSION}__0`)?.domain).toBe("example.com");
    });

    it("writes no max age for a transient session cookie", async () => {
      const { store } = createStore({}, { transient: true });
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(res.get(`${SESSION}__0`)?.maxAge).toBeUndefined();
    });

    it("keeps the max age within the time left to the session ceiling", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();
      const now = Math.floor(Date.now() / 1000);

      await store.set(
        SESSION,
        createStateData({ sessionExpiresAt: now + 120 }),
        false,
        ctx
      );

      expect(res.get(`${SESSION}__0`)?.maxAge).toBeLessThanOrEqual(120);
      expect(res.get(`${SESSION}__0`)?.maxAge).toBeGreaterThan(100);
    });

    it("splits a large session into chunks of at most 3,072 characters that join back to the whole", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();
      const big = createStateData({
        user: { sub: "auth0|123", sid: "sid_1", bio: "x".repeat(9000) }
      });

      await store.set(SESSION, big, false, ctx);

      const chunks = writtenCookies(res);
      const names = Object.keys(chunks).sort();
      expect(names.length).toBeGreaterThan(2);
      expect(names).toEqual(names.map((_, i) => `${SESSION}__${i}`));
      for (const name of names.slice(0, -1)) {
        expect(chunks[name]).toHaveLength(3072);
      }
      expect(chunks[names.at(-1)!].length).toBeLessThanOrEqual(3072);

      const read = await createStore().store.get(
        SESSION,
        createCookieContext(chunks).ctx
      );
      expect(read?.user).toMatchObject({ bio: "x".repeat(9000) });
    });

    it("sweeps the unchunked name and the first five chunks it did not write", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(deletedCookies(res).sort()).toEqual(
        [
          SESSION,
          `${SESSION}__1`,
          `${SESSION}__2`,
          `${SESSION}__3`,
          `${SESSION}__4`
        ].sort()
      );
    });

    it("clears a chunk written by another tab that this request's cookies do not show", async () => {
      // The request only showed `__session__0`; a parallel save left `__session__3` in the browser.
      const { store } = createStore();
      const { ctx, res } = createCookieContext({ [`${SESSION}__0`]: "old" });

      await store.set(SESSION, createStateData(), false, ctx);

      expect(deletedCookies(res)).toContain(`${SESSION}__3`);
    });

    it("clears high-index chunks left by a session that was once larger", async () => {
      const { store } = createStore();
      const old: Record<string, string> = {};
      for (let i = 0; i < 8; i++) old[`${SESSION}__${i}`] = "old";
      const { ctx, res } = createCookieContext(old);

      await store.set(SESSION, createStateData(), false, ctx);

      const deleted = deletedCookies(res);
      for (let i = 1; i < 8; i++) {
        expect(deleted).toContain(`${SESSION}__${i}`);
      }
      expect(Object.keys(writtenCookies(res))).toEqual([`${SESSION}__0`]);
    });

    it("does not delete a chunk it wrote in the same response", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext({
        [`${SESSION}__0`]: "old",
        [`${SESSION}__1`]: "old"
      });
      const big = createStateData({
        user: { sub: "auth0|123", sid: "sid_1", bio: "x".repeat(9000) }
      });

      await store.set(SESSION, big, false, ctx);

      const written = Object.keys(writtenCookies(res));
      expect(written.length).toBeGreaterThanOrEqual(3);
      for (const name of written) {
        expect(deletedCookies(res)).not.toContain(name);
      }
    });

    it("lets the same context read what it just wrote", async () => {
      const { store } = createStore();
      const { ctx } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect((await store.get(SESSION, ctx))?.user).toMatchObject({
        sub: "auth0|123"
      });
    });

    describe("old-format cookies", () => {
      it("deletes v3 `appSession` and `appSession.N` and v4 `__FC_N` cookies present in the request", async () => {
        const { store } = createStore();
        const { ctx, res } = createCookieContext({
          appSession: "v3",
          "appSession.0": "v3a",
          "appSession.1": "v3b",
          __FC_0: "fc",
          __FC_1: "fc"
        });

        await store.set(SESSION, createStateData(), false, ctx);

        expect(deletedCookies(res)).toEqual(
          expect.arrayContaining([
            "appSession",
            "appSession.0",
            "appSession.1",
            "__FC_0",
            "__FC_1"
          ])
        );
      });

      it("does not touch unrelated cookies", async () => {
        const { store } = createStore();
        const { ctx, res } = createCookieContext({
          theme: "dark",
          __txn_abc: "x"
        });

        await store.set(SESSION, createStateData(), false, ctx);

        expect(deletedCookies(res)).not.toContain("theme");
        expect(deletedCookies(res)).not.toContain("__txn_abc");
      });
    });

    describe("size warning", () => {
      it("warns once per process when the encrypted session is 4,096 bytes or more", async () => {
        vi.resetModules();
        const { NextStatelessStateStore: Fresh } =
          await import("./stateless-state-store.js");
        const store = new Fresh({
          secret,
          requireSecret: createSecretCheck(secret),
          cookieHandler: new NextCookieHandler({ sessionName: SESSION }),
          sessionName: SESSION,
          deleteOptions,
          fromLegacySession: vi.fn()
        });
        const big = createStateData({
          user: { sub: "auth0|123", sid: "sid_1", bio: "x".repeat(6000) }
        });

        await store.set(SESSION, big, false, createCookieContext().ctx);
        await store.set(SESSION, big, false, createCookieContext().ctx);

        expect(warn).toHaveBeenCalledTimes(1);
        expect(warn.mock.calls[0][0]).toContain("431");
        expect(warn.mock.calls[0][0]).toContain(`The ${SESSION} cookie size`);
      });

      it("does not warn for a small session", async () => {
        vi.resetModules();
        const { NextStatelessStateStore: Fresh } =
          await import("./stateless-state-store.js");
        const store = new Fresh({
          secret,
          requireSecret: createSecretCheck(secret),
          cookieHandler: new NextCookieHandler({ sessionName: SESSION }),
          sessionName: SESSION,
          deleteOptions,
          fromLegacySession: vi.fn()
        });

        await store.set(
          SESSION,
          createStateData(),
          false,
          createCookieContext().ctx
        );

        expect(warn).not.toHaveBeenCalled();
      });
    });
  });

  describe("get", () => {
    it("returns the session from the cookies a save wrote", async () => {
      const { store } = createStore();
      const first = createCookieContext();
      const session = createStateData();
      await store.set(SESSION, session, false, first.ctx);

      const read = await store.get(
        SESSION,
        createCookieContext(writtenCookies(first.res)).ctx
      );

      // The decrypted payload also carries jose's `exp` claim.
      expect(read).toMatchObject(session);
    });

    it("returns undefined when there is no session cookie", async () => {
      const { store } = createStore();

      expect(
        await store.get(SESSION, createCookieContext().ctx)
      ).toBeUndefined();
    });

    it("returns undefined without a context", async () => {
      const { store } = createStore();

      expect(await store.get(SESSION)).toBeUndefined();
    });

    it("returns undefined for a cookie encrypted with another secret", async () => {
      const writer = createStore({ secret: await generateSecret(32) }).store;
      const first = createCookieContext();
      await writer.set(SESSION, createStateData(), false, first.ctx);

      const read = await createStore().store.get(
        SESSION,
        createCookieContext(writtenCookies(first.res)).ctx
      );

      expect(read).toBeUndefined();
    });

    it("returns undefined when the cookie has expired (a transient cookie is still sent)", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const { store } = createStore();
      const first = createCookieContext();
      await store.set(SESSION, createStateData(), false, first.ctx);

      vi.setSystemTime(Date.now() + 1000 * 60 * 60 * 24 * 2);

      expect(
        await store.get(
          SESSION,
          createCookieContext(writtenCookies(first.res)).ctx
        )
      ).toBeUndefined();
    });

    it("returns undefined for a cookie whose value is not a JWE at all", async () => {
      const { store } = createStore();

      expect(
        await store.get(
          SESSION,
          createCookieContext({ [`${SESSION}__0`]: "garbage" }).ctx
        )
      ).toBeUndefined();
    });

    describe("falling back to old-format cookies", () => {
      it("reads a v4 session stored unchunked in `__session` and converts it", async () => {
        const { store, fromLegacySession } = createStore();
        const v4 = createSessionData();
        const value = await encrypt(v4 as never, secret, inOneHour());

        const result = await store.get(
          SESSION,
          createCookieContext({ [SESSION]: value }).ctx
        );

        expect(fromLegacySession).toHaveBeenCalledWith(
          expect.objectContaining(v4)
        );
        expect(result).toEqual({ legacy: expect.objectContaining(v4) });
      });

      it("reads a v4 session whose chunks are `__session__N` (the engine's own chunk names)", async () => {
        const { store, fromLegacySession } = createStore();
        const v4 = createSessionData({
          user: { sub: "auth0|123", sid: "sid_1", bio: "x".repeat(5000) }
        });
        const value = await encrypt(v4 as never, secret, inOneHour());
        const cookies = {
          [`${SESSION}__0`]: value.slice(0, 3500),
          [`${SESSION}__1`]: value.slice(3500)
        };

        await store.get(SESSION, createCookieContext(cookies).ctx);

        expect(fromLegacySession).toHaveBeenCalledWith(
          expect.objectContaining(v4)
        );
      });

      it("reads a v3 `appSession` cookie and converts it using the cookie's iat", async () => {
        const { store, fromLegacySession } = createStore();
        const payload = createV3Payload();
        const iat = Math.floor(Date.now() / 1000) - 100;
        const value = await encrypt(payload, secret, inOneHour(), {
          iat,
          uat: iat,
          exp: inOneHour()
        });

        await store.get(
          SESSION,
          createCookieContext({ appSession: value }).ctx
        );

        expect(fromLegacySession).toHaveBeenCalledWith(
          expect.objectContaining({
            user: payload.user,
            tokenSet: expect.objectContaining({
              accessToken: payload.accessToken,
              refreshToken: payload.refreshToken,
              idToken: payload.idToken,
              scope: payload.accessTokenScope
            }),
            internal: { sid: "sid_1", createdAt: iat }
          })
        );
      });

      it("reads a v3 `appSession.N` chunked cookie", async () => {
        const { store, fromLegacySession } = createStore();
        const iat = Math.floor(Date.now() / 1000) - 100;
        const value = await encrypt(
          createV3Payload({ bio: "x".repeat(5000) }),
          secret,
          inOneHour(),
          { iat, uat: iat, exp: inOneHour() }
        );

        await store.get(
          SESSION,
          createCookieContext({
            "appSession.0": value.slice(0, 3500),
            "appSession.1": value.slice(3500)
          }).ctx
        );

        expect(fromLegacySession).toHaveBeenCalledTimes(1);
      });

      it("adds v4 `__FC_N` connection token sets to the session it converts", async () => {
        const { store, fromLegacySession } = createStore();
        const v4 = createSessionData();
        const connectionToken = {
          accessToken: "ct",
          expiresAt: 1,
          connection: "google-oauth2",
          scope: "x"
        };
        const cookies = {
          [SESSION]: await encrypt(v4 as never, secret, inOneHour()),
          __FC_0: await encrypt(connectionToken, secret, inOneHour())
        };

        await store.get(SESSION, createCookieContext(cookies).ctx);

        expect(fromLegacySession).toHaveBeenCalledWith(
          expect.objectContaining({
            ...v4,
            connectionTokenSets: [expect.objectContaining(connectionToken)]
          })
        );
      });

      it("returns undefined when the old cookie is encrypted with another secret", async () => {
        const { store, fromLegacySession } = createStore();
        const value = await encrypt(
          createSessionData() as never,
          await generateSecret(32),
          inOneHour()
        );

        const result = await store.get(
          SESSION,
          createCookieContext({ [SESSION]: value }).ctx
        );

        expect(result).toBeUndefined();
        expect(fromLegacySession).not.toHaveBeenCalled();
      });

      it("prefers a session in the engine format over old cookies", async () => {
        const { store, fromLegacySession } = createStore();
        const first = createCookieContext();
        await store.set(SESSION, createStateData(), false, first.ctx);
        const cookies = {
          ...writtenCookies(first.res),
          appSession: await encrypt(
            createSessionData() as never,
            secret,
            inOneHour()
          )
        };

        const result = await store.get(
          SESSION,
          createCookieContext(cookies).ctx
        );

        expect(result?.user).toMatchObject({ sub: "auth0|123" });
        expect(fromLegacySession).not.toHaveBeenCalled();
      });
    });
  });

  describe("delete", () => {
    it("deletes the first five chunks and the unchunked name even when the request has none", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();

      await store.delete(SESSION, ctx);

      expect(deletedCookies(res).sort()).toEqual(
        [
          SESSION,
          `${SESSION}__0`,
          `${SESSION}__1`,
          `${SESSION}__2`,
          `${SESSION}__3`,
          `${SESSION}__4`
        ].sort()
      );
    });

    it("deletes every chunk of a session larger than five chunks", async () => {
      const { store } = createStore();
      const cookies: Record<string, string> = {};
      for (let i = 0; i < 7; i++) cookies[`${SESSION}__${i}`] = "x";
      const { ctx, res } = createCookieContext(cookies);

      await store.delete(SESSION, ctx);

      const deleted = deletedCookies(res);
      for (let i = 0; i < 7; i++) {
        expect(deleted).toContain(`${SESSION}__${i}`);
      }
    });

    it("deletes with the configured attributes and the cookie domain", async () => {
      const { store } = createStore({}, { domain: "example.com" });
      const { ctx, res } = createCookieContext({ [`${SESSION}__0`]: "x" });

      await store.delete(SESSION, ctx);

      expect(res.get(`${SESSION}__0`)).toMatchObject({
        maxAge: 0,
        domain: "example.com",
        path: "/",
        httpOnly: true,
        sameSite: "lax"
      });
    });

    it("also deletes old-format cookies present in the request", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext({
        appSession: "v3",
        "appSession.0": "v3a",
        __FC_0: "fc"
      });

      await store.delete(SESSION, ctx);

      expect(deletedCookies(res)).toEqual(
        expect.arrayContaining(["appSession", "appSession.0", "__FC_0"])
      );
    });

    it("leaves the session unreadable afterwards", async () => {
      const { store } = createStore();
      const { ctx } = createCookieContext();
      await store.set(SESSION, createStateData(), false, ctx);

      await store.delete(SESSION, ctx);

      expect(await store.get(SESSION, ctx)).toBeUndefined();
    });

    it("does nothing to cookies without a response cookie store (read-only call)", async () => {
      const { store } = createStore();
      const req = requestCookiesFrom({ [`${SESSION}__0`]: "x" });

      await expect(
        store.delete(SESSION, { reqCookies: req })
      ).resolves.toBeUndefined();
      expect(req.get(`${SESSION}__0`)?.value).toBe("x");
    });
  });

  describe("deleteByLogoutToken", () => {
    it("is not available with a stateless session", () => {
      const { store } = createStore();

      expect(() => store.deleteByLogoutToken()).toThrow(/stateful/i);
    });
  });
  describe("blank secret", () => {
    const blank = { secret: "  ", requireSecret: createSecretCheck("  ") };

    it("reads no session and does not throw when there is no cookie", async () => {
      const { store } = createStore(blank);

      expect(
        await store.get(SESSION, createCookieContext().ctx)
      ).toBeUndefined();
    });

    it("throws InvalidConfigurationError when it saves a session", async () => {
      const { store } = createStore(blank);

      await expect(
        store.set(SESSION, createStateData(), false, createCookieContext().ctx)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("throws InvalidConfigurationError when it reads an existing cookie", async () => {
      const { ctx, res } = createCookieContext();
      await createStore().store.set(SESSION, createStateData(), false, ctx);
      const { store } = createStore(blank);

      await expect(
        store.get(SESSION, createCookieContext(writtenCookies(res)).ctx)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("throws InvalidConfigurationError when it reads a cookie encrypted with the blank secret", async () => {
      // A store with no check writes it, as the engine alone would: the engine derives a key from
      // an empty or blank secret without complaint.
      const writer = createStore({ ...blank, requireSecret: () => {} }).store;
      const { ctx, res } = createCookieContext();
      await writer.set(SESSION, createStateData(), false, ctx);
      const { store } = createStore(blank);

      await expect(
        store.get(SESSION, createCookieContext(writtenCookies(res)).ctx)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("still round-trips with a valid secret", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();
      await store.set(SESSION, createStateData(), false, ctx);

      expect(
        await store.get(SESSION, createCookieContext(writtenCookies(res)).ctx)
      ).toBeDefined();
    });
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../../../errors/index.js";
import {
  createCookieContext,
  deletedCookies,
  writtenCookies
} from "../../../test/cookie-context.js";
import { createAnonymousStateData } from "../../../test/engine-fixtures.js";
import { generateSecret } from "../../../test/utils.js";
import { encrypt } from "../../utils/encryption.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSecretCheck } from "../secret-check.js";
import {
  NextAnonymousStore,
  type NextAnonymousStoreOptions
} from "./anonymous-store.js";

const NAME = "auth0_anon";
const deleteOptions = {
  httpOnly: true,
  secure: false,
  sameSite: "lax" as const,
  path: "/"
};

describe("NextAnonymousStore", () => {
  let secret: string;

  beforeEach(async () => {
    secret = await generateSecret(32);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function createStore(
    overrides: Partial<NextAnonymousStoreOptions> = {},
    handlerOptions: { domain?: string } = {}
  ) {
    return new NextAnonymousStore({
      secret,
      requireSecret: createSecretCheck(secret),
      cookieHandler: new NextCookieHandler({
        sessionName: NAME,
        ...handlerOptions
      }),
      name: NAME,
      deleteOptions,
      cookie: { secure: false, sameSite: "lax", path: "/" },
      ...overrides
    });
  }

  describe("set", () => {
    it("writes the anonymous session as `auth0_anon__0`", async () => {
      const { ctx, res } = createCookieContext();

      await createStore().set(NAME, createAnonymousStateData(), false, ctx);

      expect(Object.keys(writtenCookies(res))).toEqual([`${NAME}__0`]);
    });

    it("writes an HttpOnly cookie with the configured attributes", async () => {
      const store = createStore({
        cookie: { secure: true, sameSite: "strict", path: "/app" }
      });
      const { ctx, res } = createCookieContext();

      await store.set(NAME, createAnonymousStateData(), false, ctx);

      expect(res.get(`${NAME}__0`)).toMatchObject({
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        path: "/app"
      });
    });

    it("anchors the max age to the session's creation, so renewing never extends it", async () => {
      const store = createStore({ sessionTokenLifetime: 1000 });
      const now = Math.floor(Date.now() / 1000);
      const { ctx, res } = createCookieContext();

      await store.set(
        NAME,
        createAnonymousStateData({ createdAt: now - 400 }),
        false,
        ctx
      );

      const maxAge = res.get(`${NAME}__0`)!.maxAge!;
      expect(maxAge).toBeLessThanOrEqual(600);
      expect(maxAge).toBeGreaterThan(590);
    });

    it("adds the cookie domain", async () => {
      const store = createStore({}, { domain: "example.com" });
      const { ctx, res } = createCookieContext();

      await store.set(NAME, createAnonymousStateData(), false, ctx);

      expect(res.get(`${NAME}__0`)?.domain).toBe("example.com");
    });

    it("sweeps the unchunked name and the first five chunks it did not write", async () => {
      const { ctx, res } = createCookieContext();

      await createStore().set(NAME, createAnonymousStateData(), false, ctx);

      expect(deletedCookies(res).sort()).toEqual(
        [NAME, `${NAME}__1`, `${NAME}__2`, `${NAME}__3`, `${NAME}__4`].sort()
      );
    });

    it("clears stale chunks above the first five that the request shows", async () => {
      const old: Record<string, string> = {};
      for (let i = 0; i < 7; i++) old[`${NAME}__${i}`] = "old";
      const { ctx, res } = createCookieContext(old);

      await createStore().set(NAME, createAnonymousStateData(), false, ctx);

      expect(deletedCookies(res)).toContain(`${NAME}__6`);
    });

    it("deletes instead of writing when the session is already past its lifetime", async () => {
      const store = createStore({ sessionTokenLifetime: 100 });
      const now = Math.floor(Date.now() / 1000);
      const { ctx, res } = createCookieContext({ [`${NAME}__0`]: "old" });

      await store.set(
        NAME,
        createAnonymousStateData({ createdAt: now - 500 }),
        false,
        ctx
      );

      expect(writtenCookies(res)).toEqual({});
      expect(deletedCookies(res)).toContain(`${NAME}__0`);
    });
  });

  describe("get", () => {
    it("returns what a save wrote", async () => {
      const store = createStore();
      const data = createAnonymousStateData({
        metadata: { campaign: "spring" },
        tokenSets: [
          {
            audience: "https://api.example.com",
            accessToken: "at",
            scope: "read",
            expiresAt: Math.floor(Date.now() / 1000) + 60
          }
        ]
      });
      const first = createCookieContext();
      await store.set(NAME, data, false, first.ctx);

      const read = await store.get(
        NAME,
        createCookieContext(writtenCookies(first.res)).ctx
      );

      expect(read).toMatchObject(data);
    });

    it("returns undefined when there is no cookie", async () => {
      expect(
        await createStore().get(NAME, createCookieContext().ctx)
      ).toBeUndefined();
    });

    it("returns undefined for a cookie encrypted with another secret", async () => {
      const writer = createStore({ secret: await generateSecret(32) });
      const first = createCookieContext();
      await writer.set(NAME, createAnonymousStateData(), false, first.ctx);

      expect(
        await createStore().get(
          NAME,
          createCookieContext(writtenCookies(first.res)).ctx
        )
      ).toBeUndefined();
    });

    it("treats an old (main) anonymous cookie, a JWE without `kid`, as no session instead of throwing", async () => {
      const old = await encrypt(
        { sub: "anon@1", sessionToken: "t" },
        secret,
        Math.floor(Date.now() / 1000) + 3600
      );

      const read = await createStore().get(
        NAME,
        createCookieContext({ [`${NAME}__0`]: old }).ctx
      );

      expect(read).toBeUndefined();
    });

    it("leaves main's anonymous cookies in place on a plain read", async () => {
      const old = await encrypt(
        { sub: "anon@1" },
        secret,
        Math.floor(Date.now() / 1000) + 3600
      );
      const { ctx, res } = createCookieContext({ [`${NAME}__0`]: old });

      await createStore().get(NAME, ctx);

      expect(res.getAll()).toEqual([]);
    });
  });

  describe("delete", () => {
    it("deletes the first five chunks and the unchunked name", async () => {
      const { ctx, res } = createCookieContext();

      await createStore().delete(NAME, ctx);

      expect(deletedCookies(res).sort()).toEqual(
        [
          NAME,
          `${NAME}__0`,
          `${NAME}__1`,
          `${NAME}__2`,
          `${NAME}__3`,
          `${NAME}__4`
        ].sort()
      );
    });

    it("deletes with the domain and attributes of the cookie", async () => {
      const store = createStore({}, { domain: "example.com" });
      const { ctx, res } = createCookieContext({ [`${NAME}__0`]: "x" });

      await store.delete(NAME, ctx);

      expect(res.get(`${NAME}__0`)).toMatchObject({
        maxAge: 0,
        domain: "example.com",
        httpOnly: true,
        path: "/"
      });
    });

    it("leaves the session unreadable afterwards", async () => {
      const store = createStore();
      const { ctx } = createCookieContext();
      await store.set(NAME, createAnonymousStateData(), false, ctx);

      await store.delete(NAME, ctx);

      expect(await store.get(NAME, ctx)).toBeUndefined();
    });
  });
  describe("blank secret", () => {
    const blank = { secret: "  ", requireSecret: createSecretCheck("  ") };

    it("reads no session and does not throw when there is no cookie", async () => {
      expect(
        await createStore(blank).get(NAME, createCookieContext().ctx)
      ).toBeUndefined();
    });

    it("throws InvalidConfigurationError when it saves a session", async () => {
      await expect(
        createStore(blank).set(
          NAME,
          createAnonymousStateData(),
          false,
          createCookieContext().ctx
        )
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("throws InvalidConfigurationError when it reads an existing cookie", async () => {
      const { ctx, res } = createCookieContext();
      await createStore().set(NAME, createAnonymousStateData(), false, ctx);

      await expect(
        createStore(blank).get(
          NAME,
          createCookieContext(writtenCookies(res)).ctx
        )
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("still round-trips with a valid secret", async () => {
      const store = createStore();
      const { ctx, res } = createCookieContext();
      await store.set(NAME, createAnonymousStateData(), false, ctx);

      expect(
        await store.get(NAME, createCookieContext(writtenCookies(res)).ctx)
      ).toBeDefined();
    });
  });
});

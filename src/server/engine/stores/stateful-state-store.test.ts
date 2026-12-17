import { beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../../../errors/index.js";
import {
  createCookieContext,
  deletedCookies,
  writtenCookies
} from "../../../test/cookie-context.js";
import {
  createSessionData,
  createStateData,
  createV3Payload
} from "../../../test/engine-fixtures.js";
import { sign } from "../../../test/sign-cookie.js";
import { generateSecret } from "../../../test/utils.js";
import type { SessionData, SessionDataStore } from "../../../types/index.js";
import { encrypt } from "../../utils/encryption.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSessionMapper } from "../adapters/session-mapper.js";
import { createSecretCheck } from "../secret-check.js";
import {
  NextStatefulStateStore,
  type NextStatefulStateStoreOptions
} from "./stateful-state-store.js";

const SESSION = "__session";
const deleteOptions = {
  httpOnly: true,
  secure: false,
  sameSite: "lax" as const,
  path: "/"
};

class MemoryStore implements SessionDataStore {
  rows = new Map<string, SessionData>();
  get = vi.fn(async (id: string) => this.rows.get(id) ?? null);
  set = vi.fn(async (id: string, session: SessionData) => {
    this.rows.set(id, session);
  });
  delete = vi.fn(async (id: string) => {
    this.rows.delete(id);
  });
}

class MemoryStoreWithUpdate extends MemoryStore {
  update = vi.fn(async (id: string, session: SessionData) => {
    if (!this.rows.has(id)) return false;
    this.rows.set(id, session);
    return true;
  });
  deleteByLogoutToken = vi.fn<
    NonNullable<SessionDataStore["deleteByLogoutToken"]>
  >(async () => {});
}

describe("NextStatefulStateStore", () => {
  let secret: string;
  const inOneHour = () => Math.floor(Date.now() / 1000) + 3600;

  beforeEach(async () => {
    secret = await generateSecret(32);
  });

  function createStore(
    sessionStore: SessionDataStore = new MemoryStore(),
    overrides: Partial<NextStatefulStateStoreOptions> = {},
    handlerOptions: { domain?: string; transient?: boolean } = {}
  ) {
    const mapper = createSessionMapper({});
    const store = new NextStatefulStateStore({
      secret,
      requireSecret: createSecretCheck(secret),
      cookieHandler: new NextCookieHandler({
        sessionName: SESSION,
        ...handlerOptions
      }),
      sessionName: SESSION,
      deleteOptions,
      store: sessionStore,
      toStateData: mapper.toStateData,
      toSessionData: mapper.toSessionData,
      cookie: { secure: false, sameSite: "lax", path: "/" },
      ...overrides
    });
    return { store, sessionStore };
  }

  /** Saves a session and returns the id cookie the browser would hold, and the row id. */
  async function login(
    store: NextStatefulStateStore,
    sessionStore: MemoryStore
  ) {
    const { ctx, res } = createCookieContext();
    await store.set(SESSION, createStateData(), false, ctx);
    const [id] = [...sessionStore.rows.keys()];
    return { cookies: writtenCookies(res), id };
  }

  describe("set", () => {
    it("stores the session as a row in the consumer's store, in today's shape", async () => {
      const { store, sessionStore } = createStore();
      const { ctx } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(sessionStore.set).toHaveBeenCalledTimes(1);
      const [id, row] = vi.mocked(sessionStore.set).mock.calls[0];
      expect(id).toMatch(/^[0-9a-f]{32}$/);
      expect(row).toMatchObject({
        user: { sub: "auth0|123" },
        tokenSet: {
          accessToken: "access-token",
          refreshToken: "refresh-token"
        },
        internal: { sid: "sid_1" }
      });
    });

    it("writes one cookie named after the session, holding only the encrypted row id", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      const cookies = writtenCookies(res);
      expect(Object.keys(cookies)).toEqual([SESSION]);
      expect(cookies[SESSION].split(".")).toHaveLength(5);
    });

    it("writes the cookie with the configured attributes and domain", async () => {
      const { store } = createStore(
        new MemoryStore(),
        { cookie: { secure: true, sameSite: "strict", path: "/app" } },
        { domain: "example.com" }
      );
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(res.get(SESSION)).toMatchObject({
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        path: "/app",
        domain: "example.com"
      });
    });

    it("writes no max age for a transient session", async () => {
      const { store } = createStore(new MemoryStore(), {}, { transient: true });
      const { ctx, res } = createCookieContext();

      await store.set(SESSION, createStateData(), false, ctx);

      expect(res.get(SESSION)?.maxAge).toBeUndefined();
    });

    it("keeps the same row for a session that already has a cookie", async () => {
      const { store, sessionStore } = createStore();
      const first = await login(store, sessionStore as MemoryStore);

      const { ctx } = createCookieContext(first.cookies);
      await store.set(
        SESSION,
        createStateData({ refreshToken: "new" }),
        false,
        ctx
      );

      expect([...(sessionStore as MemoryStore).rows.keys()]).toEqual([
        first.id
      ]);
      expect(
        (sessionStore as MemoryStore).rows.get(first.id)?.tokenSet.refreshToken
      ).toBe("new");
    });

    it("moves a new login to a new row and deletes the old one (no session fixation)", async () => {
      const { store, sessionStore } = createStore();
      const first = await login(store, sessionStore as MemoryStore);

      const { ctx } = createCookieContext(first.cookies);
      await store.set(SESSION, createStateData(), true, ctx);

      const ids = [...(sessionStore as MemoryStore).rows.keys()];
      expect(ids).toHaveLength(1);
      expect(ids[0]).not.toBe(first.id);
      expect(sessionStore.delete).toHaveBeenCalledWith(first.id);
    });

    it("uses the store's atomic `update` when it has one", async () => {
      const sessionStore = new MemoryStoreWithUpdate();
      const { store } = createStore(sessionStore);
      const first = await login(store, sessionStore);

      const { ctx } = createCookieContext(first.cookies);
      await store.set(
        SESSION,
        createStateData({ refreshToken: "new" }),
        false,
        ctx
      );

      expect(sessionStore.update).toHaveBeenCalledWith(
        first.id,
        expect.objectContaining({
          tokenSet: expect.objectContaining({ refreshToken: "new" })
        })
      );
    });

    it("does not bring back a row a logout deleted in the meantime (with `update`)", async () => {
      const sessionStore = new MemoryStoreWithUpdate();
      const { store } = createStore(sessionStore);
      const first = await login(store, sessionStore);
      sessionStore.rows.delete(first.id);

      const { ctx, res } = createCookieContext(first.cookies);
      await store.set(SESSION, createStateData(), false, ctx);

      expect(sessionStore.rows.size).toBe(0);
      expect(writtenCookies(res)).toEqual({});
    });

    it("does not bring back a row a logout deleted in the meantime (without `update`)", async () => {
      const sessionStore = new MemoryStore();
      const { store } = createStore(sessionStore);
      const first = await login(store, sessionStore);
      sessionStore.rows.delete(first.id);

      const { ctx } = createCookieContext(first.cookies);
      await store.set(SESSION, createStateData(), false, ctx);

      expect(sessionStore.rows.size).toBe(0);
    });

    it("only exposes `update` to the engine when the consumer's store has one", async () => {
      const plain = new MemoryStore();
      const { store } = createStore(plain);
      const first = await login(store, plain);

      await store.set(
        SESSION,
        createStateData(),
        false,
        createCookieContext(first.cookies).ctx
      );

      expect(plain.get).toHaveBeenCalledWith(first.id);
      expect(plain.set).toHaveBeenCalledTimes(2);
    });

    it("deletes old-format cookies present in the request, but not `__FC_N`", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext({
        appSession: "v3",
        "appSession.0": "v3a",
        __FC_0: "keep"
      });

      await store.set(SESSION, createStateData(), false, ctx);

      expect(deletedCookies(res)).toEqual(
        expect.arrayContaining(["appSession", "appSession.0"])
      );
      expect(deletedCookies(res)).not.toContain("__FC_0");
    });
  });

  describe("get", () => {
    it("returns the row of the id in the cookie, converted to the engine's shape", async () => {
      const { store, sessionStore } = createStore();
      const first = await login(store, sessionStore as MemoryStore);

      const state = await store.get(
        SESSION,
        createCookieContext(first.cookies).ctx
      );

      expect(state).toMatchObject({
        user: { sub: "auth0|123" },
        refreshToken: "refresh-token",
        tokenSets: [expect.objectContaining({ accessToken: "access-token" })]
      });
    });

    it("returns undefined and writes nothing without a cookie", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();

      expect(await store.get(SESSION, ctx)).toBeUndefined();
      expect(res.getAll()).toEqual([]);
    });

    it("returns undefined and deletes the cookie when its row is gone", async () => {
      const { store, sessionStore } = createStore();
      const first = await login(store, sessionStore as MemoryStore);
      (sessionStore as MemoryStore).rows.clear();
      const { ctx, res } = createCookieContext(first.cookies);

      expect(await store.get(SESSION, ctx)).toBeUndefined();
      expect(deletedCookies(res)).toContain(SESSION);
    });

    it("returns undefined for a cookie encrypted with another secret", async () => {
      const writer = createStore(new MemoryStore(), {
        secret: await generateSecret(32)
      });
      const first = await login(
        writer.store,
        writer.sessionStore as MemoryStore
      );
      const { store } = createStore(writer.sessionStore);

      expect(
        await store.get(SESSION, createCookieContext(first.cookies).ctx)
      ).toBeUndefined();
    });

    it("converts a v3 row `{ header, data }` kept in the consumer's store", async () => {
      const sessionStore = new MemoryStore();
      sessionStore.rows.set("v3-row", {
        header: { iat: 1700, uat: 1800, exp: 9000 },
        data: createV3Payload()
      } as unknown as SessionData);
      const { store } = createStore(sessionStore);
      const cookie = await encrypt({ id: "v3-row" }, secret, inOneHour());

      // A v4 id cookie: a JWE without `kid`.
      const state = await store.get(
        SESSION,
        createCookieContext({ [SESSION]: cookie }).ctx
      );

      expect(state).toMatchObject({
        user: { sub: "auth0|123" },
        internal: { createdAt: 1700 }
      });
    });

    describe("old cookies", () => {
      it("reads a v4 id cookie (a JWE without `kid`) in place, keeping the row id", async () => {
        const sessionStore = new MemoryStore();
        sessionStore.rows.set("row-v4", createSessionData());
        const { store } = createStore(sessionStore);
        const cookie = await encrypt({ id: "row-v4" }, secret, inOneHour());

        const state = await store.get(
          SESSION,
          createCookieContext({ [SESSION]: cookie }).ctx
        );

        expect(state?.user).toMatchObject({ sub: "auth0|123" });
        expect(sessionStore.get).toHaveBeenCalledWith("row-v4");
      });

      it("returns undefined for an expired v4 id cookie", async () => {
        const sessionStore = new MemoryStore();
        sessionStore.rows.set("row-v4", createSessionData());
        const { store } = createStore(sessionStore);
        const cookie = await encrypt({ id: "row-v4" }, secret, 1);

        expect(
          await store.get(
            SESSION,
            createCookieContext({ [SESSION]: cookie }).ctx
          )
        ).toBeUndefined();
      });

      it("reads a v3 signed id cookie when the engine finds no session", async () => {
        const sessionStore = new MemoryStore();
        sessionStore.rows.set("row-v3", createSessionData());
        const { store } = createStore(sessionStore);
        const cookie = await sign("appSession", "row-v3", secret);

        const state = await store.get(
          SESSION,
          createCookieContext({ appSession: cookie }).ctx
        );

        expect(state?.user).toMatchObject({ sub: "auth0|123" });
      });

      it("returns undefined when the v3 cookie's signature is wrong", async () => {
        const sessionStore = new MemoryStore();
        sessionStore.rows.set("row-v3", createSessionData());
        const { store } = createStore(sessionStore);
        const cookie = await sign(
          "appSession",
          "row-v3",
          await generateSecret(32)
        );

        expect(
          await store.get(
            SESSION,
            createCookieContext({ appSession: cookie }).ctx
          )
        ).toBeUndefined();
      });

      it("deletes the v3 row and old cookies at the next save, and moves the session to a new id cookie", async () => {
        const sessionStore = new MemoryStore();
        sessionStore.rows.set("row-v3", createSessionData());
        const { store } = createStore(sessionStore);
        const cookie = await sign("appSession", "row-v3", secret);
        const { ctx, res } = createCookieContext({ appSession: cookie });

        await store.set(SESSION, createStateData(), false, ctx);

        expect(sessionStore.delete).toHaveBeenCalledWith("row-v3");
        expect(deletedCookies(res)).toContain("appSession");
        expect(Object.keys(writtenCookies(res))).toEqual([SESSION]);
      });
    });
  });

  describe("set where the id cookie cannot reach the browser", () => {
    async function withV3Row(sessionStore: MemoryStore) {
      sessionStore.rows.set("row-v3", createSessionData());
      return sign("appSession", "row-v3", secret);
    }

    it("updates the v3 row in place on a read-only call, instead of creating a stray row", async () => {
      const sessionStore = new MemoryStore();
      const { store } = createStore(sessionStore);
      const cookie = await withV3Row(sessionStore);

      await store.set(
        SESSION,
        createStateData({ refreshToken: "rotated" }),
        false,
        {
          reqCookies: createCookieContext({ appSession: cookie }).req
        }
      );

      expect([...sessionStore.rows.keys()]).toEqual(["row-v3"]);
      expect(sessionStore.rows.get("row-v3")?.tokenSet.refreshToken).toBe(
        "rotated"
      );
      expect(sessionStore.delete).not.toHaveBeenCalled();
    });

    it("does the same where a write error is ignored (a Server Component)", async () => {
      const sessionStore = new MemoryStore();
      const { store } = createStore(sessionStore);
      const cookie = await withV3Row(sessionStore);
      const { ctx } = createCookieContext({ appSession: cookie });

      await store.set(
        SESSION,
        createStateData({ refreshToken: "rotated" }),
        false,
        {
          ...ctx,
          ignoreWriteErrors: true
        }
      );

      expect([...sessionStore.rows.keys()]).toEqual(["row-v3"]);
    });

    it("uses `update` when the store has one, and never recreates a deleted row", async () => {
      const sessionStore = new MemoryStoreWithUpdate();
      const { store } = createStore(sessionStore);
      const cookie = await sign("appSession", "gone", secret);

      await store.set(SESSION, createStateData(), false, {
        reqCookies: createCookieContext({ appSession: cookie }).req
      });

      expect(sessionStore.update).toHaveBeenCalledWith(
        "gone",
        expect.anything()
      );
      expect(sessionStore.rows.size).toBe(0);
    });

    it("moves a new login (removeIfExists) to a new row even without a way to write", async () => {
      const sessionStore = new MemoryStore();
      const { store } = createStore(sessionStore);
      const cookie = await withV3Row(sessionStore);

      await store.set(SESSION, createStateData(), true, {
        reqCookies: createCookieContext({ appSession: cookie }).req
      });

      expect(sessionStore.rows.has("row-v3")).toBe(false);
      expect(sessionStore.rows.size).toBe(1);
    });
  });

  describe("delete", () => {
    it("deletes the row and the cookie", async () => {
      const { store, sessionStore } = createStore();
      const first = await login(store, sessionStore as MemoryStore);
      const { ctx, res } = createCookieContext(first.cookies);

      await store.delete(SESSION, ctx);

      expect((sessionStore as MemoryStore).rows.size).toBe(0);
      expect(res.get(SESSION)).toMatchObject({ value: "", maxAge: 0 });
    });

    it("deletes the cookie even when there is no row", async () => {
      const { store } = createStore();
      const { ctx, res } = createCookieContext();

      await store.delete(SESSION, ctx);

      expect(res.get(SESSION)).toMatchObject({ maxAge: 0 });
    });

    it("also deletes a v3 row and old-format cookies", async () => {
      const sessionStore = new MemoryStore();
      sessionStore.rows.set("row-v3", createSessionData());
      const { store } = createStore(sessionStore);
      const cookie = await sign("appSession", "row-v3", secret);
      const { ctx, res } = createCookieContext({
        appSession: cookie,
        "appSession.0": "x"
      });

      await store.delete(SESSION, ctx);

      expect(sessionStore.delete).toHaveBeenCalledWith("row-v3");
      expect(deletedCookies(res)).toEqual(
        expect.arrayContaining(["appSession", "appSession.0"])
      );
    });
  });

  describe("deleteByReqCookies", () => {
    it("deletes the row without writing or deleting any cookie", async () => {
      const { store, sessionStore } = createStore();
      const first = await login(store, sessionStore as MemoryStore);
      const { req, res } = createCookieContext(first.cookies);

      await store.deleteByReqCookies(SESSION, req);

      expect((sessionStore as MemoryStore).rows.size).toBe(0);
      expect(res.getAll()).toEqual([]);
      expect(req.get(SESSION)?.value).toBe(first.cookies[SESSION]);
    });

    it("also deletes the v3 row", async () => {
      const sessionStore = new MemoryStore();
      sessionStore.rows.set("row-v3", createSessionData());
      const { store } = createStore(sessionStore);
      const cookie = await sign("appSession", "row-v3", secret);

      await store.deleteByReqCookies(
        SESSION,
        createCookieContext({ appSession: cookie }).req
      );

      expect(sessionStore.delete).toHaveBeenCalledWith("row-v3");
    });
  });

  describe("deleteByLogoutToken", () => {
    it("delegates to the consumer's store", async () => {
      const sessionStore = new MemoryStoreWithUpdate();
      const { store } = createStore(sessionStore);
      const claims = { sub: "auth0|123", sid: "sid_1" };

      await store.deleteByLogoutToken(claims);

      expect(sessionStore.deleteByLogoutToken).toHaveBeenCalledWith(claims);
    });

    it("throws a clear error when the consumer's store does not implement it", () => {
      const { store } = createStore(new MemoryStore());

      expect(() => store.deleteByLogoutToken({ sub: "x" })).toThrow(
        "The session store does not implement deleteByLogoutToken."
      );
    });
  });
  describe("blank secret", () => {
    const blank = { secret: "  ", requireSecret: createSecretCheck("  ") };

    it("reads no session and does not throw when there is no cookie", async () => {
      const { store } = createStore(undefined, blank);

      expect(
        await store.get(SESSION, createCookieContext().ctx)
      ).toBeUndefined();
    });

    it("throws InvalidConfigurationError when it saves a session", async () => {
      const { store } = createStore(undefined, blank);

      await expect(
        store.set(SESSION, createStateData(), false, createCookieContext().ctx)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("throws InvalidConfigurationError when it reads an existing cookie", async () => {
      const sessionStore = new MemoryStore();
      const { cookies } = await login(
        createStore(sessionStore).store,
        sessionStore
      );
      const { store } = createStore(sessionStore, blank);

      await expect(
        store.get(SESSION, createCookieContext(cookies).ctx)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("still round-trips with a valid secret", async () => {
      const sessionStore = new MemoryStore();
      const { store } = createStore(sessionStore);
      const { cookies } = await login(store, sessionStore);

      expect(
        await store.get(SESSION, createCookieContext(cookies).ctx)
      ).toBeDefined();
    });
  });
});

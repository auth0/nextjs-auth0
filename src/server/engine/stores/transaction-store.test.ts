import type { TransactionData } from "@auth0/auth0-server-js";
import * as oauth from "oauth4webapi";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../../../errors/index.js";
import {
  createCookieContext,
  deletedCookies,
  writtenCookies
} from "../../../test/cookie-context.js";
import {
  generateSecret,
  stripTransactionValuePrefix
} from "../../../test/utils.js";
import type { TransactionCookieOptions } from "../../types/transaction.js";
import { encrypt } from "../../utils/encryption.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSecretCheck } from "../secret-check.js";
import { NextTransactionStore } from "./transaction-store.js";

const handler = () => new NextCookieHandler({ sessionName: "__session" });

describe("NextTransactionStore", () => {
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

  function createStore(cookieOptions?: TransactionCookieOptions) {
    return new NextTransactionStore({
      secret,
      requireSecret: createSecretCheck(secret),
      cookieHandler: handler(),
      cookieOptions
    });
  }

  function createTransaction(
    overrides: Partial<TransactionData> = {}
  ): TransactionData {
    return {
      state: oauth.generateRandomState(),
      codeVerifier: oauth.generateRandomCodeVerifier(),
      appState: { returnTo: "/dashboard" },
      ...overrides
    };
  }

  /** Reads a saved transaction back through a store, from the cookies the save wrote. */
  async function readBack(
    store: NextTransactionStore,
    txn: TransactionData,
    res: ReturnType<typeof createCookieContext>["res"]
  ) {
    return store.get(
      `__txn_${txn.state}`,
      createCookieContext(writtenCookies(res)).ctx
    );
  }

  describe("set", () => {
    it("writes the transaction under the identifier the engine passes", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(Object.keys(writtenCookies(res))).toEqual([`__txn_${txn.state}`]);
    });

    it("writes an encrypted `{timestamp}:{jwe}` value that holds the transaction", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();
      const before = Math.floor(Date.now() / 1000);

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      const value = res.get(`__txn_${txn.state}`)!.value;
      expect(value).toMatch(/^\d+:/);
      expect(Number(value.split(":")[0])).toBeGreaterThanOrEqual(before);
      // The engine's JWE format differs from main's, so read it back through the store.
      expect(await readBack(store, txn, res)).toEqual(
        expect.objectContaining(txn)
      );
    });

    it("writes the default attributes", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(res.get(`__txn_${txn.state}`)).toMatchObject({
        path: "/",
        httpOnly: true,
        sameSite: "lax",
        maxAge: 3600,
        secure: false
      });
    });

    it.each([
      [{ secure: true }, { secure: true }],
      [{ sameSite: "strict" as const }, { sameSite: "strict" }],
      [{ sameSite: "none" as const }, { sameSite: "none" }],
      [{ path: "/custom-path" }, { path: "/custom-path" }],
      [{ domain: "example.com" }, { domain: "example.com" }],
      [{ maxAge: 120 }, { maxAge: 120 }]
    ])("applies the cookie option %j", async (cookieOptions, expected) => {
      const store = createStore(cookieOptions);
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(res.get(`__txn_${txn.state}`)).toMatchObject(expected);
    });

    it("falls back to one hour when maxAge is 0", async () => {
      const store = createStore({ maxAge: 0 });
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(res.get(`__txn_${txn.state}`)?.maxAge).toBe(3600);
    });

    it("does not set a domain unless one is configured", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(res.get(`__txn_${txn.state}`)?.domain).toBeUndefined();
    });

    it("does nothing without a response cookie store (read-only call)", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { req } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, {
        reqCookies: req
      });

      expect(req.getAll()).toEqual([]);
    });

    it("does nothing without a context", async () => {
      const store = createStore();

      await expect(
        store.set("__txn_x", createTransaction())
      ).resolves.toBeUndefined();
    });

    it("replaces a cookie of the same name", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);
      await store.set(`__txn_${txn.state}`, txn, true, ctx);

      expect(
        res.getAll().filter((c) => c.name.startsWith("__txn_"))
      ).toHaveLength(1);
    });

    describe("audience clamp", () => {
      it("keeps an audience of exactly 2,048 bytes", async () => {
        const store = createStore();
        const audience = "a".repeat(2048);
        const txn = createTransaction({ audience });
        const { ctx, res } = createCookieContext();

        await store.set(`__txn_${txn.state}`, txn, false, ctx);

        expect(await readBack(store, txn, res)).toMatchObject({ audience });
        expect(warn).not.toHaveBeenCalled();
      });

      it("leaves out an audience above 2,048 bytes and warns once per process", async () => {
        vi.resetModules();
        const { NextTransactionStore: Fresh } =
          await import("./transaction-store.js");
        const store = new Fresh({
          secret,
          requireSecret: createSecretCheck(secret),
          cookieHandler: handler()
        });
        const audience = "a".repeat(2049);
        const first = createTransaction({ audience });
        const second = createTransaction({ audience });
        const a = createCookieContext();
        const b = createCookieContext();

        await store.set(`__txn_${first.state}`, first, false, a.ctx);
        await store.set(`__txn_${second.state}`, second, false, b.ctx);

        const payload = await readBack(store, first, a.res);
        expect(payload?.audience).toBeUndefined();
        expect(payload?.state).toBe(first.state);
        const clampWarnings = warn.mock.calls.filter((c: unknown[]) =>
          String(c[0]).includes("audience value exceeds")
        );
        expect(clampWarnings).toHaveLength(1);
      });

      it("counts bytes, not characters", async () => {
        const store = createStore();
        // 1,100 two-byte characters: 1,100 characters but 2,200 bytes.
        const audience = "é".repeat(1100);
        const txn = createTransaction({ audience });
        const { ctx, res } = createCookieContext();

        await store.set(`__txn_${txn.state}`, txn, false, ctx);

        const payload = await readBack(store, txn, res);
        expect(payload?.state).toBe(txn.state);
        expect(payload?.audience).toBeUndefined();
      });
    });
  });

  describe("get", () => {
    async function save(txn: TransactionData, store = createStore()) {
      const { ctx, res } = createCookieContext();
      await store.set(`__txn_${txn.state}`, txn, false, ctx);
      return writtenCookies(res);
    }

    it("returns the transaction a save wrote", async () => {
      const store = createStore();
      const txn = createTransaction();
      const cookies = await save(txn, store);

      const read = await store.get(
        `__txn_${txn.state}`,
        createCookieContext(cookies).ctx
      );

      expect(read).toEqual(expect.objectContaining(txn));
    });

    it("returns undefined when no cookie with that identifier exists", async () => {
      const store = createStore();
      const txn = createTransaction();
      const cookies = await save(txn, store);

      const read = await store.get(
        "__txn_incorrect-state",
        createCookieContext(cookies).ctx
      );

      expect(read).toBeUndefined();
    });

    it("returns undefined without a context", async () => {
      expect(await createStore().get("__txn_x")).toBeUndefined();
    });

    it("reads a bare value that has no `{timestamp}:` prefix", async () => {
      const store = createStore();
      const txn = createTransaction();
      const cookies = await save(txn, store);
      const bare = stripTransactionValuePrefix(cookies[`__txn_${txn.state}`]);

      const read = await store.get(
        `__txn_${txn.state}`,
        createCookieContext({ [`__txn_${txn.state}`]: bare }).ctx
      );

      expect(read?.state).toBe(txn.state);
    });

    it("reads a cookie under any `__txn_*` name (the callback compares `state` itself)", async () => {
      const store = createStore();
      const txn = createTransaction();
      const cookies = await save(txn, store);

      const read = await store.get(
        "__txn_other",
        createCookieContext({ __txn_other: cookies[`__txn_${txn.state}`] }).ctx
      );

      expect(read?.state).toBe(txn.state);
    });

    it("returns undefined for a transaction encrypted with another secret", async () => {
      const txn = createTransaction();
      const cookies = await save(txn, createStore());
      const otherSecret = await generateSecret(32);
      const other = new NextTransactionStore({
        secret: otherSecret,
        requireSecret: createSecretCheck(otherSecret),
        cookieHandler: handler()
      });

      expect(
        await other.get(`__txn_${txn.state}`, createCookieContext(cookies).ctx)
      ).toBeUndefined();
    });

    it("returns undefined for a tampered value", async () => {
      const store = createStore();
      const txn = createTransaction();
      const cookies = await save(txn, store);
      const value = cookies[`__txn_${txn.state}`];

      const read = await store.get(
        `__txn_${txn.state}`,
        createCookieContext({
          [`__txn_${txn.state}`]: value.slice(0, -4) + "AAAA"
        }).ctx
      );

      expect(read).toBeUndefined();
    });

    it("returns undefined for an expired transaction", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      const store = createStore({ maxAge: 60 });
      const txn = createTransaction();
      const cookies = await save(txn, store);

      vi.setSystemTime(Date.now() + 1000 * 60 * 10);

      expect(
        await store.get(`__txn_${txn.state}`, createCookieContext(cookies).ctx)
      ).toBeUndefined();
    });

    it("returns undefined for an old v4 transaction cookie (a JWE without `kid`)", async () => {
      const store = createStore();
      const txn = createTransaction();
      const v4 = await encrypt(
        { ...txn, nonce: "n", responseType: "code" },
        secret,
        Math.floor(Date.now() / 1000) + 3600
      );

      expect(
        await store.get(
          `__txn_${txn.state}`,
          createCookieContext({ [`__txn_${txn.state}`]: `1700000000:${v4}` })
            .ctx
        )
      ).toBeUndefined();
    });
  });

  describe("delete", () => {
    it("writes an empty, immediately expiring cookie with the configured attributes", async () => {
      const store = createStore({
        secure: true,
        sameSite: "strict",
        path: "/app",
        domain: "example.com"
      });
      const { ctx, res } = createCookieContext({ __txn_abc: "x" });

      await store.delete("__txn_abc", ctx);

      expect(res.get("__txn_abc")).toMatchObject({
        value: "",
        maxAge: 0,
        secure: true,
        sameSite: "strict",
        path: "/app",
        domain: "example.com",
        httpOnly: true
      });
    });

    it("does not throw when the cookie does not exist", async () => {
      const { ctx } = createCookieContext();

      await expect(
        createStore().delete("__txn_missing", ctx)
      ).resolves.toBeUndefined();
    });
  });

  describe("deleteAll", () => {
    it("deletes every transaction cookie and nothing else", () => {
      const { ctx, res } = createCookieContext({
        __txn_state1: "v1",
        __txn_state2: "v2",
        other_cookie: "v3",
        __session__0: "s"
      });

      createStore().deleteAll(ctx);

      expect(deletedCookies(res).sort()).toEqual([
        "__txn_state1",
        "__txn_state2"
      ]);
      expect(res.get("__txn_state1")).toMatchObject({ value: "", maxAge: 0 });
    });

    it("respects a custom prefix", () => {
      const { ctx, res } = createCookieContext({
        custom_state1: "v1",
        __txn_state2: "v2",
        other_cookie: "v3"
      });

      createStore({ prefix: "custom_" }).deleteAll(ctx);

      expect(deletedCookies(res)).toEqual(["custom_state1"]);
    });

    it("does not fail when there are no transaction cookies", () => {
      const { ctx, res } = createCookieContext({ other_cookie: "v3" });

      expect(() => createStore().deleteAll(ctx)).not.toThrow();
      expect(res.getAll()).toEqual([]);
    });

    it("uses the configured attributes for each deletion", () => {
      const { ctx, res } = createCookieContext({ __txn_a: "v" });

      createStore({
        path: "/app",
        domain: "example.com",
        secure: true
      }).deleteAll(ctx);

      expect(res.get("__txn_a")).toMatchObject({
        path: "/app",
        domain: "example.com",
        secure: true
      });
    });
  });

  describe("custom prefix", () => {
    it("is used to encrypt, so a store with another prefix cannot read the value", async () => {
      const a = createStore({ prefix: "a_" });
      const b = createStore({ prefix: "b_" });
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();

      await a.set(`a_${txn.state}`, txn, false, ctx);
      const cookies = writtenCookies(res);

      expect(
        await a.get(`a_${txn.state}`, createCookieContext(cookies).ctx)
      ).toBeDefined();
      expect(
        await b.get(`a_${txn.state}`, createCookieContext(cookies).ctx)
      ).toBeUndefined();
    });
  });

  describe("eviction of the oldest transaction cookies", () => {
    // Existing cookies of a known size, oldest first, with `{ts}:` prefixes the eviction sorts on.
    const filler = (ts: number, size: number) =>
      `${ts}:${"x".repeat(size - String(ts).length - 1)}`;

    it("does not evict while the projected total stays under 3,500 bytes", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext({
        __txn_a: filler(100, 400),
        __txn_b: filler(200, 400)
      });

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(deletedCookies(res)).toEqual([]);
      expect(warn).not.toHaveBeenCalled();
    });

    it("evicts the oldest cookie first when the new one would reach the limit", async () => {
      vi.resetModules();
      const { NextTransactionStore: Fresh } =
        await import("./transaction-store.js");
      const store = new Fresh({
        secret,
        requireSecret: createSecretCheck(secret),
        cookieHandler: handler()
      });
      const txn = createTransaction();
      // 3 x ~1,100 bytes: the new cookie (~500 bytes) brings the total over 3,500.
      const { ctx, res } = createCookieContext({
        __txn_newest: filler(300, 1100),
        __txn_oldest: filler(100, 1100),
        __txn_middle: filler(200, 1100)
      });

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(deletedCookies(res)).toEqual(["__txn_oldest"]);
      expect(Object.keys(writtenCookies(res))).toEqual([`__txn_${txn.state}`]);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(warn.mock.calls[0][0]).toContain(
        "Evicted the oldest transaction cookie"
      );
    });

    it("keeps evicting until enough bytes are freed", async () => {
      const store = createStore();
      const txn = createTransaction();
      // Five cookies of ~800 bytes (4,000) plus the new one (~500) overshoot the limit by about
      // 1,000 bytes, so one eviction is not enough: the two oldest go.
      const { ctx, res } = createCookieContext({
        __txn_e: filler(500, 800),
        __txn_a: filler(100, 800),
        __txn_d: filler(400, 800),
        __txn_b: filler(200, 800),
        __txn_c: filler(300, 800)
      });

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(deletedCookies(res).sort()).toEqual(["__txn_a", "__txn_b"]);
    });

    it("treats a value without a timestamp as the oldest", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext({
        __txn_dated: filler(100, 1500),
        __txn_bare: "y".repeat(1500),
        __txn_dated2: filler(200, 1500)
      });

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(deletedCookies(res)).toContain("__txn_bare");
    });

    it("never evicts the cookie being written, and does not count its old bytes twice", async () => {
      const store = createStore();
      const txn = createTransaction();
      const name = `__txn_${txn.state}`;
      const { ctx, res } = createCookieContext({
        [name]: filler(100, 3000),
        __txn_other: filler(200, 300)
      });

      await store.set(name, txn, false, ctx);

      expect(deletedCookies(res)).toEqual([]);
      expect(Object.keys(writtenCookies(res))).toEqual([name]);
    });

    it("warns about an oversized single cookie when nothing can be evicted, and still writes it", async () => {
      vi.resetModules();
      const { NextTransactionStore: Fresh } =
        await import("./transaction-store.js");
      const store = new Fresh({
        secret,
        requireSecret: createSecretCheck(secret),
        cookieHandler: handler()
      });
      const txn = createTransaction({ big: "z".repeat(4000) });
      const { ctx, res } = createCookieContext();

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(Object.keys(writtenCookies(res))).toEqual([`__txn_${txn.state}`]);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(warn.mock.calls[0][0]).toContain(
        "exceeds the 3500 byte limit on its own"
      );
    });

    it("warns at most once per process for each kind of problem", async () => {
      vi.resetModules();
      const { NextTransactionStore: Fresh } =
        await import("./transaction-store.js");
      const store = new Fresh({
        secret,
        requireSecret: createSecretCheck(secret),
        cookieHandler: handler()
      });

      for (let i = 0; i < 3; i++) {
        const txn = createTransaction();
        const { ctx } = createCookieContext({
          __txn_a: filler(100, 1700),
          __txn_b: filler(200, 1700)
        });
        await store.set(`__txn_${txn.state}`, txn, false, ctx);
      }

      expect(warn).toHaveBeenCalledTimes(1);
    });

    it("only considers cookies with the transaction prefix", async () => {
      const store = createStore();
      const txn = createTransaction();
      const { ctx, res } = createCookieContext({
        unrelated: "x".repeat(5000),
        __session__0: "y".repeat(3000)
      });

      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(deletedCookies(res)).toEqual([]);
    });
  });

  describe("blank secret", () => {
    const blank = { secret: "  ", requireSecret: createSecretCheck("  ") };
    const createBlankStore = () =>
      new NextTransactionStore({ ...blank, cookieHandler: handler() });

    it("reads no transaction and does not throw when there is no cookie", async () => {
      const { ctx } = createCookieContext();

      expect(await createBlankStore().get("__txn_abc", ctx)).toBeUndefined();
    });

    it("throws InvalidConfigurationError when it saves a transaction", async () => {
      const { ctx } = createCookieContext();

      await expect(
        createBlankStore().set("__txn_abc", createTransaction(), false, ctx)
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("throws InvalidConfigurationError when it reads an existing cookie", async () => {
      const txn = createTransaction();
      const { ctx, res } = createCookieContext();
      await createStore().set(`__txn_${txn.state}`, txn, false, ctx);

      await expect(
        createBlankStore().get(
          `__txn_${txn.state}`,
          createCookieContext(writtenCookies(res)).ctx
        )
      ).rejects.toBeInstanceOf(InvalidConfigurationError);
    });

    it("still round-trips with a valid secret", async () => {
      const txn = createTransaction();
      const store = createStore();
      const { ctx, res } = createCookieContext();
      await store.set(`__txn_${txn.state}`, txn, false, ctx);

      expect(await readBack(store, txn, res)).toEqual(
        expect.objectContaining(txn)
      );
    });
  });
});

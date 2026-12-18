import { RequestCookies, ResponseCookies } from "@edge-runtime/cookies";
import * as oauth from "oauth4webapi";
import { afterEach, describe, expect, it, vi } from "vitest";

import { generateSecret } from "../test/utils.js";
import { RESPONSE_TYPES } from "../types/index.js";
import { NextCookieHandler } from "./engine/adapters/cookie-handler.js";
import { createSecretCheck } from "./engine/secret-check.js";
import { NextTransactionStore } from "./engine/stores/transaction-store.js";
import { TransactionStore } from "./transaction-store.js";
import type { TransactionState } from "./types/transaction.js";

function transactionState(
  overrides: Partial<TransactionState> = {}
): TransactionState {
  return {
    codeVerifier: oauth.generateRandomCodeVerifier(),
    responseType: RESPONSE_TYPES.CODE,
    state: oauth.generateRandomState(),
    returnTo: "/dashboard",
    ...overrides
  };
}

function requestCookies(cookies: Record<string, string>): RequestCookies {
  const headers = new Headers();
  headers.append(
    "cookie",
    Object.entries(cookies)
      .map(([name, value]) => `${name}=${value}`)
      .join("; ")
  );
  return new RequestCookies(headers);
}

// The request a browser would send after receiving what `resCookies` set.
function requestFrom(resCookies: ResponseCookies): RequestCookies {
  return requestCookies(
    Object.fromEntries(resCookies.getAll().map((c) => [c.name, c.value]))
  );
}

describe("TransactionStore", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("save", () => {
    it("should set an encrypted cookie named after the state", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const state = transactionState();
      const resCookies = new ResponseCookies(new Headers());

      await store.save(resCookies, state);

      const cookie = resCookies.get(`__txn_${state.state}`);
      expect(cookie).toBeDefined();
      expect(cookie!.httpOnly).toBe(true);
      expect(cookie!.value).not.toContain(state.codeVerifier);
    });

    it("should throw an error if the transaction does not contain a state", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const resCookies = new ResponseCookies(new Headers());

      await expect(
        store.save(resCookies, { ...transactionState(), state: "" })
      ).rejects.toThrow("Transaction state is required");
      expect(resCookies.getAll()).toHaveLength(0);
    });

    it("should throw when the secret is empty", async () => {
      const store = new TransactionStore({ secret: "" });
      const resCookies = new ResponseCookies(new Headers());

      await expect(store.save(resCookies, transactionState())).rejects.toThrow(
        /secret/
      );
      expect(resCookies.getAll()).toHaveLength(0);
    });

    describe("with cookieOptions", () => {
      it("should apply the secure, sameSite, path, domain and maxAge attributes", async () => {
        const store = new TransactionStore({
          secret: await generateSecret(32),
          cookieOptions: {
            secure: true,
            sameSite: "strict",
            path: "/auth",
            domain: "example.com",
            maxAge: 120
          }
        });
        const state = transactionState();
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, state);

        const cookie = resCookies.get(`__txn_${state.state}`);
        expect(cookie).toEqual(
          expect.objectContaining({
            secure: true,
            sameSite: "strict",
            path: "/auth",
            domain: "example.com",
            maxAge: 120
          })
        );
      });

      it("should default to lax, path / and a one hour maxAge", async () => {
        const store = new TransactionStore({
          secret: await generateSecret(32)
        });
        const state = transactionState();
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, state);

        expect(resCookies.get(`__txn_${state.state}`)).toEqual(
          expect.objectContaining({
            sameSite: "lax",
            path: "/",
            maxAge: 3600
          })
        );
      });

      it("should apply the cookie prefix to the cookie name", async () => {
        const store = new TransactionStore({
          secret: await generateSecret(32),
          cookieOptions: { prefix: "__custom_" }
        });
        const state = transactionState();
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, state);

        expect(resCookies.get(`__custom_${state.state}`)).toBeDefined();
        expect(resCookies.get(`__txn_${state.state}`)).toBeUndefined();
        expect(store.getCookiePrefix()).toBe("__custom_");
      });
    });

    describe("with enableParallelTransactions", () => {
      it("should use a single cookie name when disabled", async () => {
        const store = new TransactionStore({
          secret: await generateSecret(32),
          enableParallelTransactions: false
        });
        const first = transactionState();
        const second = transactionState();
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, first);
        await store.save(resCookies, second);

        expect(resCookies.getAll().map((c) => c.name)).toEqual(["__txn_"]);
        const req = requestFrom(resCookies);
        expect((await store.get(req, second.state))?.payload.state).toBe(
          second.state
        );
      });

      it("should keep one cookie per state when enabled (default)", async () => {
        const store = new TransactionStore({
          secret: await generateSecret(32)
        });
        const first = transactionState();
        const second = transactionState();
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, first);
        await store.save(resCookies, second);

        expect(
          resCookies
            .getAll()
            .map((c) => c.name)
            .sort()
        ).toEqual([`__txn_${first.state}`, `__txn_${second.state}`].sort());
      });
    });

    describe("with request cookies", () => {
      it("should evict the oldest transaction cookies once they pass the size limit", async () => {
        vi.spyOn(console, "warn").mockImplementation(() => {});
        const store = new TransactionStore({
          secret: await generateSecret(32)
        });
        const existing: Record<string, string> = {};
        for (let i = 1; i <= 8; i++) {
          // `{ts}:{value}`: the lower the timestamp, the older the cookie.
          existing[`__txn_old${i}`] = `${1000 + i}:${"x".repeat(480)}`;
        }
        existing["__session"] = "keep-me";
        const reqCookies = requestCookies(existing);
        const state = transactionState();
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, state, reqCookies);

        const deleted = resCookies
          .getAll()
          .filter((c) => c.value === "")
          .map((c) => c.name);
        expect(deleted).toContain("__txn_old1");
        expect(deleted).not.toContain("__txn_old8");
        expect(deleted).not.toContain("__session");
        expect(resCookies.get(`__txn_${state.state}`)?.value).not.toBe("");
      });

      it("should not evict anything when the cookies stay under the limit", async () => {
        const store = new TransactionStore({
          secret: await generateSecret(32)
        });
        const reqCookies = requestCookies({
          __txn_old1: `1000:${"x".repeat(100)}`
        });
        const resCookies = new ResponseCookies(new Headers());

        await store.save(resCookies, transactionState(), reqCookies);

        expect(resCookies.getAll().filter((c) => c.value === "")).toEqual([]);
      });
    });
  });

  describe("get", () => {
    it("should return the saved transaction under `payload`", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const state = transactionState({
        maxAge: 3600,
        scope: "openid profile",
        audience: "https://api.example.com",
        challengeMode: "popup",
        originDomain: "tenant.auth0.com",
        originIssuer: "https://tenant.auth0.com/",
        authSession: "auth-session"
      });
      const resCookies = new ResponseCookies(new Headers());
      await store.save(resCookies, state);

      const result = await store.get(requestFrom(resCookies), state.state);

      expect(result?.payload).toEqual(expect.objectContaining(state));
    });

    it("should keep a nonce, which main stored", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const state = transactionState({ nonce: oauth.generateRandomNonce() });
      const resCookies = new ResponseCookies(new Headers());
      await store.save(resCookies, state);

      const result = await store.get(requestFrom(resCookies), state.state);

      expect(result?.payload.nonce).toBe(state.nonce);
    });

    it("should return null if no transaction cookie with a matching state exists", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const state = transactionState();
      const resCookies = new ResponseCookies(new Headers());
      await store.save(resCookies, state);

      expect(
        await store.get(requestFrom(resCookies), oauth.generateRandomState())
      ).toBeNull();
    });

    it("should return null if there are no cookies", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });

      expect(
        await store.get(new RequestCookies(new Headers()), "any-state")
      ).toBeNull();
    });

    it("should return null if the cookie was encrypted with another secret", async () => {
      const writer = new TransactionStore({
        secret: await generateSecret(32)
      });
      const reader = new TransactionStore({
        secret: await generateSecret(32)
      });
      const state = transactionState();
      const resCookies = new ResponseCookies(new Headers());
      await writer.save(resCookies, state);

      expect(await reader.get(requestFrom(resCookies), state.state)).toBeNull();
    });

    it("should return null if the cookie value is not a valid transaction", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });

      expect(
        await store.get(
          requestCookies({ __txn_abc: "1700000000:not-a-jwe" }),
          "abc"
        )
      ).toBeNull();
    });

    it("should return null once the cookie has expired", async () => {
      vi.useFakeTimers();
      try {
        const store = new TransactionStore({
          secret: await generateSecret(32),
          cookieOptions: { maxAge: 60 }
        });
        const state = transactionState();
        const resCookies = new ResponseCookies(new Headers());
        await store.save(resCookies, state);

        // The engine allows 15 seconds of clock tolerance on top of the maxAge.
        vi.advanceTimersByTime(76 * 1000);

        expect(
          await store.get(requestFrom(resCookies), state.state)
        ).toBeNull();
      } finally {
        vi.useRealTimers();
      }
    });

    it("should read the transaction the SDK's login stores", async () => {
      const secret = await generateSecret(32);
      const sdkStore = new NextTransactionStore({
        secret,
        cookieHandler: new NextCookieHandler({ sessionName: "__session" }),
        requireSecret: createSecretCheck(secret)
      });
      const state = oauth.generateRandomState();
      const resCookies = new ResponseCookies(new Headers());
      await sdkStore.set(
        `__txn_${state}`,
        {
          state,
          codeVerifier: "verifier",
          scope: "openid",
          domain: "tenant.auth0.com",
          appState: { returnTo: "/after-login" }
        },
        undefined,
        { reqCookies: new RequestCookies(new Headers()), resCookies }
      );

      const result = await new TransactionStore({ secret }).get(
        requestFrom(resCookies),
        state
      );

      expect(result?.payload).toEqual(
        expect.objectContaining({
          state,
          codeVerifier: "verifier",
          scope: "openid",
          responseType: RESPONSE_TYPES.CODE,
          returnTo: "/after-login",
          originDomain: "tenant.auth0.com"
        })
      );
    });

    it("should be readable by the SDK's own store", async () => {
      const secret = await generateSecret(32);
      const state = transactionState({ originDomain: "tenant.auth0.com" });
      const resCookies = new ResponseCookies(new Headers());
      await new TransactionStore({ secret }).save(resCookies, state);
      const sdkStore = new NextTransactionStore({
        secret,
        cookieHandler: new NextCookieHandler({ sessionName: "__session" }),
        requireSecret: createSecretCheck(secret)
      });

      const data = await sdkStore.get(`__txn_${state.state}`, {
        reqCookies: requestFrom(resCookies)
      });

      expect(data).toEqual(
        expect.objectContaining({
          state: state.state,
          codeVerifier: state.codeVerifier,
          domain: "tenant.auth0.com",
          appState: { returnTo: "/dashboard" }
        })
      );
    });
  });

  describe("delete", () => {
    it("should remove the cookie", async () => {
      const store = new TransactionStore({
        secret: await generateSecret(32),
        cookieOptions: { path: "/app", domain: "example.com", secure: true }
      });
      const state = transactionState();
      const resCookies = new ResponseCookies(new Headers());

      await store.delete(resCookies, state.state);

      expect(resCookies.get(`__txn_${state.state}`)).toEqual(
        expect.objectContaining({
          value: "",
          maxAge: 0,
          path: "/app",
          domain: "example.com",
          secure: true
        })
      );
    });

    it("should not throw an error if the cookie does not exist", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });

      await expect(
        store.delete(new ResponseCookies(new Headers()), "missing")
      ).resolves.toBeUndefined();
    });
  });

  describe("deleteAll", () => {
    it("should delete all cookies starting with the prefix", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const reqCookies = requestCookies({
        __txn_a: "1:a",
        __txn_b: "2:b",
        __session: "keep-me",
        other: "keep-me-too"
      });
      const resCookies = new ResponseCookies(new Headers());

      await store.deleteAll(reqCookies, resCookies);

      expect(
        resCookies
          .getAll()
          .map((c) => c.name)
          .sort()
      ).toEqual(["__txn_a", "__txn_b"]);
      expect(resCookies.getAll().every((c) => c.value === "")).toBe(true);
    });

    it("should respect a custom prefix", async () => {
      const store = new TransactionStore({
        secret: await generateSecret(32),
        cookieOptions: { prefix: "__custom_" }
      });
      const reqCookies = requestCookies({
        __custom_a: "1:a",
        __txn_b: "2:b"
      });
      const resCookies = new ResponseCookies(new Headers());

      await store.deleteAll(reqCookies, resCookies);

      expect(resCookies.getAll().map((c) => c.name)).toEqual(["__custom_a"]);
    });

    it("should not fail if no transaction cookies exist", async () => {
      const store = new TransactionStore({ secret: await generateSecret(32) });
      const resCookies = new ResponseCookies(new Headers());

      await expect(
        store.deleteAll(requestCookies({ other: "value" }), resCookies)
      ).resolves.toBeUndefined();
      expect(resCookies.getAll()).toHaveLength(0);
    });
  });
});

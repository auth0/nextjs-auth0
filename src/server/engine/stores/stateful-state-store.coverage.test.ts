import { EncryptJWT } from "jose";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { createCookieContext } from "../../../test/cookie-context.js";
import { createStateData } from "../../../test/engine-fixtures.js";
import { sign } from "../../../test/sign-cookie.js";
import { generateSecret } from "../../../test/utils.js";
import type { SessionData, SessionDataStore } from "../../../types/index.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSessionMapper } from "../adapters/session-mapper.js";
import { createSecretCheck } from "../secret-check.js";
import { NextStatefulStateStore } from "./stateful-state-store.js";

const SESSION = "__session";
const deleteOptions = {
  httpOnly: true,
  secure: false,
  sameSite: "lax" as const,
  path: "/"
};

/**
 * Builds a cookie value the engine can decrypt (the engine's own key derivation: HKDF over the
 * secret with salt `<identifier><kid>`) whose claims it will reject for a reason other than
 * expiry, here `nbf` in the future.
 */
async function encryptWithNotBefore(
  secret: string,
  identifier: string,
  notBefore: number
): Promise<string> {
  const kid = crypto.randomUUID();
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      info: encoder.encode("derived cookie encryption secret"),
      salt: encoder.encode(`${identifier}${kid}`)
    },
    key,
    512
  );
  return new EncryptJWT({ id: "row-1" })
    .setProtectedHeader({ enc: "A256CBC-HS512", alg: "dir", kid })
    .setNotBefore(notBefore)
    .setExpirationTime(Math.floor(Date.now() / 1000) + 3600)
    .encrypt(new Uint8Array(bits));
}

describe("NextStatefulStateStore (coverage)", () => {
  let secret: string;

  beforeEach(async () => {
    secret = await generateSecret(32);
  });

  function createStore() {
    const rows = new Map<string, SessionData>();
    const sessionStore = {
      get: vi.fn(async (id: string) => rows.get(id) ?? null),
      set: vi.fn(async (id: string, session: SessionData) => {
        rows.set(id, session);
      }),
      delete: vi.fn(async (id: string) => {
        rows.delete(id);
      })
    } satisfies SessionDataStore;
    const cookieHandler = new NextCookieHandler({ sessionName: SESSION });
    const mapper = createSessionMapper({});
    const store = new NextStatefulStateStore({
      secret,
      requireSecret: createSecretCheck(secret),
      cookieHandler,
      sessionName: SESSION,
      deleteOptions,
      store: sessionStore,
      toStateData: mapper.toStateData,
      toSessionData: mapper.toSessionData,
      cookie: { secure: false, sameSite: "lax", path: "/" }
    });
    return { store, sessionStore, rows, cookieHandler };
  }

  describe("without a cookie context", () => {
    it("saves a row, but writes no cookie and looks for no old-format cookie", async () => {
      const { store, rows, cookieHandler } = createStore();
      const deleteCookie = vi.spyOn(cookieHandler, "deleteCookie");
      const setCookie = vi.spyOn(cookieHandler, "setCookie");

      await store.set(SESSION, createStateData(), false);

      expect(rows.size).toBe(1);
      expect(setCookie).toHaveBeenCalledTimes(1);
      expect(setCookie.mock.calls[0][3]).toBeUndefined();
      expect(deleteCookie).not.toHaveBeenCalled();
    });

    it("deletes nothing: with no cookies there is no row id to find", async () => {
      const { store, sessionStore, rows } = createStore();
      await store.set(SESSION, createStateData(), false);

      await store.delete(SESSION);

      expect(sessionStore.delete).not.toHaveBeenCalled();
      expect(rows.size).toBe(1);
    });
  });

  describe("a read-only save onto a v3 row", () => {
    it("does not bring back a row a logout deleted in the meantime, when the store has no `update`", async () => {
      const { store, sessionStore, rows } = createStore();
      const cookie = await sign("appSession", "gone", secret);

      await store.set(SESSION, createStateData(), false, {
        reqCookies: createCookieContext({ appSession: cookie }).req
      });

      expect(sessionStore.get).toHaveBeenCalledWith("gone");
      expect(sessionStore.set).not.toHaveBeenCalled();
      expect(rows.size).toBe(0);
    });
  });

  describe("an id cookie the engine decrypts but rejects for another reason than expiry", () => {
    it("lets the error through (only an expired cookie counts as no session)", async () => {
      const { store, sessionStore } = createStore();
      const value = await encryptWithNotBefore(
        secret,
        SESSION,
        Math.floor(Date.now() / 1000) + 3600
      );
      const { ctx } = createCookieContext({ [SESSION]: value });

      await expect(store.get(SESSION, ctx)).rejects.toMatchObject({
        code: "ERR_JWT_CLAIM_VALIDATION_FAILED"
      });
      expect(sessionStore.get).not.toHaveBeenCalled();
    });
  });
});

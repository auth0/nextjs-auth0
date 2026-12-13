import type { StateData } from "@auth0/auth0-server-js";
import { EncryptJWT } from "jose";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { createCookieContext } from "../../../test/cookie-context.js";
import { createStateData } from "../../../test/engine-fixtures.js";
import { generateSecret } from "../../../test/utils.js";
import type { SessionData } from "../../../types/index.js";
import { NextCookieHandler } from "../adapters/cookie-handler.js";
import { createSecretCheck } from "../secret-check.js";
import { NextStatelessStateStore } from "./stateless-state-store.js";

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
  return new EncryptJWT({ id: "x" })
    .setProtectedHeader({ enc: "A256CBC-HS512", alg: "dir", kid })
    .setNotBefore(notBefore)
    .setExpirationTime(Math.floor(Date.now() / 1000) + 3600)
    .encrypt(new Uint8Array(bits));
}

describe("NextStatelessStateStore (coverage)", () => {
  let secret: string;

  beforeEach(async () => {
    secret = await generateSecret(32);
  });

  function createStore() {
    const cookieHandler = new NextCookieHandler({ sessionName: SESSION });
    const store = new NextStatelessStateStore({
      secret,
      requireSecret: createSecretCheck(secret),
      cookieHandler,
      sessionName: SESSION,
      deleteOptions,
      fromLegacySession: (session: SessionData) =>
        ({ legacy: session }) as unknown as StateData,
      cookie: { secure: false, sameSite: "lax", path: "/" }
    });
    return { store, cookieHandler };
  }

  describe("without a cookie context", () => {
    it("saves without touching any cookie and does not look for old-format cookies", async () => {
      const { store, cookieHandler } = createStore();
      const deleteCookie = vi.spyOn(cookieHandler, "deleteCookie");
      const setCookie = vi.spyOn(cookieHandler, "setCookie");

      await expect(
        store.set(SESSION, createStateData(), false)
      ).resolves.toBeUndefined();

      // The engine hands the cookie to the handler, which has no response to write to
      expect(setCookie).toHaveBeenCalledTimes(1);
      expect(setCookie.mock.calls[0][3]).toBeUndefined();
      expect(deleteCookie).not.toHaveBeenCalled();
    });

    it("deletes without touching any cookie", async () => {
      const { store, cookieHandler } = createStore();
      const deleteCookie = vi.spyOn(cookieHandler, "deleteCookie");

      await expect(store.delete(SESSION)).resolves.toBeUndefined();

      expect(deleteCookie).not.toHaveBeenCalled();
    });
  });

  describe("a cookie the engine decrypts but rejects for another reason than expiry", () => {
    it("lets the error through (only an expired cookie counts as no session)", async () => {
      const { store } = createStore();
      const value = await encryptWithNotBefore(
        secret,
        SESSION,
        Math.floor(Date.now() / 1000) + 3600
      );
      const { ctx } = createCookieContext({ [`${SESSION}__0`]: value });

      await expect(store.get(SESSION, ctx)).rejects.toMatchObject({
        code: "ERR_JWT_CLAIM_VALIDATION_FAILED"
      });
    });
  });
});

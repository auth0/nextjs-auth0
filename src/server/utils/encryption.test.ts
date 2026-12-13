import * as jose from "jose";
import { describe, expect, it } from "vitest";

import { sign } from "../../test/sign-cookie.js";
import { generateSecret } from "../../test/utils.js";
import { decrypt, encrypt, verifySigned } from "./encryption.js";

describe("encrypt/decrypt", async () => {
  const secret = await generateSecret(32);
  const incorrectSecret = await generateSecret(32);
  const inOneHour = () => Math.floor(Date.now() / 1000 + 60 * 60);

  it("should encrypt/decrypt a payload with the correct secret", async () => {
    const payload = { key: "value" };
    const encrypted = await encrypt(payload, secret, inOneHour());
    const decrypted = (await decrypt(
      encrypted,
      secret
    )) as jose.JWTDecryptResult;

    expect(decrypted!.payload).toEqual(expect.objectContaining(payload));
  });

  it("should fail to decrypt a payload with the incorrect secret", async () => {
    const encrypted = await encrypt({ key: "value" }, secret, inOneHour());
    const decrypted = await decrypt(encrypted, incorrectSecret);
    expect(decrypted).toBeNull();
  });

  it("should fail to decrypt when expired", async () => {
    const expiration = Math.floor(Date.now() / 1000 - 60); // 60 seconds in the past
    const encrypted = await encrypt({ key: "value" }, secret, expiration);
    const decrypted = await decrypt(encrypted, secret);
    expect(decrypted).toBeNull();
  });

  it("should accept a cookie that expired a few seconds ago (clock tolerance)", async () => {
    const expiration = Math.floor(Date.now() / 1000 - 5);
    const encrypted = await encrypt({ key: "value" }, secret, expiration);
    const decrypted = await decrypt(encrypted, secret);
    expect(decrypted).not.toBeNull();
  });

  it("should fail to decrypt a tampered payload", async () => {
    const encrypted = await encrypt({ key: "value" }, secret, inOneHour());

    // Tamper with the encrypted payload by shifting the first character
    const tampered =
      String.fromCharCode(encrypted.charCodeAt(0) + 1) + encrypted.slice(1);

    const decrypted = await decrypt(tampered, secret);
    expect(decrypted).toBeNull();
  });

  it("should fail to encrypt if a secret is not provided", async () => {
    await expect(() =>
      encrypt({ key: "value" }, "", inOneHour())
    ).rejects.toThrowError();
  });

  it("should fail to decrypt if a secret is not provided", async () => {
    const encrypted = await encrypt({ key: "value" }, secret, inOneHour());
    await expect(() => decrypt(encrypted, "")).rejects.toThrowError();
  });

  it("writes the additional headers into the JWE protected header", async () => {
    const headers = { iat: 100, uat: 200, exp: 300 };
    const encrypted = await encrypt(
      { key: "value" },
      secret,
      inOneHour(),
      headers
    );

    const decrypted = await decrypt(encrypted, secret);

    expect(decrypted!.protectedHeader).toMatchObject({
      alg: "dir",
      enc: "A256GCM",
      ...headers
    });
  });

  it("adds no extra protected headers when none are given", async () => {
    const encrypted = await encrypt({ key: "value" }, secret, inOneHour());

    const decrypted = await decrypt(encrypted, secret);

    expect(decrypted!.protectedHeader).toEqual({ alg: "dir", enc: "A256GCM" });
  });

  describe("throwOnJWEErrors", () => {
    it("rethrows the original error code for a wrong secret", async () => {
      const encrypted = await encrypt({ key: "value" }, secret, inOneHour());

      await expect(
        decrypt(encrypted, incorrectSecret, undefined, true)
      ).rejects.toMatchObject({ code: "ERR_JWE_DECRYPTION_FAILED" });
    });

    it("rethrows the original error code for an expired cookie", async () => {
      const encrypted = await encrypt(
        { key: "value" },
        secret,
        Math.floor(Date.now() / 1000 - 60)
      );

      await expect(
        decrypt(encrypted, secret, undefined, true)
      ).rejects.toMatchObject({ code: "ERR_JWT_EXPIRED" });
    });

    it("rethrows for a value that is not a JWE", async () => {
      await expect(
        decrypt("not-a-jwe", secret, undefined, true)
      ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
    });
  });

  it("returns null (not an error) for a value that is not a JWE", async () => {
    expect(await decrypt("not-a-jwe", secret)).toBeNull();
  });

  it("passes the jwtDecrypt options through", async () => {
    const encrypted = await encrypt(
      { key: "value", iss: "https://issuer.example" },
      secret,
      inOneHour()
    );

    await expect(
      decrypt(encrypted, secret, { issuer: "https://other.example" })
    ).rejects.toThrow();
  });
});

describe("sign/verifySigned", async () => {
  const secret = await generateSecret(32);
  const otherSecret = await generateSecret(32);

  it("verifies a value it signed and returns the value", async () => {
    const signed = await sign("appSession", "session-id-123", secret);

    expect(await verifySigned("appSession", signed, secret)).toBe(
      "session-id-123"
    );
  });

  it("produces `value.signature`", async () => {
    const signed = await sign("appSession", "session-id-123", secret);

    const [value, signature] = signed.split(".");
    expect(value).toBe("session-id-123");
    expect(signature).toBeTruthy();
  });

  it("rejects a value signed with another secret", async () => {
    const signed = await sign("appSession", "session-id-123", secret);

    expect(
      await verifySigned("appSession", signed, otherSecret)
    ).toBeUndefined();
  });

  it("rejects a value signed for another cookie name", async () => {
    const signed = await sign("appSession", "session-id-123", secret);

    expect(await verifySigned("__session", signed, secret)).toBeUndefined();
  });

  it("rejects a value whose body was changed", async () => {
    const signed = await sign("appSession", "session-id-123", secret);
    const [, signature] = signed.split(".");

    expect(
      await verifySigned("appSession", `other-id.${signature}`, secret)
    ).toBeUndefined();
  });

  it("rejects an empty value", async () => {
    expect(await verifySigned("appSession", "", secret)).toBeUndefined();
  });

  it("rejects a value without a signature", async () => {
    expect(
      await verifySigned("appSession", "session-id-123", secret)
    ).toBeUndefined();
  });
});

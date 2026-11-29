import { generateKeyPairSync, type KeyObject } from "crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { DpopKeyPair } from "../types/dpop.js";
import { generateDpopKeyPair } from "./dpopRetry.js";
import {
  validateDpopConfiguration,
  validateKeyPairCompatibility
} from "./dpopUtils.js";

type PemPair = { privateKey: string; publicKey: string };

function pemPair(
  type: "ec" | "rsa",
  namedCurve: "prime256v1" | "secp384r1" = "prime256v1"
): PemPair {
  const pair =
    type === "ec"
      ? generateKeyPairSync("ec", { namedCurve })
      : generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    privateKey: pair.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString(),
    publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString()
  };
}

function keyObjects(type: "ec" | "rsa" = "ec"): {
  privateKey: KeyObject;
  publicKey: KeyObject;
} {
  return type === "ec"
    ? generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    : generateKeyPairSync("rsa", { modulusLength: 2048 });
}

const ENV_NAMES = [
  "AUTH0_DPOP_CLOCK_TOLERANCE",
  "AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD",
  "AUTH0_DPOP_CLOCK_SKEW",
  "AUTH0_RETRY_DELAY",
  "AUTH0_RETRY_JITTER",
  "AUTH0_DPOP_PRIVATE_KEY",
  "AUTH0_DPOP_PUBLIC_KEY"
];

describe("dpopUtils (coverage)", () => {
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    // start from an environment with none of the DPoP variables
    for (const name of ENV_NAMES) {
      vi.stubEnv(name, undefined as unknown as string);
      delete process.env[name];
    }
    warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    warn.mockRestore();
  });

  const warnings = () =>
    warn.mock.calls.map((call: unknown[]) => String(call[0]));

  describe("validateKeyPairCompatibility", () => {
    it("is true for two keys of the same pair", async () => {
      const { privateKey, publicKey } = keyObjects();

      await expect(
        validateKeyPairCompatibility(privateKey, publicKey)
      ).resolves.toBe(true);
      expect(warn).not.toHaveBeenCalled();
    });

    it("is false, and warns, for keys of two different pairs", async () => {
      const a = keyObjects();
      const b = keyObjects();

      await expect(
        validateKeyPairCompatibility(a.privateKey, b.publicKey)
      ).resolves.toBe(false);
      expect(warnings()).toHaveLength(1);
      expect(warnings()[0]).toContain("do not form a valid key pair");
      expect(warnings()[0]).toContain("bearer authentication");
    });

    it("is false, and warns with the error, when the keys cannot be used to sign and verify", async () => {
      const { publicKey } = keyObjects();

      // a public key cannot sign
      await expect(
        validateKeyPairCompatibility(publicKey, publicKey)
      ).resolves.toBe(false);
      expect(warnings()).toHaveLength(1);
      expect(warnings()[0]).toContain(
        "Failed to validate key pair compatibility"
      );
      expect(warnings()[0]).toContain("Error: ");
    });

    it("skips the check in the Edge runtime and accepts any keys", async () => {
      vi.stubGlobal("EdgeRuntime", "edge-runtime");
      const a = keyObjects();
      const b = keyObjects();

      await expect(
        validateKeyPairCompatibility(a.privateKey, b.publicKey)
      ).resolves.toBe(true);
      expect(warn).not.toHaveBeenCalled();
    });
  });

  describe("validateDpopConfiguration", () => {
    let keyPair: DpopKeyPair;

    beforeEach(async () => {
      keyPair = await generateDpopKeyPair();
    });

    describe("when DPoP is off", () => {
      it("returns nothing when useDPoP is not set", async () => {
        await expect(validateDpopConfiguration({})).resolves.toEqual({
          dpopKeyPair: undefined,
          dpopOptions: undefined
        });
      });

      it("returns nothing when useDPoP is false, even with a key pair and options", async () => {
        await expect(
          validateDpopConfiguration({
            useDPoP: false,
            dpopKeyPair: keyPair,
            dpopOptions: { clockTolerance: 5 }
          })
        ).resolves.toEqual({ dpopKeyPair: undefined, dpopOptions: undefined });
      });
    });

    describe("with a key pair given", () => {
      it("returns it with the default options", async () => {
        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair
        });

        expect(result.dpopKeyPair).toBe(keyPair);
        expect(result.dpopOptions).toEqual({
          clockSkew: 0,
          clockTolerance: 30,
          retry: { delay: 100, jitter: true }
        });
        expect(warn).not.toHaveBeenCalled();
      });

      it("takes every option from dpopOptions", async () => {
        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair,
          dpopOptions: {
            clockSkew: 7,
            clockTolerance: 45,
            retry: { delay: 250, jitter: false }
          }
        });

        expect(result.dpopOptions).toEqual({
          clockSkew: 7,
          clockTolerance: 45,
          retry: { delay: 250, jitter: false }
        });
      });

      it("keeps a zero given in the options (0 is a value, not 'unset')", async () => {
        vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE", "99");
        vi.stubEnv("AUTH0_DPOP_CLOCK_SKEW", "99");
        vi.stubEnv("AUTH0_RETRY_DELAY", "99");

        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair,
          dpopOptions: { clockSkew: 0, clockTolerance: 0, retry: { delay: 0 } }
        });

        expect(result.dpopOptions).toMatchObject({
          clockSkew: 0,
          clockTolerance: 0,
          retry: { delay: 0 }
        });
      });

      it("reads the options from the environment when dpopOptions has none", async () => {
        vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE", "60");
        vi.stubEnv("AUTH0_DPOP_CLOCK_SKEW", "3");
        vi.stubEnv("AUTH0_RETRY_DELAY", "500");
        vi.stubEnv("AUTH0_RETRY_JITTER", "false");

        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair
        });

        expect(result.dpopOptions).toEqual({
          clockSkew: 3,
          clockTolerance: 60,
          retry: { delay: 500, jitter: false }
        });
      });

      it("reads AUTH0_RETRY_JITTER=true as true, and any other value as false", async () => {
        vi.stubEnv("AUTH0_RETRY_JITTER", "true");
        const on = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair
        });
        expect(on.dpopOptions?.retry?.jitter).toBe(true);

        vi.stubEnv("AUTH0_RETRY_JITTER", "yes");
        const other = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair
        });
        expect(other.dpopOptions?.retry?.jitter).toBe(false);
      });

      it("prefers dpopOptions to the environment", async () => {
        vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE", "60");
        vi.stubEnv("AUTH0_DPOP_CLOCK_SKEW", "3");
        vi.stubEnv("AUTH0_RETRY_DELAY", "500");
        vi.stubEnv("AUTH0_RETRY_JITTER", "false");

        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair,
          dpopOptions: {
            clockSkew: 1,
            clockTolerance: 2,
            retry: { delay: 3, jitter: true }
          }
        });

        expect(result.dpopOptions).toEqual({
          clockSkew: 1,
          clockTolerance: 2,
          retry: { delay: 3, jitter: true }
        });
      });

      it("rejects a negative retry delay", async () => {
        await expect(
          validateDpopConfiguration({
            useDPoP: true,
            dpopKeyPair: keyPair,
            dpopOptions: { retry: { delay: -1 } }
          })
        ).rejects.toThrow("Retry delay must be non-negative");
      });

      it("rejects a negative retry delay that comes from the environment", async () => {
        vi.stubEnv("AUTH0_RETRY_DELAY", "-5");

        await expect(
          validateDpopConfiguration({ useDPoP: true, dpopKeyPair: keyPair })
        ).rejects.toThrow("Retry delay must be non-negative");
      });
    });

    describe("clock tolerance above the recommended maximum (300s)", () => {
      it("accepts exactly 300 without a warning", async () => {
        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair,
          dpopOptions: { clockTolerance: 300 }
        });

        expect(result.dpopOptions?.clockTolerance).toBe(300);
        expect(warn).not.toHaveBeenCalled();
      });

      it("warns, but accepts the value, outside production", async () => {
        vi.stubEnv("NODE_ENV", "development");

        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair,
          dpopOptions: { clockTolerance: 301 }
        });

        expect(result.dpopOptions?.clockTolerance).toBe(301);
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain(
          "clockTolerance of 301s exceeds recommended maximum of 300s"
        );
      });

      it("throws in production", async () => {
        vi.stubEnv("NODE_ENV", "production");

        await expect(
          validateDpopConfiguration({
            useDPoP: true,
            dpopKeyPair: keyPair,
            dpopOptions: { clockTolerance: 301 }
          })
        ).rejects.toThrow(
          "clockTolerance of 301s exceeds maximum allowed 300s in production"
        );
        expect(warn).not.toHaveBeenCalled();
      });

      it("throws in production for a value that comes from the environment", async () => {
        vi.stubEnv("NODE_ENV", "production");
        vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE", "1000");

        await expect(
          validateDpopConfiguration({ useDPoP: true, dpopKeyPair: keyPair })
        ).rejects.toThrow(
          "clockTolerance of 1000s exceeds maximum allowed 300s"
        );
      });

      it("allows it in production up to AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD, with a warning", async () => {
        vi.stubEnv("NODE_ENV", "production");
        vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD", "600");

        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair,
          dpopOptions: { clockTolerance: 600 }
        });

        expect(result.dpopOptions?.clockTolerance).toBe(600);
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain("exceeds recommended maximum");
      });

      it("still throws in production above AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD", async () => {
        vi.stubEnv("NODE_ENV", "production");
        vi.stubEnv("AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD", "600");

        await expect(
          validateDpopConfiguration({
            useDPoP: true,
            dpopKeyPair: keyPair,
            dpopOptions: { clockTolerance: 601 }
          })
        ).rejects.toThrow("exceeds maximum allowed 600s in production");
      });
    });

    describe("without a key pair given", () => {
      it("warns and returns the options only, when there are no keys in the environment", async () => {
        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(result.dpopOptions).toEqual({
          clockSkew: 0,
          clockTolerance: 30,
          retry: { delay: 100, jitter: true }
        });
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain(
          "useDPoP is set to true but dpopKeyPair is not provided"
        );
      });

      it.each([
        ["only the private key", "AUTH0_DPOP_PRIVATE_KEY"],
        ["only the public key", "AUTH0_DPOP_PUBLIC_KEY"]
      ])(
        "warns and returns the options only when %s is set",
        async (_l, name) => {
          vi.stubEnv(name, pemPair("ec").privateKey);

          const result = await validateDpopConfiguration({ useDPoP: true });

          expect(result.dpopKeyPair).toBeUndefined();
          expect(result.dpopOptions).toBeDefined();
          expect(warnings()).toHaveLength(1);
          expect(warnings()[0]).toContain("dpopKeyPair is not provided");
        }
      );

      it("loads a P-256 pair from the environment as usable Web Crypto keys", async () => {
        const pem = pemPair("ec");
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pem.privateKey);
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pem.publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(warn).not.toHaveBeenCalled();
        expect(result.dpopOptions).toBeDefined();
        const { privateKey, publicKey } = result.dpopKeyPair!;
        expect(privateKey.type).toBe("private");
        expect(publicKey.type).toBe("public");
        expect(privateKey.algorithm).toMatchObject({
          name: "ECDSA",
          namedCurve: "P-256"
        });
        // the loaded halves belong together
        const data = new TextEncoder().encode("dpop");
        const signature = await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          privateKey,
          data
        );
        await expect(
          crypto.subtle.verify(
            { name: "ECDSA", hash: "SHA-256" },
            publicKey,
            signature,
            data
          )
        ).resolves.toBe(true);
      });

      it("ignores the environment keys when a key pair is given", async () => {
        const pem = pemPair("ec");
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pem.privateKey);
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pem.publicKey);

        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair
        });

        expect(result.dpopKeyPair).toBe(keyPair);
      });

      it("disables DPoP, and warns, when the environment keys are not a pair", async () => {
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pemPair("ec").privateKey);
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pemPair("ec").publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result).toEqual({
          dpopKeyPair: undefined,
          dpopOptions: undefined
        });
        expect(
          warnings().some((w: string) =>
            w.includes("do not form a valid key pair")
          )
        ).toBe(true);
        expect(
          warnings().some((w: string) =>
            w.includes("DPoP key pair validation failed")
          )
        ).toBe(true);
      });

      it("warns and returns the options only when the private key is not an EC key", async () => {
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pemPair("rsa").privateKey);
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pemPair("ec").publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(result.dpopOptions).toBeDefined();
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain("Failed to load DPoP keypair");
        expect(warnings()[0]).toContain(
          "DPoP private key must be an Elliptic Curve key for ES256 algorithm, got: rsa"
        );
      });

      it("warns and returns the options only when the public key is not an EC key", async () => {
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pemPair("ec").privateKey);
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pemPair("rsa").publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain(
          "DPoP public key must be an Elliptic Curve key for ES256 algorithm, got: rsa"
        );
      });

      it("warns and returns the options only when the private key is not on P-256", async () => {
        vi.stubEnv(
          "AUTH0_DPOP_PRIVATE_KEY",
          pemPair("ec", "secp384r1").privateKey
        );
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pemPair("ec").publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(result.dpopOptions).toBeDefined();
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain(
          "DPoP private key must use P-256 curve (prime256v1) for ES256 algorithm, got: secp384r1"
        );
      });

      it("warns and returns the options only when the public key is not on P-256", async () => {
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pemPair("ec").privateKey);
        vi.stubEnv(
          "AUTH0_DPOP_PUBLIC_KEY",
          pemPair("ec", "secp384r1").publicKey
        );

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain(
          "DPoP public key must use P-256 curve (prime256v1) for ES256 algorithm, got: secp384r1"
        );
      });

      it("warns and returns the options only when the environment keys are not PEM", async () => {
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", "not a key");
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", "not a key either");

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(result.dpopOptions).toBeDefined();
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain("Failed to load DPoP keypair");
        expect(warnings()[0]).toContain(
          "AUTH0_DPOP_PUBLIC_KEY and AUTH0_DPOP_PRIVATE_KEY"
        );
      });
    });

    describe("in the Edge runtime", () => {
      beforeEach(() => {
        vi.stubGlobal("EdgeRuntime", "edge-runtime");
      });

      it("disables DPoP, and warns, when keys are in the environment (they cannot be loaded)", async () => {
        const pem = pemPair("ec");
        vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", pem.privateKey);
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pem.publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result).toEqual({
          dpopKeyPair: undefined,
          dpopOptions: undefined
        });
        expect(warnings()).toHaveLength(1);
        expect(warnings()[0]).toContain("Running in Edge Runtime environment");
      });

      it("also disables DPoP when only one environment key is set", async () => {
        vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", pemPair("ec").publicKey);

        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result).toEqual({
          dpopKeyPair: undefined,
          dpopOptions: undefined
        });
      });

      it("still accepts a key pair given in the options", async () => {
        const result = await validateDpopConfiguration({
          useDPoP: true,
          dpopKeyPair: keyPair
        });

        expect(result.dpopKeyPair).toBe(keyPair);
        expect(warn).not.toHaveBeenCalled();
      });

      it("returns the options only, with the usual warning, when there are no environment keys", async () => {
        const result = await validateDpopConfiguration({ useDPoP: true });

        expect(result.dpopKeyPair).toBeUndefined();
        expect(result.dpopOptions).toBeDefined();
        expect(warnings()[0]).toContain("dpopKeyPair is not provided");
      });
    });
  });
});

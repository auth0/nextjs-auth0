import type { KeyObject } from "crypto";

import { DpopKeyPair, DpopOptions } from "../types/dpop.js";
import {
  DEFAULT_DPOP_CLOCK_SKEW,
  DEFAULT_DPOP_CLOCK_TOLERANCE,
  DEFAULT_RETRY_DELAY,
  DEFAULT_RETRY_JITTER,
  MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE
} from "./constants.js";
import { isEdgeRuntime } from "./dpopRetry.js";

/**
 * Validates that a private and public key form a compatible key pair
 * by attempting to sign and verify a test message.
 *
 * This function ensures that the provided private and public keys are mathematically
 * compatible by performing a sign-and-verify operation with test data. This validation
 * helps catch mismatched key pairs, corrupted keys, or incorrect key formats early.
 *
 * @param privateKey - The private key as a Node.js KeyObject
 * @param publicKey - The public key as a Node.js KeyObject
 * @returns true if keys are compatible, false otherwise
 *
 * @example
 * ```typescript
 * import { createPrivateKey, createPublicKey } from "crypto";
 * import { validateKeyPairCompatibility } from "@auth0/nextjs-auth0/server";
 *
 * const privateKey = createPrivateKey(privateKeyPem);
 * const publicKey = createPublicKey(publicKeyPem);
 *
 * if (validateKeyPairCompatibility(privateKey, publicKey)) {
 *   console.log("Keys are compatible");
 * } else {
 *   console.log("Keys are not compatible");
 * }
 * ```
 */
export async function validateKeyPairCompatibility(
  privateKey: KeyObject,
  publicKey: KeyObject
): Promise<boolean> {
  // Skip key pair validation in Edge Runtime environments
  // Edge Runtime doesn't have access to Node.js crypto APIs needed for validation
  if (isEdgeRuntime()) {
    return true;
  }

  try {
    // Dynamic import with runtime-constructed path prevents ALL bundlers from bundling crypto
    // String concatenation at runtime makes the import path impossible to statically analyze
    // This is bundler-agnostic and works with webpack, Turbopack, Vite, esbuild, Rollup, etc.
    const cryptoModule = "cry" + "pto";
    const { createSign, createVerify } = await import(cryptoModule as any);

    // Create test data
    const testData = "test-data-for-key-pair-validation";

    // Sign with private key
    const sign = createSign("sha256");
    sign.update(testData);
    const signature = sign.sign(privateKey);

    // Verify with public key
    const verify = createVerify("sha256");
    verify.update(testData);
    const isValid = verify.verify(publicKey, signature);

    if (!isValid) {
      console.warn(
        "WARNING: Private and public keys do not form a valid key pair - signature verification failed. " +
          "Please ensure the keys are properly paired and in the correct format. " +
          "DPoP will be disabled and bearer authentication will be used instead."
      );
      return false;
    }

    return true;
  } catch (error) {
    console.warn(
      "WARNING: Failed to validate key pair compatibility. " +
        "This may indicate invalid key format, mismatched algorithms, or corrupted key data. " +
        "DPoP will be disabled and bearer authentication will be used instead. " +
        `Error: ${error instanceof Error ? error.message : String(error)}`
    );
    return false;
  }
}

/**
 * Configuration options for DPoP validation.
 * This interface mirrors the relevant options from Auth0ClientOptions.
 */
export interface DpopConfigurationOptions {
  useDPoP?: boolean;
  dpopKeyPair?: DpopKeyPair;
  dpopOptions?: DpopOptions;
}

/**
 * `clockSkew` and `clockTolerance` for the OAuth client, as nextjs applied them: the
 * `dpopOptions` values, and with `useDPoP` also the `AUTH0_DPOP_CLOCK_SKEW` and
 * `AUTH0_DPOP_CLOCK_TOLERANCE` environment variables. `undefined` when neither is set, so the
 * defaults (0 and 30 seconds) apply.
 */
export function resolveDpopClockOptions(options: DpopConfigurationOptions): {
  clockSkew?: number;
  clockTolerance?: number;
} {
  const fromEnv = (name: string) => {
    const value = options.useDPoP ? process.env[name] : undefined;
    return value ? parseInt(value, 10) : undefined;
  };
  return {
    clockSkew:
      options.dpopOptions?.clockSkew ?? fromEnv("AUTH0_DPOP_CLOCK_SKEW"),
    clockTolerance:
      options.dpopOptions?.clockTolerance ??
      fromEnv("AUTH0_DPOP_CLOCK_TOLERANCE")
  };
}

/**
 * Validates DPoP configuration and returns keypair and options if available.
 * Attempts to load from environment variables if not provided in options.
 *
 * **Validation Behavior:**
 * - **Success**: Returns both `dpopKeyPair` and `dpopOptions`
 * - **Validation Failure**: Returns `{ dpopKeyPair: undefined, dpopOptions: undefined }`
 *
 * When DPoP cannot be properly configured, the system falls back to bearer authentication.
 *
 * **Performance Characteristics - Synchronous Key Loading:**
 *
 * Key loading and validation are performed synchronously during Auth0Client constructor execution.
 *
 * **Optimization Strategies:**
 * - **Recommended**: Pre-generate keys and pass via `dpopKeyPair` option to avoid env var parsing
 * - **Module-Level**: Instantiate Auth0Client at module level (lib/auth0.ts) for one-time cost
 * - **High-Throughput**: Consider pre-loading keys outside constructor for serverless environments
 *
 * @example Performance-optimized initialization
 * ```typescript
 * // Optimal: Pre-generated keys (no env var parsing)
 * import { generateKeyPair } from "oauth4webapi";
 * const dpopKeyPair = await generateKeyPair("ES256");
 * export const auth0 = new Auth0Client({ useDPoP: true, dpopKeyPair });
 * ```
 *
 * **Security-sensitive configuration:**
 * - `clockSkew`: Difference between client and server clocks (default: {@link DEFAULT_DPOP_CLOCK_SKEW})
 * - `clockTolerance`: Acceptable time drift for DPoP proof validation (default: {@link DEFAULT_DPOP_CLOCK_TOLERANCE}, max recommended: {@link MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE})
 *
 * Values exceeding {@link MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE} will trigger a warning but are not enforced.
 * Excessively large clock tolerance values may weaken DPoP security by allowing replay attacks within a
 * wider time window. Prefer synchronizing server clocks using NTP instead of increasing tolerance.
 *
 * @param options The configuration options containing DPoP settings
 * @returns Object containing DpopKeyPair and DpopOptions if validation succeeds, or both undefined if validation fails
 */
export async function validateDpopConfiguration(
  options: DpopConfigurationOptions
): Promise<{
  dpopKeyPair?: DpopKeyPair;
  dpopOptions?: DpopOptions;
}> {
  const useDPoP = options.useDPoP || false;

  // If DPoP is not enabled, return early with undefined values
  if (!useDPoP) {
    return { dpopKeyPair: undefined, dpopOptions: undefined };
  }

  // Build DPoP options with defaults from environment variables or provided options
  const clock = resolveDpopClockOptions(options);
  const clockTolerance = clock.clockTolerance ?? DEFAULT_DPOP_CLOCK_TOLERANCE;

  // Warn if clock tolerance exceeds recommended maximum (but don't enforce)
  if (clockTolerance > MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE) {
    const productionMaxTolerance = process.env
      .AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD
      ? parseInt(process.env.AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD, 10)
      : MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE;

    if (
      process.env.NODE_ENV === "production" &&
      clockTolerance > productionMaxTolerance
    ) {
      throw new Error(
        `clockTolerance of ${clockTolerance}s exceeds maximum allowed ${productionMaxTolerance}s in production. ` +
          "This could significantly weaken DPoP replay attack protection. " +
          "Set AUTH0_DPOP_CLOCK_TOLERANCE_MAX_PROD environment variable to override this limit in production."
      );
    }

    console.warn(
      `WARNING: clockTolerance of ${clockTolerance}s exceeds recommended maximum of ${MAX_RECOMMENDED_DPOP_CLOCK_TOLERANCE}s. ` +
        "This may weaken DPoP security by allowing replay attacks within a wider time window. " +
        "Consider synchronizing server clocks using NTP instead of increasing tolerance."
    );
  }

  const dpopOptions: DpopOptions = {
    clockSkew: clock.clockSkew ?? DEFAULT_DPOP_CLOCK_SKEW,
    clockTolerance,
    retry: {
      delay:
        options.dpopOptions?.retry?.delay ??
        (process.env.AUTH0_RETRY_DELAY
          ? parseInt(process.env.AUTH0_RETRY_DELAY, 10)
          : DEFAULT_RETRY_DELAY),
      jitter:
        options.dpopOptions?.retry?.jitter ??
        (process.env.AUTH0_RETRY_JITTER
          ? process.env.AUTH0_RETRY_JITTER === "true"
          : DEFAULT_RETRY_JITTER)
    }
  };

  // Validate retry configuration
  if (
    dpopOptions.retry &&
    typeof dpopOptions.retry.delay === "number" &&
    dpopOptions.retry.delay < 0
  ) {
    throw new Error("Retry delay must be non-negative");
  }

  // If we already have a keypair, return it with options
  if (options.dpopKeyPair) {
    return {
      dpopKeyPair: options.dpopKeyPair,
      dpopOptions
    };
  }

  // If DPoP is enabled but no keypair provided, check if environment variables exist
  if (useDPoP) {
    const privateKeyPem = process.env.AUTH0_DPOP_PRIVATE_KEY;
    const publicKeyPem = process.env.AUTH0_DPOP_PUBLIC_KEY;

    // In Edge Runtime, we can't use Node.js crypto APIs to load keys from environment variables
    if (isEdgeRuntime() && (privateKeyPem || publicKeyPem)) {
      console.warn(
        "WARNING: Running in Edge Runtime environment. DPoP keypair loading from environment variables " +
          "is not supported due to limited Node.js crypto API access. DPoP has been disabled. " +
          "To use DPoP in Edge Runtime, provide a pre-generated keypair via the dpopKeyPair option."
      );
      return { dpopKeyPair: undefined, dpopOptions: undefined };
    }

    if (privateKeyPem && publicKeyPem) {
      try {
        // Dynamic import with runtime-constructed path prevents ALL bundlers from bundling crypto
        // String concatenation at runtime makes the import path impossible to statically analyze
        // This is bundler-agnostic and works with webpack, Turbopack, Vite, esbuild, Rollup, etc.
        const cryptoModule = "cry" + "pto";
        const { createPrivateKey, createPublicKey, webcrypto } = await import(
          cryptoModule as any
        );

        const privateKeyNodeJS = createPrivateKey(privateKeyPem);
        const publicKeyNodeJS = createPublicKey(publicKeyPem);

        // Validate algorithm - DPoP requires ES256 (ECDSA using P-256 and SHA-256)
        if (privateKeyNodeJS.asymmetricKeyType !== "ec") {
          throw new Error(
            `DPoP private key must be an Elliptic Curve key for ES256 algorithm, got: ${privateKeyNodeJS.asymmetricKeyType}`
          );
        }

        if (publicKeyNodeJS.asymmetricKeyType !== "ec") {
          throw new Error(
            `DPoP public key must be an Elliptic Curve key for ES256 algorithm, got: ${publicKeyNodeJS.asymmetricKeyType}`
          );
        }

        const privateKeyDetails = privateKeyNodeJS.asymmetricKeyDetails;
        const publicKeyDetails = publicKeyNodeJS.asymmetricKeyDetails;

        // Validate P-256 curve requirement for ES256 algorithm
        if (privateKeyDetails?.namedCurve !== "prime256v1") {
          throw new Error(
            `DPoP private key must use P-256 curve (prime256v1) for ES256 algorithm, got: ${privateKeyDetails?.namedCurve}`
          );
        }

        if (publicKeyDetails?.namedCurve !== "prime256v1") {
          throw new Error(
            `DPoP public key must use P-256 curve (prime256v1) for ES256 algorithm, got: ${publicKeyDetails?.namedCurve}`
          );
        }

        // Validate key pair compatibility
        const isKeyPairValid = await validateKeyPairCompatibility(
          privateKeyNodeJS,
          publicKeyNodeJS
        );

        if (!isKeyPairValid) {
          // Key pair validation failed, completely disable DPoP to ensure consistent state
          // When validation fails, we should not use DPoP at all and fallback to bearer auth
          console.warn(
            "WARNING: DPoP key pair validation failed. DPoP has been completely disabled. " +
              "Falling back to bearer authentication. Please verify your key pair configuration."
          );
          return { dpopKeyPair: undefined, dpopOptions: undefined };
        }

        // Convert NodeJS KeyObjects to Web Crypto CryptoKeys
        // Export to DER format then import via Web Crypto API
        const privateKeyDer = privateKeyNodeJS.export({
          type: "pkcs8",
          format: "der"
        });
        const publicKeyDer = publicKeyNodeJS.export({
          type: "spki",
          format: "der"
        });

        const privateKey = await webcrypto.subtle.importKey(
          "pkcs8",
          privateKeyDer,
          { name: "ECDSA", namedCurve: "P-256" },
          true,
          ["sign"]
        );
        const publicKey = await webcrypto.subtle.importKey(
          "spki",
          publicKeyDer,
          { name: "ECDSA", namedCurve: "P-256" },
          true,
          ["verify"]
        );

        return {
          dpopKeyPair: { privateKey, publicKey },
          dpopOptions
        };
      } catch (error) {
        console.warn(
          "WARNING: Failed to load DPoP keypair from environment variables. " +
            "Please ensure AUTH0_DPOP_PUBLIC_KEY and AUTH0_DPOP_PRIVATE_KEY contain valid ES256 keys in PEM format. " +
            `Error: ${error instanceof Error ? error.message : String(error)}`
        );
      }
    }

    if (!privateKeyPem || !publicKeyPem) {
      // Issue warning if no keypair is available
      console.warn(
        "WARNING: useDPoP is set to true but dpopKeyPair is not provided. " +
          "DPoP will not be used and protected requests will use bearer authentication instead. " +
          "To enable DPoP, provide a dpopKeyPair in the Auth0Client options or set " +
          "AUTH0_DPOP_PUBLIC_KEY and AUTH0_DPOP_PRIVATE_KEY environment variables."
      );
    }
  }

  // No DPoP keypair available, but DPoP is enabled, return options without keypair
  return { dpopKeyPair: undefined, dpopOptions };
}

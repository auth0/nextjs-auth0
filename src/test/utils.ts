import { hkdf } from "@panva/hkdf";
import * as jose from "jose";

/**
 * Sign a cookie value the way earlier SDK versions signed legacy cookies, for tests of
 * `verifySigned` (`src/server/utils/encryption.ts`). The key is derived with the same
 * parameters as `verifySigned` uses: HKDF-SHA256, no salt, info "JWS Cookie Signing", 32 bytes.
 */
export async function sign(
  name: string,
  value: string,
  secret: string
): Promise<string> {
  const key = await hkdf("sha256", secret, "", "JWS Cookie Signing", 32);
  const { signature } = await new jose.FlattenedSign(
    new TextEncoder().encode(`${name}=${value}`)
  )
    .setProtectedHeader({ alg: "HS256", b64: false, crit: ["b64"] })
    .sign(key);
  return `${value}.${signature}`;
}

// generateSecret generates a secure random string of the given length.
export async function generateSecret(length: number) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Strip the value prefix that TransactionStore encodes in cookie values.
 * "{ts}:{jwe}" → real login — strips "{ts}:" prefix
 * "{jwe}"      → legacy (no prefix) — returned as-is
 *
 * Use this in tests that decrypt transaction cookie values directly.
 */
export function stripTransactionValuePrefix(value: string): string {
  const colonIdx = value.indexOf(":");
  return colonIdx !== -1 ? value.slice(colonIdx + 1) : value;
}

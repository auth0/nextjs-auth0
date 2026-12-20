import { hkdf } from "@panva/hkdf";
import * as jose from "jose";

/**
 * Signs a cookie value the way v3 did (`value.signature`), so tests can forge the signed
 * `appSession` cookies that `verifySigned` reads. The SDK itself only verifies them.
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

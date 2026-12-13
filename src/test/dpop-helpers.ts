import * as jose from "jose";
import { http, HttpResponse } from "msw";

import type { FlowServer, TokenEndpointCall } from "./flow-harness.js";

/**
 * Helpers for the DPoP and mTLS flow tests. They only use the harness, `jose` and Web Crypto, so
 * the same files run on `main`.
 */

export interface Es256Pair {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

/** An ES256 (P-256) key pair as `CryptoKey`s. `extractable` applies to the private key. */
export async function es256Pair(extractable = true): Promise<Es256Pair> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    extractable,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  return { privateKey: pair.privateKey, publicKey: pair.publicKey };
}

/** The key pair as the PEM strings of `AUTH0_DPOP_PRIVATE_KEY` (PKCS8) and `AUTH0_DPOP_PUBLIC_KEY` (SPKI). */
export async function pemOf(pair: Es256Pair) {
  return {
    privateKey: await jose.exportPKCS8(pair.privateKey),
    publicKey: await jose.exportSPKI(pair.publicKey)
  };
}

/** The RFC 7638 thumbprint of the public key, as `dpop_jkt` carries it. */
export async function thumbprintOf(key: CryptoKey): Promise<string> {
  return jose.calculateJwkThumbprint(await jose.exportJWK(key));
}

export interface ProofParts {
  header: Record<string, any>;
  claims: Record<string, any>;
}

/** The header and the claims of a DPoP proof (the value of the `DPoP` request header). */
export function proofOf(value: string | null): ProofParts {
  if (!value) {
    throw new Error("the request has no DPoP header");
  }
  const [header, claims] = value.split(".");
  const decode = (part: string) =>
    JSON.parse(Buffer.from(part, "base64url").toString("utf-8"));
  return { header: decode(header), claims: decode(claims) };
}

/** The proofs the token endpoint received, oldest first (a call with no proof is `undefined`). */
export function proofsOf(tenant: FlowServer): (ProofParts | undefined)[] {
  return tenant.tokenCalls.map((call) => {
    const value = call.headers.get("dpop");
    return value ? proofOf(value) : undefined;
  });
}

/** The nonce a proof carries, if any. */
export const nonceOf = (proof: ProofParts | undefined) => proof?.claims.nonce;

/** The 400 a token endpoint answers to ask for a nonce (RFC 9449 section 8). */
export function useNonceResponse(nonce: string): Response {
  return new Response(
    JSON.stringify({
      error: "use_dpop_nonce",
      error_description: "Authorization server requires nonce in DPoP proof"
    }),
    {
      status: 400,
      headers: { "dpop-nonce": nonce, "content-type": "application/json" }
    }
  );
}

/**
 * Makes the token endpoint ask for a nonce: a request whose proof does not carry `nonce` gets
 * `use_dpop_nonce`, a request whose proof carries it is answered as before. With `always`, every
 * request that matches `only` is refused, even with the nonce. Wraps the response the tenant had.
 */
export function demandNonce(
  tenant: FlowServer,
  options: {
    nonce?: string;
    always?: boolean;
    only?: (call: TokenEndpointCall) => boolean;
  } = {}
) {
  const nonce = options.nonce ?? "server-nonce-1";
  const base = tenant.tokenResponse;
  tenant.tokenResponse = (call) => {
    const proof = call.headers.get("dpop");
    if (!proof || (options.only && !options.only(call))) {
      return base(call);
    }
    if (options.always || nonceOf(proofOf(proof)) !== nonce) {
      return useNonceResponse(nonce);
    }
    return base(call);
  };
  return nonce;
}

/** The access token of a DPoP-bound response: a JWT with `cnf.jkt`. */
export async function boundAccessToken(
  thumbprint: string,
  claims: Record<string, unknown> = {}
): Promise<string> {
  const { privateKey } = await jose.generateKeyPair("RS256");
  return new jose.SignJWT({ cnf: { jkt: thumbprint }, ...claims })
    .setProtectedHeader({ alg: "RS256" })
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(privateKey);
}

async function challengeOf(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  return Buffer.from(digest).toString("base64url");
}

/**
 * Makes the tenant accept pushed authorization requests (the discovery field and the endpoint).
 * `bodies` are the requests it received. The ID token of a code exchange carries the `nonce` that
 * was pushed (`main` sends one in the pushed body; the harness only sees the ones on the URL).
 */
export function enablePar(tenant: FlowServer) {
  const bodies: URLSearchParams[] = [];
  const headers: Headers[] = [];
  tenant.metadata = {
    ...tenant.metadata,
    pushed_authorization_request_endpoint: `https://${tenant.domain}/oauth/par`
  };
  tenant.server.use(
    http.post(`https://${tenant.domain}/oauth/par`, async ({ request }) => {
      bodies.push(new URLSearchParams(await request.clone().text()));
      headers.push(request.headers);
      return HttpResponse.json(
        {
          request_uri: `urn:ietf:params:oauth:request_uri:${bodies.length}`,
          expires_in: 60
        },
        { status: 201 }
      );
    })
  );
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => {
    const response = await base(call);
    const verifier = call.body.get("code_verifier");
    if (!verifier || response instanceof Response) {
      return response;
    }
    const challenge = await challengeOf(verifier);
    const nonce = bodies
      .find((body) => body.get("code_challenge") === challenge)
      ?.get("nonce");
    return nonce
      ? { ...response, id_token: await tenant.idToken({ nonce }) }
      : response;
  };
  return { bodies, headers };
}

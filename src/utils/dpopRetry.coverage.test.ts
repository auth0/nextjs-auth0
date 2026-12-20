import * as oauth from "oauth4webapi";
import { afterEach, describe, expect, it, vi } from "vitest";

import { generateDpopKeyPair, isEdgeRuntime } from "./dpopRetry.js";

const as: oauth.AuthorizationServer = {
  issuer: "https://tenant.example.com/",
  token_endpoint: "https://tenant.example.com/oauth/token"
};
const client: oauth.Client = { client_id: "client" };

const okResponse = () =>
  new Response(
    JSON.stringify({ access_token: "at", token_type: "DPoP", expires_in: 60 }),
    { status: 200, headers: { "content-type": "application/json" } }
  );

describe("dpopRetry (coverage)", () => {
  describe("isEdgeRuntime", () => {
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it("is false in Node, where EdgeRuntime is not defined", () => {
      expect(isEdgeRuntime()).toBe(false);
    });

    it("is true when the EdgeRuntime global is a string", () => {
      vi.stubGlobal("EdgeRuntime", "edge-runtime");

      expect(isEdgeRuntime()).toBe(true);
    });

    it("is false when EdgeRuntime is defined but is not a string", () => {
      vi.stubGlobal("EdgeRuntime", { not: "a string" });

      expect(isEdgeRuntime()).toBe(false);
    });
  });

  describe("generateDpopKeyPair", () => {
    it("generates an ES256 (P-256 ECDSA) pair: a signing private key and a verifying public key", async () => {
      const { privateKey, publicKey } = await generateDpopKeyPair();

      expect(privateKey.type).toBe("private");
      expect(publicKey.type).toBe("public");
      expect(privateKey.algorithm).toMatchObject({
        name: "ECDSA",
        namedCurve: "P-256"
      });
      expect(publicKey.algorithm).toMatchObject({
        name: "ECDSA",
        namedCurve: "P-256"
      });
      expect(privateKey.usages).toEqual(["sign"]);
      expect(publicKey.usages).toEqual(["verify"]);
    });

    it("generates a pair whose halves belong together", async () => {
      const { privateKey, publicKey } = await generateDpopKeyPair();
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

    it("generates a different pair every time", async () => {
      const a = await generateDpopKeyPair();
      const b = await generateDpopKeyPair();

      const [jwkA, jwkB] = await Promise.all([
        crypto.subtle.exportKey("jwk", a.publicKey),
        crypto.subtle.exportKey("jwk", b.publicKey)
      ]);
      expect(jwkA.x).not.toBe(jwkB.x);
    });

    it("generates keys that oauth4webapi signs a DPoP proof with, which the public key verifies", async () => {
      const keyPair = await generateDpopKeyPair();
      const handle = oauth.DPoP(client, keyPair);
      const seen: RequestInit[] = [];
      const fakeFetch = async (
        _url: string | URL | Request,
        init?: RequestInit
      ) => {
        seen.push(init!);
        return okResponse();
      };

      await oauth.refreshTokenGrantRequest(as, client, oauth.None(), "rt", {
        DPoP: handle,
        [oauth.customFetch]: fakeFetch as typeof fetch
      });

      const proof = new Headers(seen[0].headers).get("dpop")!;
      const [header, payload, signature] = proof.split(".");
      expect(
        JSON.parse(atob(header.replace(/-/g, "+").replace(/_/g, "/")))
      ).toMatchObject({ typ: "dpop+jwt", alg: "ES256" });
      const verified = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.publicKey,
        Uint8Array.from(
          atob(signature.replace(/-/g, "+").replace(/_/g, "/")),
          (c) => c.charCodeAt(0)
        ),
        new TextEncoder().encode(`${header}.${payload}`)
      );
      expect(verified).toBe(true);
    });
  });
});

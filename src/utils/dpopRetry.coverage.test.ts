import * as oauth from "oauth4webapi";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  generateDpopKeyPair,
  isEdgeRuntime,
  withDPoPNonceRetry
} from "./dpopRetry.js";

const as: oauth.AuthorizationServer = {
  issuer: "https://tenant.example.com/",
  token_endpoint: "https://tenant.example.com/oauth/token"
};
const client: oauth.Client = { client_id: "client" };

const nonceErrorResponse = (nonce?: string) =>
  new Response(JSON.stringify({ error: "use_dpop_nonce" }), {
    status: 400,
    headers: {
      "content-type": "application/json",
      ...(nonce ? { "dpop-nonce": nonce } : {})
    }
  });

const okResponse = () =>
  new Response(
    JSON.stringify({ access_token: "at", token_type: "DPoP", expires_in: 60 }),
    { status: 200, headers: { "content-type": "application/json" } }
  );

/** The `nonce` claim of the DPoP proof sent with a request, if any. */
function nonceOfProof(init: RequestInit | undefined): unknown {
  const headers = new Headers(init?.headers);
  const proof = headers.get("dpop");
  if (!proof) return undefined;
  return JSON.parse(
    atob(proof.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))
  ).nonce;
}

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

  describe("withDPoPNonceRetry", () => {
    beforeEach(() => {
      vi.useFakeTimers();
    });

    afterEach(() => {
      vi.useRealTimers();
      vi.restoreAllMocks();
    });

    /** Runs the retry wrapper and lets the fake timers fire the retry delay. */
    async function run<T>(
      fn: () => Promise<T>,
      config?: Parameters<typeof withDPoPNonceRetry>[1]
    ) {
      const promise = withDPoPNonceRetry(fn, config);
      // avoid an unhandled rejection while the timers are advanced
      const settled = promise.then(
        (value) => ({ value }),
        (error) => ({ error })
      );
      await vi.runAllTimersAsync();
      return settled;
    }

    describe("when DPoP is not enabled", () => {
      it("calls the function once, with no config", async () => {
        const fn = vi.fn(async () => "result");

        await expect(withDPoPNonceRetry(fn)).resolves.toBe("result");
        expect(fn).toHaveBeenCalledTimes(1);
      });

      it("does not retry a nonce error response", async () => {
        const fn = vi.fn(async () => nonceErrorResponse("n1"));

        const result = await withDPoPNonceRetry(fn, { isDPoPEnabled: false });

        expect(fn).toHaveBeenCalledTimes(1);
        expect((result as Response).status).toBe(400);
      });

      it("lets a thrown error through without a retry", async () => {
        const failure = new Error("boom");
        const fn = vi.fn(async () => {
          throw failure;
        });

        await expect(withDPoPNonceRetry(fn, {})).rejects.toBe(failure);
        expect(fn).toHaveBeenCalledTimes(1);
      });

      it("does not retry a thrown DPoP nonce error", async () => {
        const nonceError = await oauth
          .processRefreshTokenResponse(as, client, nonceErrorResponse())
          .catch((e) => e);
        expect(oauth.isDPoPNonceError(nonceError)).toBe(true);
        const fn = vi.fn(async () => {
          throw nonceError;
        });

        await expect(withDPoPNonceRetry(fn)).rejects.toBe(nonceError);
        expect(fn).toHaveBeenCalledTimes(1);
      });
    });

    describe("when DPoP is enabled and the function returns a Response", () => {
      it("returns a successful response without a retry", async () => {
        const response = okResponse();
        const fn = vi.fn(async () => response);

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ value: response });
        expect(fn).toHaveBeenCalledTimes(1);
      });

      it("returns a non-400 error response without a retry", async () => {
        const response = new Response(
          JSON.stringify({ error: "use_dpop_nonce" }),
          { status: 401 }
        );
        const fn = vi.fn(async () => response);

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ value: response });
        expect(fn).toHaveBeenCalledTimes(1);
      });

      it("returns a 400 that is not a nonce error without a retry, with its body still readable", async () => {
        const response = new Response(
          JSON.stringify({ error: "invalid_grant" }),
          { status: 400 }
        );
        const fn = vi.fn(async () => response);

        const result = (await run(fn, { isDPoPEnabled: true })) as {
          value: Response;
        };

        expect(result.value).toBe(response);
        expect(fn).toHaveBeenCalledTimes(1);
        await expect(result.value.json()).resolves.toEqual({
          error: "invalid_grant"
        });
      });

      it("returns a 400 whose body is not JSON as it is, without a retry", async () => {
        const response = new Response("<html>bad gateway</html>", {
          status: 400
        });
        const fn = vi.fn(async () => response);

        const result = (await run(fn, { isDPoPEnabled: true })) as {
          value: Response;
        };

        expect(result.value).toBe(response);
        expect(fn).toHaveBeenCalledTimes(1);
        await expect(result.value.text()).resolves.toBe(
          "<html>bad gateway</html>"
        );
      });

      it("retries once on a 400 use_dpop_nonce and returns the second response", async () => {
        const second = okResponse();
        const fn = vi
          .fn<() => Promise<Response>>()
          .mockResolvedValueOnce(nonceErrorResponse("n1"))
          .mockResolvedValueOnce(second);

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ value: second });
        expect(fn).toHaveBeenCalledTimes(2);
      });

      it("retries only once: a second nonce error response is returned to the caller", async () => {
        const second = nonceErrorResponse("n2");
        const fn = vi
          .fn<() => Promise<Response>>()
          .mockResolvedValueOnce(nonceErrorResponse("n1"))
          .mockResolvedValueOnce(second);

        const result = (await run(fn, { isDPoPEnabled: true })) as {
          value: Response;
        };

        expect(fn).toHaveBeenCalledTimes(2);
        expect(result.value).toBe(second);
      });

      // Not as the JSDoc says ("If the retry fails ... re-throws the error"): the retry runs
      // inside the try that guards the JSON parse, so its error is swallowed and the original
      // nonce error response is returned. Same code on main (TP-COV-UTILS-1).
      it("returns the original nonce error response when the retry itself throws (error swallowed)", async () => {
        const original = nonceErrorResponse("n1");
        const fn = vi
          .fn<() => Promise<Response>>()
          .mockResolvedValueOnce(original)
          .mockRejectedValueOnce(new Error("network down"));

        const result = (await run(fn, { isDPoPEnabled: true })) as {
          value: Response;
        };

        expect(fn).toHaveBeenCalledTimes(2);
        expect(result.value).toBe(original);
        expect(result.value.status).toBe(400);
      });
    });

    describe("when DPoP is enabled and the function throws", () => {
      it("retries once on a thrown 400 use_dpop_nonce error (ResponseBodyError)", async () => {
        const nonceError = await oauth
          .processRefreshTokenResponse(as, client, nonceErrorResponse("n1"))
          .catch((e) => e);
        const fn = vi
          .fn<() => Promise<string>>()
          .mockRejectedValueOnce(nonceError)
          .mockResolvedValueOnce("second");

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ value: "second" });
        expect(fn).toHaveBeenCalledTimes(2);
      });

      it("retries once on a thrown DPoP challenge error (WWW-Authenticate)", async () => {
        const challenge = new Response(null, {
          status: 401,
          headers: {
            "www-authenticate": 'DPoP error="use_dpop_nonce", algs="ES256"'
          }
        });
        const challengeError = await oauth
          .processRefreshTokenResponse(as, client, challenge)
          .catch((e) => e);
        expect(oauth.isDPoPNonceError(challengeError)).toBe(true);
        const fn = vi
          .fn<() => Promise<string>>()
          .mockRejectedValueOnce(challengeError)
          .mockResolvedValueOnce("second");

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ value: "second" });
        expect(fn).toHaveBeenCalledTimes(2);
      });

      it("lets a second thrown nonce error through (a single retry)", async () => {
        const first = await oauth
          .processRefreshTokenResponse(as, client, nonceErrorResponse("n1"))
          .catch((e) => e);
        const second = await oauth
          .processRefreshTokenResponse(as, client, nonceErrorResponse("n2"))
          .catch((e) => e);
        const fn = vi
          .fn<() => Promise<string>>()
          .mockRejectedValueOnce(first)
          .mockRejectedValueOnce(second);

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ error: second });
        expect(fn).toHaveBeenCalledTimes(2);
      });

      it("lets another OAuth error through without a retry", async () => {
        const invalidGrant = await oauth
          .processRefreshTokenResponse(
            as,
            client,
            new Response(JSON.stringify({ error: "invalid_grant" }), {
              status: 400
            })
          )
          .catch((e) => e);
        expect(oauth.isDPoPNonceError(invalidGrant)).toBe(false);
        const fn = vi.fn(async () => {
          throw invalidGrant;
        });

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ error: invalidGrant });
        expect(fn).toHaveBeenCalledTimes(1);
      });

      it("lets an error that is not an OAuth error through without a retry", async () => {
        const failure = new TypeError("fetch failed");
        const fn = vi.fn(async () => {
          throw failure;
        });

        const result = await run(fn, { isDPoPEnabled: true });

        expect(result).toEqual({ error: failure });
        expect(fn).toHaveBeenCalledTimes(1);
      });
    });

    describe("the retry delay", () => {
      const retryAfter = async (
        config: Parameters<typeof withDPoPNonceRetry>[1]
      ) => {
        const fn = vi
          .fn<() => Promise<Response>>()
          .mockResolvedValueOnce(nonceErrorResponse("n1"))
          .mockResolvedValueOnce(okResponse());
        const promise = withDPoPNonceRetry(fn, config);
        // let the first call finish and the delay timer start
        await vi.advanceTimersByTimeAsync(0);
        return { promise, fn };
      };

      it("waits the configured delay with no jitter", async () => {
        const { promise, fn } = await retryAfter({
          isDPoPEnabled: true,
          delay: 200,
          jitter: false
        });
        expect(fn).toHaveBeenCalledTimes(1);

        await vi.advanceTimersByTimeAsync(199);
        expect(fn).toHaveBeenCalledTimes(1);

        await vi.advanceTimersByTimeAsync(1);
        await promise;
        expect(fn).toHaveBeenCalledTimes(2);
      });

      it("defaults to 100ms with jitter: between 50 and 100ms", async () => {
        vi.spyOn(Math, "random").mockReturnValue(0);
        const low = await retryAfter({ isDPoPEnabled: true });
        await vi.advanceTimersByTimeAsync(49);
        expect(low.fn).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(1);
        await low.promise;
        expect(low.fn).toHaveBeenCalledTimes(2);

        vi.spyOn(Math, "random").mockReturnValue(0.9999);
        const high = await retryAfter({ isDPoPEnabled: true });
        await vi.advanceTimersByTimeAsync(98);
        expect(high.fn).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(2);
        await high.promise;
        expect(high.fn).toHaveBeenCalledTimes(2);
      });

      it("scales the configured delay by the jitter factor", async () => {
        vi.spyOn(Math, "random").mockReturnValue(0.5);
        // 0.5 + 0.5 * 0.5 = 0.75 of 400ms
        const { promise, fn } = await retryAfter({
          isDPoPEnabled: true,
          delay: 400,
          jitter: true
        });

        await vi.advanceTimersByTimeAsync(299);
        expect(fn).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(1);
        await promise;
        expect(fn).toHaveBeenCalledTimes(2);
      });

      it("treats jitter: false as no randomness even when a delay is not set", async () => {
        const random = vi.spyOn(Math, "random");
        const { promise, fn } = await retryAfter({
          isDPoPEnabled: true,
          jitter: false
        });

        await vi.advanceTimersByTimeAsync(99);
        expect(fn).toHaveBeenCalledTimes(1);
        await vi.advanceTimersByTimeAsync(1);
        await promise;
        expect(random).not.toHaveBeenCalled();
      });

      it("honors a delay of 0", async () => {
        const { promise, fn } = await retryAfter({
          isDPoPEnabled: true,
          delay: 0,
          jitter: false
        });

        await vi.advanceTimersByTimeAsync(0);
        await promise;
        expect(fn).toHaveBeenCalledTimes(2);
      });
    });

    describe("with a real DPoP handle and a fake fetch", () => {
      beforeEach(() => {
        vi.useRealTimers();
      });

      it("puts the nonce the server sent into the proof of the retried request", async () => {
        const keyPair = await generateDpopKeyPair();
        const handle = oauth.DPoP(client, keyPair);
        const seen: Array<RequestInit | undefined> = [];
        const fakeFetch = vi.fn(
          async (_url: string | URL | Request, init?: RequestInit) => {
            seen.push(init);
            return seen.length === 1
              ? nonceErrorResponse("server-nonce-1")
              : okResponse();
          }
        );

        const response = await withDPoPNonceRetry(
          () =>
            oauth.refreshTokenGrantRequest(
              as,
              client,
              oauth.None(),
              "refresh-token",
              {
                DPoP: handle,
                [oauth.customFetch]: fakeFetch as typeof fetch
              }
            ),
          { isDPoPEnabled: true, delay: 0, jitter: false }
        );

        expect(fakeFetch).toHaveBeenCalledTimes(2);
        expect(nonceOfProof(seen[0])).toBeUndefined();
        expect(nonceOfProof(seen[1])).toBe("server-nonce-1");
        expect(response.status).toBe(200);
      });

      it("does the same when the response is processed inside the wrapper (thrown error path)", async () => {
        const keyPair = await generateDpopKeyPair();
        const handle = oauth.DPoP(client, keyPair);
        const seen: Array<RequestInit | undefined> = [];
        const fakeFetch = vi.fn(
          async (_url: string | URL | Request, init?: RequestInit) => {
            seen.push(init);
            return seen.length === 1
              ? nonceErrorResponse("server-nonce-2")
              : okResponse();
          }
        );

        const tokens = await withDPoPNonceRetry(
          async () => {
            const res = await oauth.refreshTokenGrantRequest(
              as,
              client,
              oauth.None(),
              "refresh-token",
              {
                DPoP: handle,
                [oauth.customFetch]: fakeFetch as typeof fetch
              }
            );
            return oauth.processRefreshTokenResponse(as, client, res);
          },
          { isDPoPEnabled: true, delay: 0, jitter: false }
        );

        expect(fakeFetch).toHaveBeenCalledTimes(2);
        expect(nonceOfProof(seen[1])).toBe("server-nonce-2");
        expect(tokens.access_token).toBe("at");
      });
    });
  });
});

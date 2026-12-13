import * as jose from "jose";
import { http, HttpResponse } from "msw";

import {
  login,
  type Browser,
  type FlowServer,
  type TokenEndpointCall
} from "./flow-harness.js";

/**
 * Helpers for the multiple custom domains flow tests (`src/server/mcd.flow.test.ts`). They use
 * the harness and HTTP only, so the same file runs against `main` and against the branch.
 */

/** The issuer URL of a tenant host: `https://<host>/`. */
export const issuerOf = (host: string) => `https://${host}/`;

/**
 * Makes the default token response answer for any issuer: the ID token is signed for the issuer
 * named in the authorization code (`code@<issuer>`), and the access and refresh tokens carry it
 * in their name (`access-token-<issuer>`). A code with no `@` is answered as before.
 * Pair it with {@link loginAt}.
 */
export function issuerPerCode(tenant: FlowServer) {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call: TokenEndpointCall) => {
    const response = (await base(call)) as Record<string, unknown>;
    const code = call.body.get("code") ?? "";
    const at = code.indexOf("@");
    if (at < 0) return response;
    const issuer = code.slice(at + 1);
    const { iss, aud, iat, exp, ...claims } = jose.decodeJwt(
      response.id_token as string
    );
    void iss;
    void aud;
    void iat;
    void exp;
    return {
      ...response,
      access_token: `access-token-${issuer}`,
      refresh_token: `refresh-token-${issuer}`,
      id_token: await tenant.idToken(claims, { issuer })
    };
  };
}

/**
 * A login whose tokens are issued by `issuer` (needs {@link issuerPerCode}): `/auth/login`, then
 * `/auth/callback` with the code `code@<issuer>`.
 */
export function loginAt(
  browser: Browser,
  issuer: string,
  query: Record<string, string> = {}
) {
  return login(browser, {
    query,
    callbackQuery: { code: `code@${issuer}` }
  });
}

/**
 * Serves an issuer that has a path (`https://<host>/oauth2/default`, an Okta custom authorization
 * server): its discovery document, and its token endpoint, which answers with the tenant's token
 * response. The keys are the tenant's. Returns the issuer, without a trailing slash.
 */
export function mountPathIssuer(
  tenant: FlowServer,
  host: string,
  path: string
): string {
  const issuer = `https://${host}${path}`;
  tenant.server.use(
    http.get(`${issuer}/.well-known/openid-configuration`, () =>
      HttpResponse.json({
        issuer,
        authorization_endpoint: `${issuer}/v1/authorize`,
        token_endpoint: `${issuer}/v1/token`,
        end_session_endpoint: `${issuer}/v1/logout`,
        jwks_uri: `https://${host}/.well-known/jwks.json`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"]
      })
    ),
    http.post(`${issuer}/v1/token`, async ({ request }) => {
      const body = new URLSearchParams(await request.clone().text());
      const call = { body, headers: request.headers };
      tenant.tokenCalls.push(call);
      const result = await tenant.tokenResponse(call);
      return result instanceof Response ? result : HttpResponse.json(result);
    })
  );
  return issuer;
}

/** The discovery requests the tenant mock saw, as `host` plus path, oldest first. */
export function discoveryRequests(tenant: FlowServer): string[] {
  return tenant.requests
    .filter((r) => r.startsWith("GET ") && r.includes("openid-configuration"))
    .map((r) => r.slice(4).replace(/^https:\/\//, ""));
}

import { http, HttpResponse, type HttpResponseResolver } from "msw";

import type { FlowServer, TokenEndpointCall } from "./flow-harness.js";

/**
 * Helpers for the flow tests of the `/me/*` and `/my-org/*` proxies, the Fetcher and the
 * protection helpers. They use only the harness and public API, so the same file runs on `main`.
 */

/** One refresh-token request the tenant received. */
export interface RefreshGrant {
  audience: string | null;
  scope: string | null;
  refreshToken: string | null;
  /** The number of this grant among the refresh grants of the test (1 for the first). */
  n: number;
}

export interface AnswerOptions {
  /** `token_type` of the tokens the tenant issues for an audience (default `Bearer`). */
  tokenType?: string;
  /** `expires_in` of those tokens in seconds (default 3600). */
  expiresIn?: number;
  /** Also return a new refresh token (`rt-<n>`), as refresh token rotation does. */
  rotate?: boolean;
  /** The access token to issue (default `at-<n>`). */
  accessToken?: (grant: RefreshGrant) => string;
}

/**
 * Makes the tenant answer a refresh-token request as Auth0 does for another audience: an access
 * token with the audience and scope that were asked for. The authorization-code grant of the
 * login keeps the harness's answer. Returns the grants seen, oldest first.
 */
export function answerRefreshGrants(
  tenant: FlowServer,
  options: AnswerOptions = {}
): RefreshGrant[] {
  const grants: RefreshGrant[] = [];
  const login = tenant.tokenResponse;
  tenant.tokenResponse = async (call: TokenEndpointCall) => {
    if (call.body.get("grant_type") !== "refresh_token") {
      return login(call);
    }
    const grant: RefreshGrant = {
      audience: call.body.get("audience"),
      scope: call.body.get("scope"),
      refreshToken: call.body.get("refresh_token"),
      n: grants.length + 1
    };
    grants.push(grant);
    return {
      access_token: options.accessToken?.(grant) ?? `at-${grant.n}`,
      id_token: await tenant.idToken(tenant.idTokenClaims),
      token_type: options.tokenType ?? "Bearer",
      expires_in: options.expiresIn ?? 3600,
      scope: grant.scope ?? "openid profile email offline_access",
      ...(options.rotate && { refresh_token: `rt-${grant.n}` })
    };
  };
  return grants;
}

type Method = "get" | "post" | "put" | "patch" | "delete" | "head" | "options";

/** Adds an upstream API handler on the tenant host, for one method and path. */
export function onApi(
  tenant: FlowServer,
  method: Method,
  path: string,
  resolver: HttpResponseResolver
) {
  tenant.server.use(http[method](`https://${tenant.domain}${path}`, resolver));
}

/** A request the upstream API saw, with the parts the tests look at. */
export interface SeenRequest {
  url: URL;
  method: string;
  headers: Headers;
  body: string;
}

/** Records the requests to a full URL and answers each with `reply`. */
export function recordUrl(
  tenant: FlowServer,
  method: Method,
  url: string,
  reply: (seen: SeenRequest, n: number) => Response | Promise<Response> = () =>
    HttpResponse.json({ ok: true })
): SeenRequest[] {
  const seen: SeenRequest[] = [];
  tenant.server.use(
    http[method](url, async ({ request }) => {
      const entry = {
        url: new URL(request.url),
        method: request.method,
        headers: request.headers,
        body: await request.clone().text()
      };
      seen.push(entry);
      return reply(entry, seen.length);
    })
  );
  return seen;
}

/** Records the requests of a path on the tenant host and answers each with `reply`. */
export function recordApi(
  tenant: FlowServer,
  method: Method,
  path: string,
  reply?: (seen: SeenRequest, n: number) => Response | Promise<Response>
): SeenRequest[] {
  return recordUrl(tenant, method, `https://${tenant.domain}${path}`, reply);
}

/** The claims of a DPoP proof (the payload of the JWT in the `DPoP` header). */
export function dpopClaims(header: string | null): Record<string, any> {
  if (!header) {
    return {};
  }
  const [, payload] = header.split(".");
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf-8"));
}

/** The 401 an API sends to ask for a DPoP nonce (RFC 9449 section 8). */
export function nonceChallenge(nonce = "server_nonce_123"): Response {
  return new Response(
    JSON.stringify({
      error: "use_dpop_nonce",
      error_description: "DPoP nonce is required"
    }),
    {
      status: 401,
      headers: {
        "www-authenticate": 'DPoP error="use_dpop_nonce"',
        "dpop-nonce": nonce,
        "content-type": "application/json"
      }
    }
  );
}

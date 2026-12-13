import { http, HttpResponse } from "msw";

import type { Browser, FlowServer, TokenEndpointCall } from "./flow-harness.js";

/**
 * Helpers for the MFA flow tests: the MFA endpoints of the tenant (`/mfa/authenticators`,
 * `/mfa/challenge`, `/mfa/associate`) with a record of what they received, a token endpoint that
 * answers `mfa_required` on a refresh and a step-up grant on a verify, and a way to get a sealed
 * `mfa_token` the way an app does: from the `mfa_required` answer of a token request.
 */

export const GRANT_TYPES = {
  otp: "http://auth0.com/oauth/grant-type/mfa-otp",
  oob: "http://auth0.com/oauth/grant-type/mfa-oob",
  recovery: "http://auth0.com/oauth/grant-type/mfa-recovery-code"
} as const;

export const RAW_MFA_TOKEN = "raw-mfa-token-from-auth0";

export const API = "https://api.example.com";

/** What a mocked answer is: an HTTP status and a JSON body, a ready `Response`, or a function. */
export type Reply =
  | { status?: number; body?: unknown }
  | Response
  | ((call: MfaCall) => Response | { status?: number; body?: unknown });

export interface MfaCall {
  method: string;
  url: URL;
  headers: Headers;
  /** The parsed JSON body (empty for a GET). */
  body: Record<string, any>;
}

export interface MfaEndpoints {
  /** The requests each endpoint received, oldest first. */
  calls: {
    authenticators: MfaCall[];
    challenge: MfaCall[];
    associate: MfaCall[];
  };
  /** Replace the answer of an endpoint for the rest of the test. */
  answer(
    endpoint: "authenticators" | "challenge" | "associate",
    reply: Reply
  ): void;
}

const onTenant = (path: string) =>
  new RegExp(`^https://flow-\\d+\\.auth0\\.com${path}$`);

function toResponse(reply: Reply, call: MfaCall): Response {
  const resolved = typeof reply === "function" ? reply(call) : reply;
  if (resolved instanceof Response) return resolved;
  return HttpResponse.json(resolved.body ?? {}, { status: resolved.status });
}

/**
 * Mocks the three MFA endpoints of the tenant. The default answers are the ones of a tenant with
 * one authenticator app: a list of that, an `otp` challenge, an `otp` enrollment.
 */
export function useMfaEndpoints(tenant: FlowServer): MfaEndpoints {
  const calls: MfaEndpoints["calls"] = {
    authenticators: [],
    challenge: [],
    associate: []
  };
  const replies: Record<keyof MfaEndpoints["calls"], Reply> = {
    authenticators: {
      body: [
        {
          id: "totp|dev_1",
          authenticator_type: "otp",
          type: "otp",
          active: true,
          name: "Authenticator app"
        }
      ]
    },
    challenge: { body: { challenge_type: "otp" } },
    associate: {
      body: {
        authenticator_type: "otp",
        barcode_uri: "otpauth://totp/test",
        secret: "base32secret",
        recovery_codes: ["rc-1"],
        id: "totp|dev_new"
      }
    }
  };

  const handler = (
    endpoint: keyof MfaEndpoints["calls"],
    method: "get" | "post"
  ) =>
    http[method](onTenant(`/mfa/${endpoint}`), async ({ request }) => {
      const text = method === "post" ? await request.clone().text() : "";
      const call: MfaCall = {
        method: request.method,
        url: new URL(request.url),
        headers: request.headers,
        body: text ? JSON.parse(text) : {}
      };
      calls[endpoint].push(call);
      return toResponse(replies[endpoint], call);
    });

  tenant.server.use(
    handler("authenticators", "get"),
    handler("challenge", "post"),
    handler("associate", "post")
  );

  return {
    calls,
    answer: (endpoint, reply) => {
      replies[endpoint] = reply;
    }
  };
}

export interface MfaTokenEndpoint {
  /** What a refresh answers (default: `mfa_required`). */
  refresh: (call: TokenEndpointCall) => Response | Record<string, unknown>;
  /** What an MFA grant (otp, oob, recovery code) answers (default: a successful step-up). */
  verify: (
    call: TokenEndpointCall
  ) =>
    | Promise<Response | Record<string, unknown>>
    | Response
    | Record<string, unknown>;
  /** The MFA grant requests received, oldest first. */
  verifyCalls: TokenEndpointCall[];
}

export function mfaRequiredResponse(
  fields: {
    rawToken?: string;
    requirements?: unknown;
    description?: string;
    status?: number;
  } = {}
) {
  const {
    rawToken = RAW_MFA_TOKEN,
    description = "Multifactor authentication required",
    status = 403
  } = fields;
  // `requirements: undefined` means Auth0 sent none; leaving it out means the default.
  const requirements =
    "requirements" in fields
      ? fields.requirements
      : { challenge: [{ type: "otp" }] };
  return Response.json(
    {
      error: "mfa_required",
      error_description: description,
      ...(rawToken && { mfa_token: rawToken }),
      ...(requirements !== undefined && { mfa_requirements: requirements })
    },
    { status }
  );
}

/**
 * Makes the token endpoint answer a refresh with `mfa_required` and an MFA grant with a step-up
 * token (with an ID token); every other grant (the login) keeps the harness default. Change the
 * returned object's `refresh` and `verify` to change the answers during the test.
 */
export function useMfaTokenEndpoint(
  tenant: FlowServer,
  initial: Partial<Pick<MfaTokenEndpoint, "refresh" | "verify">> = {}
): MfaTokenEndpoint {
  const base = tenant.tokenResponse;
  const endpoint: MfaTokenEndpoint = {
    refresh: () => mfaRequiredResponse(),
    verify: async () => stepUpResponse(tenant),
    verifyCalls: [],
    ...initial
  };
  tenant.tokenResponse = async (call) => {
    const grant = call.body.get("grant_type");
    if (grant === "refresh_token") return endpoint.refresh(call);
    if (Object.values<string>(GRANT_TYPES).includes(grant ?? "")) {
      endpoint.verifyCalls.push(call);
      return endpoint.verify(call);
    }
    return base(call);
  };
  return endpoint;
}

/** A successful MFA grant answer: an access token, an ID token and the scope. */
export async function stepUpResponse(
  tenant: FlowServer,
  fields: Record<string, unknown> = {}
) {
  const body: Record<string, unknown> = {
    access_token: "mfa-access-token",
    token_type: "Bearer",
    expires_in: 3600,
    scope: "openid profile email offline_access",
    id_token: await tenant.idToken(),
    ...fields
  };
  for (const [key, value] of Object.entries(body)) {
    if (value === undefined) delete body[key];
  }
  return body;
}

/**
 * The sealed `mfa_token` an app gets: asks `GET /auth/access-token` of a signed-in browser for an
 * audience the session has no token for, while the token endpoint answers `mfa_required`.
 */
export async function sealedMfaToken(
  browser: Browser,
  options: { audience?: string; scope?: string } = {}
): Promise<string> {
  const query = new URLSearchParams({
    audience: options.audience ?? API,
    ...(options.scope && { scope: options.scope })
  });
  const res = await browser.get(`/auth/access-token?${query}`);
  const body = await res.json();
  if (res.status !== 403 || !body.mfa_token) {
    throw new Error(
      `Expected mfa_required from /auth/access-token, got ${res.status} ${JSON.stringify(body)}`
    );
  }
  return body.mfa_token;
}

/** `Authorization: Bearer <token>`. */
export const bearer = (token: string) => ({
  authorization: `Bearer ${token}`
});

/** A JSON POST: the body and, with `token`, the bearer header. */
export function postJson(
  body: Record<string, unknown> | string,
  token?: string
) {
  return {
    method: "POST",
    body: body as Record<string, unknown>,
    headers: token ? bearer(token) : undefined
  };
}

import { http, HttpResponse } from "msw";

import type { FlowServer, TokenEndpointCall } from "./flow-harness.js";

/**
 * Helpers for the token exchange, session transfer and CIBA flow tests: the grants the token
 * endpoint receives, and answers for them that wrap the harness default so the login still works.
 */

export const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const CIBA_GRANT = "urn:openid:params:grant-type:ciba";
export const ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";
export const SESSION_TRANSFER_TYPE =
  "urn:auth0:params:oauth:token-type:session_transfer_token";

type Answer =
  | Promise<Record<string, unknown> | Response>
  | Record<string, unknown>
  | Response;

/** The requests the token endpoint received for a grant type, oldest first. */
export function callsFor(
  tenant: FlowServer,
  grantType: string
): TokenEndpointCall[] {
  return tenant.tokenCalls.filter(
    (call) => call.body.get("grant_type") === grantType
  );
}

/** The token exchange requests received, as form bodies. */
export const exchangeCalls = (tenant: FlowServer) =>
  callsFor(tenant, EXCHANGE_GRANT).map((call) => call.body);

/** The refresh requests received, as form bodies. */
export const refreshBodies = (tenant: FlowServer) =>
  callsFor(tenant, "refresh_token").map((call) => call.body);

/**
 * Answers each grant with its own function; the others (the login code exchange) keep the answer
 * the tenant had when this was called (the harness default, wrapped).
 */
export function answerGrants(
  tenant: FlowServer,
  handlers: {
    exchange?: (call: TokenEndpointCall, count: number) => Answer;
    refresh?: (call: TokenEndpointCall, count: number) => Answer;
    ciba?: (call: TokenEndpointCall, count: number) => Answer;
  }
) {
  const base = tenant.tokenResponse;
  const counts = { exchange: 0, refresh: 0, ciba: 0 };
  tenant.tokenResponse = (call) => {
    const grant = call.body.get("grant_type");
    if (grant === EXCHANGE_GRANT && handlers.exchange) {
      return handlers.exchange(call, ++counts.exchange);
    }
    if (grant === "refresh_token" && handlers.refresh) {
      return handlers.refresh(call, ++counts.refresh);
    }
    if (grant === CIBA_GRANT && handlers.ciba) {
      return handlers.ciba(call, ++counts.ciba);
    }
    return base(call);
  };
}

/** An OAuth error answer. */
export function oauthError(
  status: number,
  error: string,
  description?: string,
  extra: Record<string, unknown> = {}
): Response {
  return HttpResponse.json(
    {
      error,
      ...(description !== undefined && { error_description: description }),
      ...extra
    },
    { status }
  );
}

/** A token exchange success body for `customTokenExchange`. */
export function exchangeBody(fields: {
  accessToken?: string;
  idToken?: string;
  refreshToken?: string;
  tokenType?: string;
  expiresIn?: number | null;
  scope?: string;
}) {
  return {
    access_token: fields.accessToken ?? "exchanged-at",
    token_type: fields.tokenType ?? "Bearer",
    ...(fields.expiresIn !== null && { expires_in: fields.expiresIn ?? 3600 }),
    ...(fields.idToken && { id_token: fields.idToken }),
    ...(fields.refreshToken && { refresh_token: fields.refreshToken }),
    ...(fields.scope !== undefined && { scope: fields.scope })
  };
}

/** What Auth0 answers to a session transfer token request. */
export function sttBody(fields: { token?: string; expiresIn?: number } = {}) {
  return {
    issued_token_type: SESSION_TRANSFER_TYPE,
    access_token: fields.token ?? "stt-opaque-1",
    token_type: "N_A",
    expires_in: fields.expiresIn ?? 60
  };
}

/**
 * Adds a `POST /bc-authorize` answer for the current tenant host and returns the bodies received.
 * Call after `tenant.metadata` has the endpoint (see {@link withCiba}).
 */
export function answerBackchannelAuthorize(
  tenant: FlowServer,
  answer: (
    body: URLSearchParams,
    headers: Headers
  ) => Record<string, unknown> | Response = () => ({
    auth_req_id: "auth-req-1",
    expires_in: 60,
    interval: 1
  })
) {
  const received: { body: URLSearchParams; headers: Headers }[] = [];
  tenant.server.use(
    http.post(`https://${tenant.domain}/bc-authorize`, async ({ request }) => {
      const body = new URLSearchParams(await request.clone().text());
      received.push({ body, headers: request.headers });
      const result = answer(body, request.headers);
      return result instanceof Response ? result : HttpResponse.json(result);
    })
  );
  return received;
}

/** Advertises the CIBA endpoint in the discovery document of the current tenant host. */
export function withCiba(tenant: FlowServer) {
  tenant.metadata = {
    ...tenant.metadata,
    backchannel_authentication_endpoint: `https://${tenant.domain}/bc-authorize`,
    backchannel_token_delivery_modes_supported: ["poll"]
  };
}

/** The claims of a JWT, without checking it. */
export function claimsOf(jwt: string): Record<string, any> {
  const [, payload] = jwt.split(".");
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf-8"));
}

/**
 * Waits for a call that sleeps between polls (CIBA waits `interval` seconds before each poll)
 * without waiting in real time: only `setTimeout` is faked, and moved forward until the call ends.
 */
export async function withFastPolling<T>(
  vi: typeof import("vitest").vi,
  run: () => Promise<T>
): Promise<T> {
  vi.useFakeTimers({ toFake: ["setTimeout"] });
  try {
    let done = false;
    const result = run().finally(() => {
      done = true;
    });
    result.catch(() => {});
    while (!done) {
      await vi.advanceTimersByTimeAsync(1000);
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    return await result;
  } finally {
    vi.useRealTimers();
  }
}

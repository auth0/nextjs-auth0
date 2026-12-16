import { http, HttpResponse } from "msw";

import type { SessionData, SessionDataStore } from "../types/index.js";
import type { Browser, FlowServer, TokenEndpointCall } from "./flow-harness.js";

/**
 * Helpers for the passkey flow tests (`src/server/passkey.flow.test.ts`): a mock of the Auth0
 * passkey endpoints (`/passkey/register`, `/passkey/challenge`, the WebAuthn grant on
 * `/oauth/token`) and of the My Account enrolment endpoints, and a token endpoint that answers
 * the My Account refresh. Only the harness and HTTP are used.
 */

export const AUTH_SESSION = "test-auth-session-token";

/** A serialised WebAuthn credential, as the browser posts it. */
export const AUTH_RESPONSE = {
  id: "cred-id",
  rawId: "cred-raw-id",
  type: "public-key" as const,
  response: {
    clientDataJSON: "clientDataJSON-base64url",
    attestationObject: "attestationObject-base64url"
  }
};

export const WEBAUTHN_GRANT = "urn:okta:params:oauth:grant-type:webauthn";
export const MY_ACCOUNT_SCOPE = "create:me:authentication_methods";

export interface PasskeyCall {
  method: string;
  url: URL;
  headers: Headers;
  /** The JSON body sent. */
  body: Record<string, any>;
}

export type Answer = Response | Record<string, unknown>;
export type Responder = (call: PasskeyCall) => Answer | Promise<Answer>;

export interface Endpoint {
  /** The calls received, oldest first. */
  calls: PasskeyCall[];
  /** The answer; replace it per test. */
  respond: Responder;
}

export interface PasskeyApiMock {
  /** `POST /passkey/register` */
  register: Endpoint;
  /** `POST /passkey/challenge` */
  challenge: Endpoint;
  /** `POST /oauth/token` with the WebAuthn grant (a JSON body). Other grants fall through. */
  token: Endpoint;
  /** `POST /me/v1/authentication-methods` */
  enrollChallenge: Endpoint;
  /** `POST /me/v1/authentication-methods/<id>/verify` */
  enrollVerify: Endpoint;
}

export const ENROLLED_METHOD_ID = "amth_abc123";

/**
 * Serves the passkey endpoints of the test tenant. Every endpoint answers a success by default;
 * change `respond` to answer something else. The WebAuthn grant answers with an ID token for the
 * default user, signed with the claims in `tenant.idTokenClaims`.
 */
export function mockPasskeyApi(tenant: FlowServer): PasskeyApiMock {
  const endpoint = (respond: Responder): Endpoint => ({ calls: [], respond });
  const mock: PasskeyApiMock = {
    register: endpoint(() => ({
      auth_session: AUTH_SESSION,
      authn_params_public_key: { challenge: "signup-abc" }
    })),
    challenge: endpoint(() => ({
      auth_session: AUTH_SESSION,
      authn_params_public_key: { challenge: "login-abc" }
    })),
    token: endpoint(async () => ({
      access_token: "passkey-access-token",
      id_token: await tenant.idToken(tenant.idTokenClaims),
      token_type: "Bearer",
      expires_in: 86400,
      scope: "openid profile email",
      refresh_token: "passkey-refresh-token"
    })),
    enrollChallenge: endpoint((call) =>
      HttpResponse.json(
        {
          auth_session: AUTH_SESSION,
          authn_params_public_key: { challenge: "enroll-abc" }
        },
        {
          headers: {
            Location: `${call.url.origin}/me/v1/authentication-methods/${ENROLLED_METHOD_ID}`
          }
        }
      )
    ),
    enrollVerify: endpoint(() => ({
      id: ENROLLED_METHOD_ID,
      type: "passkey",
      created_at: "2024-01-01T00:00:00.000Z",
      key_id: "key-id-abc"
    }))
  };

  const record = async (request: Request): Promise<PasskeyCall | undefined> => {
    const text = await request.clone().text();
    let body: Record<string, any>;
    try {
      body = text ? JSON.parse(text) : {};
    } catch {
      return undefined;
    }
    return {
      method: request.method,
      url: new URL(request.url),
      headers: request.headers,
      body
    };
  };
  const serve = async (target: Endpoint, request: Request) => {
    const call = await record(request);
    if (!call) return undefined;
    target.calls.push(call);
    const answer = await target.respond(call);
    return answer instanceof Response ? answer : HttpResponse.json(answer);
  };
  // Anchored at both ends, so only a flow tenant host and the exact path match.
  const onTenant = (path: string) =>
    new RegExp(`^https://flow-\\d+\\.auth0\\.com${path}$`);

  tenant.server.use(
    http.post(onTenant("/passkey/register"), ({ request }) =>
      serve(mock.register, request)
    ),
    http.post(onTenant("/passkey/challenge"), ({ request }) =>
      serve(mock.challenge, request)
    ),
    http.post(onTenant("/oauth/token"), async ({ request }) => {
      const call = await record(request);
      // A form body (code exchange, refresh) is for the harness's handler.
      if (!call || call.body.grant_type !== WEBAUTHN_GRANT) return undefined;
      return serve(mock.token, request);
    }),
    http.post(onTenant("/me/v1/authentication-methods"), ({ request }) =>
      serve(mock.enrollChallenge, request)
    ),
    http.post(
      onTenant("/me/v1/authentication-methods/[^/]+/verify"),
      ({ request }) => serve(mock.enrollVerify, request)
    )
  );
  return mock;
}

/** Calls to `/oauth/token` the WebAuthn grant did not make: the request bodies, oldest first. */
export function refreshCalls(tenant: FlowServer): URLSearchParams[] {
  return tenant.tokenCalls
    .filter((c) => c.body.get("grant_type") === "refresh_token")
    .map((c) => c.body);
}

export interface MyAccountRefresh {
  /** The refresh requests the token endpoint received, oldest first. */
  calls: URLSearchParams[];
  /** Answers the next refresh with this response instead (a `Response` is sent as is). */
  failWith?: Response;
}

/**
 * Makes the token endpoint answer a refresh with a My Account token (`myaccount-token-<n>`) and
 * every other grant with the harness's answer saved before the test.
 */
export function answerMyAccountRefresh(tenant: FlowServer): MyAccountRefresh {
  const base = tenant.tokenResponse;
  const state: MyAccountRefresh = { calls: [] };
  tenant.tokenResponse = async (call: TokenEndpointCall) => {
    if (call.body.get("grant_type") !== "refresh_token") return base(call);
    state.calls.push(call.body);
    if (state.failWith) return state.failWith;
    return {
      access_token: `myaccount-token-${state.calls.length}`,
      token_type: "Bearer",
      expires_in: 3600,
      scope: call.body.get("scope") ?? MY_ACCOUNT_SCOPE
    };
  };
  return state;
}

/** The session the browser would be read with, as `getSession(req)` returns it. */
export function sessionOf(browser: Browser): Promise<SessionData | null> {
  return browser.client.getSession(browser.request("/"));
}

/** True when the browser holds a session cookie (`__session`, or a chunk of it). */
export function hasSessionCookie(browser: Browser): boolean {
  return browser.cookieNames.some((name) => name.startsWith("__session"));
}

/** `Cache-Control` set on a response that carries a session. */
export const NO_STORE =
  "private, no-cache, no-store, must-revalidate, max-age=0";

/** An `mfa_required` answer of the token endpoint. */
export function mfaRequiredResponse(
  extra: Record<string, unknown> = {}
): Response {
  return HttpResponse.json(
    {
      error: "mfa_required",
      error_description: "Multi-factor authentication required.",
      mfa_token: "raw-mfa-token-passkey",
      mfa_requirements: { challenge: [{ type: "otp" }] },
      ...extra
    },
    { status: 403 }
  );
}

/** A `SessionDataStore` in memory, for the stateful session case. */
export class MapSessionStore implements SessionDataStore {
  readonly rows = new Map<string, SessionData>();
  async get(id: string) {
    return this.rows.get(id) ?? null;
  }
  async set(id: string, session: SessionData) {
    this.rows.set(id, session);
  }
  async delete(id: string) {
    this.rows.delete(id);
  }
}

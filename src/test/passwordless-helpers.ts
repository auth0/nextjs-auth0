import { http, HttpResponse } from "msw";

import type { SessionData } from "../types/index.js";
import type { Browser, FlowServer } from "./flow-harness.js";

/**
 * Helpers for the passwordless flow tests (`src/server/passwordless.flow.test.ts`). They only use
 * the public API and the harness, so the same test file also runs on `main`.
 */

export const PW = {
  email: "user@example.com",
  phone: "+14155550100",
  code: "123456",
  authSession: "auth-session-1",
  otp: "654321",
  dbConnection: "Username-Password-Authentication",
  api: "https://api.example.com"
} as const;

export const LOGIN_SCOPE = "openid profile email offline_access";
export const OTP_GRANT = "http://auth0.com/oauth/grant-type/passwordless/otp";

/** A request the tenant mock received. */
export interface Recorded {
  url: URL;
  headers: Headers;
  /** The JSON body, `undefined` when it was not JSON. */
  body: Record<string, any> | undefined;
}

type Answer =
  | Record<string, unknown>
  | Response
  | ((call: Recorded) => Record<string, unknown> | Response);

/**
 * Answers `POST <path>` on any test tenant host and records the calls (oldest first). Calling it
 * again for the same path replaces the answer (MSW runs the newest handler first); the earlier
 * recording list keeps its calls.
 */
export function answerPost(
  tenant: FlowServer,
  path: string,
  answer: Answer = {}
): Recorded[] {
  const calls: Recorded[] = [];
  tenant.server.use(
    http.post(
      new RegExp(`^https://flow-\\d+\\.auth0\\.com${path}$`),
      async ({ request }) => {
        let body: Record<string, any> | undefined;
        try {
          body = JSON.parse(await request.clone().text());
        } catch {
          body = undefined;
        }
        const call = {
          url: new URL(request.url),
          headers: request.headers,
          body
        };
        calls.push(call);
        const result = typeof answer === "function" ? answer(call) : answer;
        return result instanceof Response ? result : HttpResponse.json(result);
      }
    )
  );
  return calls;
}

/** `POST /passwordless/start` answers 200. */
export const answerStart = (tenant: FlowServer, answer: Answer = {}) =>
  answerPost(tenant, "/passwordless/start", answer);

/** `POST /passwordless/start` fails the way Auth0 does. */
export const startFails = (
  tenant: FlowServer,
  error = "bad.connection",
  description = "Connection not found.",
  status = 400
) =>
  answerStart(
    tenant,
    Response.json({ error, error_description: description }, { status })
  );

/** `POST /otp/challenge` (the database connection challenge) answers with an `auth_session`. */
export const answerChallenge = (
  tenant: FlowServer,
  answer: Answer = { auth_session: PW.authSession }
) => answerPost(tenant, "/otp/challenge", answer);

/** The token endpoint answers the next grants with an OAuth error. */
export function tokenFails(
  tenant: FlowServer,
  status: number,
  body: Record<string, unknown>,
  headers?: Record<string, string>
) {
  tenant.tokenResponse = () => Response.json(body, { status, headers });
}

/** The token endpoint answers as usual but without an ID token. */
export function tokenWithoutIdToken(tenant: FlowServer) {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => ({
    ...((await base(call)) as Record<string, unknown>),
    id_token: undefined
  });
}

/** Changes fields of the default token response (`undefined` removes one). */
export function tokenWith(
  tenant: FlowServer,
  overrides: Record<string, unknown>
) {
  const base = tenant.tokenResponse;
  tenant.tokenResponse = async (call) => ({
    ...((await base(call)) as Record<string, unknown>),
    ...overrides
  });
}

export const mfaRequired = {
  error: "mfa_required",
  error_description: "Multi-factor authentication required.",
  mfa_token: "raw-mfa-token-9",
  mfa_requirements: { challenge: [{ type: "otp" }] }
};

/** The session the browser would be read with, as `getSession(req)` returns it. */
export function sessionOf(browser: Browser): Promise<SessionData | null> {
  return browser.client.getSession(browser.request("/"));
}

/** The token endpoint calls of one grant type, oldest first. */
export function grantCalls(tenant: FlowServer, grantType: string) {
  return tenant.tokenCalls
    .filter((c) => c.body.get("grant_type") === grantType)
    .map((c) => c.body);
}

/** The claims of a DPoP proof (the `DPoP` header of a request). */
export function dpopProof(header: string | null) {
  if (!header) return undefined;
  const [, payload] = header.split(".");
  return JSON.parse(Buffer.from(payload, "base64url").toString()) as Record<
    string,
    unknown
  >;
}

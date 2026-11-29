import { randomBytes } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import { NextResponse, type NextRequest } from "next/server.js";
import { http, HttpResponse } from "msw";

import type { Auth0ClientOptions } from "../server/types/options.js";
import type {
  LogoutToken,
  SessionData,
  SessionDataStore
} from "../types/index.js";
import {
  Browser,
  createClient,
  login,
  type FlowServer,
  type TokenEndpointCall
} from "./flow-harness.js";

/**
 * Helpers for the back-channel logout, connected accounts and connection token flow tests.
 */

/** An in-memory `SessionDataStore`; `deleteByLogoutToken` is left out with `withLogoutDelete: false`. */
export class MemorySessionStore implements SessionDataStore {
  readonly sessions = new Map<string, SessionData>();
  readonly logoutTokens: LogoutToken[] = [];
  readonly deleted: string[] = [];
  deleteByLogoutToken?: (logoutToken: LogoutToken) => Promise<void>;

  constructor(
    options: {
      withLogoutDelete?: boolean;
      onLogoutDelete?: (logoutToken: LogoutToken) => Promise<void> | void;
    } = {}
  ) {
    if (options.withLogoutDelete !== false) {
      this.deleteByLogoutToken = async (logoutToken) => {
        this.logoutTokens.push(logoutToken);
        await options.onLogoutDelete?.(logoutToken);
        for (const [id, session] of this.sessions) {
          const sidMatches =
            logoutToken.sid !== undefined &&
            session.internal.sid === logoutToken.sid;
          const subMatches =
            logoutToken.sid === undefined &&
            logoutToken.sub !== undefined &&
            session.user?.sub === logoutToken.sub;
          if (sidMatches || subMatches) {
            this.sessions.delete(id);
          }
        }
      };
    }
  }

  async get(id: string) {
    return this.sessions.get(id) ?? null;
  }
  async set(id: string, session: SessionData) {
    this.sessions.set(id, session);
  }
  async delete(id: string) {
    this.deleted.push(id);
    this.sessions.delete(id);
  }
}

export const BACKCHANNEL_EVENT =
  "http://schemas.openid.net/event/backchannel-logout";

/**
 * A logout token signed with the tenant key: the `events` claim, no `nonce`, the default `sub`
 * and `sid` of the harness. Override or remove claims with `claims` (`undefined` removes one).
 */
export function signLogoutToken(
  tenant: FlowServer,
  options: {
    claims?: Record<string, unknown>;
    audience?: string;
    issuer?: string;
    expiresIn?: string;
  } = {}
): Promise<string> {
  return tenant.idToken(
    {
      jti: "some-jti",
      events: { [BACKCHANNEL_EVENT]: {} },
      ...options.claims
    },
    {
      audience: options.audience,
      issuer: options.issuer,
      expiresIn: options.expiresIn ?? "2h"
    }
  );
}

/** Builds the body Auth0 posts to the back-channel logout route. */
export function logoutBody(logoutToken?: string): URLSearchParams {
  return new URLSearchParams(logoutToken ? { logout_token: logoutToken } : {});
}

// ---- Connected accounts (My Account API) ----

export const TOKEN_EXCHANGE_GRANT =
  "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token";

export interface ConnectedAccountRecord {
  id: string;
  connection: string;
  access_type?: string;
  scopes?: string[];
  created_at?: string;
  expires_at?: string;
  org_id?: string;
}

export interface MyAccountCall {
  method: string;
  url: URL;
  headers: Headers;
  body: Record<string, any> | undefined;
}

export interface MyAccountMock {
  /** Every call to `/me/v1/connected-accounts/*`, oldest first. */
  calls: MyAccountCall[];
  /** Accounts the list answers with (one page, unless `pages` is set). */
  accounts: ConnectedAccountRecord[];
  /** Extra pages: the answer for the Nth list request (overrides `accounts`). */
  pages?: Array<Response | Record<string, unknown>>;
  /** Replaces the answer of an endpoint. */
  connectResponse?: () => Response;
  completeResponse?: () => Response;
  listResponse?: () => Response;
  deleteResponse?: (id: string) => Response;
  /** Ids of the accounts deleted. */
  deleted: string[];
}

export const CONNECT_TICKET = "ticket-123";
export const CONNECT_AUTH_SESSION = "auth-session-123";

/**
 * Serves the My Account API connected-accounts endpoints of the test tenant (`/me/v1/...`).
 * The answers can be changed on the returned object between requests.
 */
export function mockMyAccountApi(tenant: FlowServer): MyAccountMock {
  const mock: MyAccountMock = { calls: [], accounts: [], deleted: [] };
  const base = `https://${tenant.domain}/me/v1/connected-accounts`;
  const record = async (request: Request): Promise<MyAccountCall> => {
    const text =
      request.method === "GET" || request.method === "DELETE"
        ? ""
        : await request.clone().text();
    const call = {
      method: request.method,
      url: new URL(request.url),
      headers: request.headers,
      body: text ? JSON.parse(text) : undefined
    };
    mock.calls.push(call);
    return call;
  };
  let listIndex = 0;
  tenant.server.use(
    http.post(`${base}/connect`, async ({ request }) => {
      await record(request);
      return (
        mock.connectResponse?.() ??
        HttpResponse.json(
          {
            connect_uri: `https://${tenant.domain}/connect`,
            auth_session: CONNECT_AUTH_SESSION,
            connect_params: { ticket: CONNECT_TICKET },
            expires_in: 300
          },
          { status: 201 }
        )
      );
    }),
    http.post(`${base}/complete`, async ({ request }) => {
      await record(request);
      return (
        mock.completeResponse?.() ??
        HttpResponse.json({
          id: "cac_abc123",
          connection: "google-oauth2",
          access_type: "offline",
          scopes: ["openid", "profile", "email"],
          created_at: "2025-01-01T00:00:00.000Z",
          expires_at: "2026-01-01T00:00:00.000Z"
        })
      );
    }),
    http.get(`${base}/accounts`, async ({ request }) => {
      await record(request);
      if (mock.listResponse) return mock.listResponse();
      if (mock.pages) {
        const page = mock.pages[Math.min(listIndex++, mock.pages.length - 1)];
        return page instanceof Response ? page : HttpResponse.json(page);
      }
      return HttpResponse.json({ accounts: mock.accounts });
    }),
    http.delete(`${base}/accounts/:id`, async ({ request, params }) => {
      await record(request);
      const id = String(params.id);
      const custom = mock.deleteResponse?.(id);
      if (custom) return custom;
      mock.deleted.push(id);
      return new HttpResponse(null, { status: 204 });
    })
  );
  return mock;
}

export interface TokenCounters {
  /** Refresh-token grants for the My Account API (audience ending in `/me/`). */
  myAccountRefreshes: TokenEndpointCall[];
  /** Federated connection token exchanges. */
  exchanges: TokenEndpointCall[];
  /** All the other token requests (login, refresh of the main audience). */
  others: TokenEndpointCall[];
}

export interface GrantOptions {
  /** The My Account refresh answers with a new refresh token. */
  rotateRefreshToken?: boolean;
  /** `expires_in` of the My Account token (default 600). */
  expiresIn?: number;
  /** `expires_in` of the connection token (default 3600). */
  connectionExpiresIn?: number;
  /** `token_type` of the My Account token (default `Bearer`). */
  tokenType?: string;
  /** The login answer has no refresh token. */
  omitRefreshToken?: boolean;
  /** Characters added to each connection token, to make the session cookie span several chunks. */
  connectionTokenPadding?: number;
  /** The connection token exchange fails with this OAuth error. */
  exchangeError?: { error: string; error_description: string; status?: number };
}

// The default token response of each tenant mock, kept so a test never wraps the wrapper of an
// earlier one.
const defaultAnswers = new WeakMap<FlowServer, FlowServer["tokenResponse"]>();

/**
 * Makes the tenant token endpoint answer the grants of these flows, on top of its default login
 * answer:
 * - refresh for the My Account API: a token whose `scope` is the scope asked for, with a new
 *   refresh token when `rotateRefreshToken` is set
 * - the federated connection token exchange: `connection-token-<n>-<connection>[-<hint>]`
 * The returned object can be changed between requests (`counters.options`).
 */
export function answerConnectedAccountGrants(
  tenant: FlowServer,
  initial: GrantOptions = {}
): TokenCounters & { options: GrantOptions } {
  if (!defaultAnswers.has(tenant))
    defaultAnswers.set(tenant, tenant.tokenResponse);
  const login = defaultAnswers.get(tenant)!;
  const counters: TokenCounters & { options: GrantOptions } = {
    myAccountRefreshes: [],
    exchanges: [],
    others: [],
    options: { ...initial }
  };
  let refreshes = 0;
  let exchanges = 0;
  tenant.tokenResponse = async (call) => {
    const { options } = counters;
    const grant = call.body.get("grant_type");
    const audience = call.body.get("audience") ?? "";
    if (grant === "refresh_token" && audience.endsWith("/me/")) {
      counters.myAccountRefreshes.push(call);
      refreshes += 1;
      return {
        access_token: `my-account-token-${refreshes}`,
        token_type: options.tokenType ?? "Bearer",
        expires_in: options.expiresIn ?? 600,
        scope: call.body.get("scope") ?? "",
        ...(options.rotateRefreshToken && {
          refresh_token: `refresh-token-rotated-${refreshes}`
        })
      };
    }
    if (grant === TOKEN_EXCHANGE_GRANT) {
      counters.exchanges.push(call);
      exchanges += 1;
      if (options.exchangeError) {
        const { status, ...body } = options.exchangeError;
        return Response.json(body, { status: status ?? 400 });
      }
      const hint = call.body.get("login_hint");
      const padding = options.connectionTokenPadding
        ? `.${randomBytes(Math.ceil(options.connectionTokenPadding / 2)).toString("hex")}`
        : "";
      return {
        access_token: `connection-token-${exchanges}-${call.body.get("connection")}${hint ? `-${hint}` : ""}${padding}`,
        token_type: "Bearer",
        expires_in: options.connectionExpiresIn ?? 3600
      };
    }
    counters.others.push(call);
    const answer = await login(call);
    if (options.omitRefreshToken && !(answer instanceof Response)) {
      const { refresh_token: _dropped, ...rest } = answer;
      return rest;
    }
    return answer;
  };
  return counters;
}

/**
 * A logged-in browser with the My Account API and the token grants mocked: the setup of most
 * tests of connected accounts and connection tokens.
 */
export async function startSession(
  tenant: FlowServer,
  options: {
    client?: Partial<Auth0ClientOptions>;
    grants?: GrantOptions;
    loginQuery?: Record<string, string>;
  } = {}
) {
  const myAccount = mockMyAccountApi(tenant);
  const grants = answerConnectedAccountGrants(tenant, options.grants);
  const client = createClient({
    enableConnectAccountEndpoint: true,
    ...options.client
  });
  const browser = new Browser(client);
  const loggedIn = await login(browser, { query: options.loginQuery });
  return { client, browser, myAccount, grants, loggedIn };
}

/**
 * Calls an API that takes `req` and `res` (the middleware and Pages Router form) with the
 * browser's cookies, and keeps the cookies it wrote in the browser, also when it throws.
 */
export async function withBrowser<T>(
  browser: Browser,
  fn: (req: NextRequest, res: NextResponse) => Promise<T>
): Promise<{ result: T; res: NextResponse }> {
  const req = browser.request("/api/test");
  const res = NextResponse.next();
  try {
    return { result: await fn(req, res), res };
  } finally {
    browser.apply(res);
  }
}

/** The error a promise rejects with. */
export async function rejection(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error("The call did not reject.");
}

/**
 * A Pages Router request and response (Node `IncomingMessage` and `ServerResponse`) carrying the
 * cookies of the browser. `apply()` keeps the `Set-Cookie` the call wrote in the browser.
 */
export function pagesRouterPair(browser: Browser) {
  const req = new IncomingMessage(new Socket());
  req.headers = { cookie: browser.cookieHeader, host: "localhost:3000" };
  req.url = "/api/test";
  req.method = "GET";
  const res = new ServerResponse(req);
  return {
    req: req as never,
    res: res as never,
    setCookies(): string[] {
      const value = res.getHeader("set-cookie");
      return value === undefined ? [] : [value].flat().map(String);
    },
    apply() {
      const headers = new Headers();
      for (const cookie of this.setCookies())
        headers.append("set-cookie", cookie);
      browser.apply(new Response(null, { headers }));
    }
  };
}

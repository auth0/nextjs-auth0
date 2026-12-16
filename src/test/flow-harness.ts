import { NextRequest, NextResponse } from "next/server.js";
import { parseSetCookie, type ResponseCookie } from "@edge-runtime/cookies";
import * as jose from "jose";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import { afterAll, afterEach, beforeAll, beforeEach, vi } from "vitest";

import { Auth0Client } from "../server/client.js";
import type { Auth0ClientOptions } from "../server/types/options.js";

/**
 * Black-box flow tests: a real `Auth0Client` is driven through `client.middleware(request)`, and
 * only HTTP is mocked (MSW): discovery, the key list and the token endpoint of the tenant.
 * `Browser` plays the browser: it sends the cookies it holds and keeps the ones it is given.
 */

export const FLOW = {
  clientId: "test-client-id",
  clientSecret: "test-client-secret",
  secret: "a".repeat(64),
  appBaseUrl: "http://localhost:3000",
  sub: "auth0|user_1",
  sid: "sid_1",
  kid: "test-key-1"
} as const;

export const SESSION_COOKIE = "__session";

// Every variable the SDK reads, cleared so the host's environment cannot change a test.
const ENV_PREFIXES = ["AUTH0_", "NEXT_PUBLIC_", "APP_BASE_URL"];

export interface TokenEndpointCall {
  body: URLSearchParams;
  headers: Headers;
}

// The engine caches discovery for the whole process, so every test gets a tenant host of its own
// (`flow-<n>.auth0.com`). The mock answers for any such host.
let tenantCounter = 0;
let currentDomain = "flow-0.auth0.com";
// Nonces `main` puts on the authorize URL, by PKCE challenge, so the default token response can
// echo the right one (the engine sends no nonce). Filled by `Browser` when it sees a redirect.
const noncesByChallenge = new Map<string, string>();

async function challengeOf(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  return Buffer.from(digest).toString("base64url");
}

export interface FlowServer {
  /** The tenant host of the current test (a new one for every test). */
  readonly domain: string;
  /** Its issuer, `https://<domain>/`. */
  readonly issuer: string;
  /** Another tenant host the mock also answers for (a second domain in resolver mode). */
  newDomain(): string;
  /** The MSW server; add per-test handlers with `server.use(...)`. */
  server: ReturnType<typeof setupServer>;
  /** Calls the token endpoint received since the last reset, oldest first. */
  tokenCalls: TokenEndpointCall[];
  /** Every request MSW saw, as `METHOD url`, oldest first. */
  requests: string[];
  /** Sign an ID token as the tenant would. */
  idToken(
    claims?: Record<string, unknown>,
    options?: { audience?: string; issuer?: string; expiresIn?: string }
  ): Promise<string>;
  /** The default token endpoint response; replace it to change what the tenant answers. */
  tokenResponse: (
    call: TokenEndpointCall
  ) =>
    | Promise<Record<string, unknown> | Response>
    | Record<string, unknown>
    | Response;
  /** Extra fields for the discovery document. */
  metadata: Record<string, unknown>;
  /** Claims added to the ID token the default token response signs (`login` sets `nonce` on `main`). */
  idTokenClaims: Record<string, unknown>;
}

/**
 * Starts the tenant mock for a test file. Call once at the top level of a test file.
 */
export function setupFlowServer(): FlowServer {
  let keyPair: jose.GenerateKeyPairResult;
  const flow: FlowServer = {
    get domain() {
      return currentDomain;
    },
    get issuer() {
      return `https://${currentDomain}/`;
    },
    newDomain: () => `flow-${++tenantCounter}.auth0.com`,
    server: undefined as never,
    tokenCalls: [],
    requests: [],
    metadata: {},
    idTokenClaims: {},
    tokenResponse: async ({ body }) => {
      const verifier = body.get("code_verifier");
      const nonce = verifier
        ? noncesByChallenge.get(await challengeOf(verifier))
        : undefined;
      return {
        access_token: "access-token-1",
        id_token: await flow.idToken({
          ...(nonce && { nonce }),
          ...flow.idTokenClaims
        }),
        token_type: "Bearer",
        expires_in: 86400,
        scope: "openid profile email offline_access",
        refresh_token: "refresh-token-1"
      };
    },
    idToken: async (claims = {}, options = {}) =>
      new jose.SignJWT({ sub: FLOW.sub, sid: FLOW.sid, ...claims })
        .setProtectedHeader({ alg: "RS256", kid: FLOW.kid })
        .setIssuer(options.issuer ?? flow.issuer)
        .setAudience(options.audience ?? FLOW.clientId)
        .setIssuedAt()
        .setExpirationTime(options.expiresIn ?? "1h")
        .sign(keyPair.privateKey)
  };

  const escapeRegExp = (text: string) =>
    text.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
  const onTenant = (path: string) =>
    new RegExp(`^https://flow-\\d+\\.auth0\\.com${escapeRegExp(path)}$`);
  const issuerOf = (request: Request) =>
    `https://${new URL(request.url).host}/`;
  const hostOf = (request: Request) => new URL(request.url).host;

  const defaultTokenResponse = flow.tokenResponse;

  flow.server = setupServer(
    http.get(onTenant("/.well-known/openid-configuration"), ({ request }) => {
      const host = hostOf(request);
      return HttpResponse.json({
        issuer: issuerOf(request),
        authorization_endpoint: `https://${host}/authorize`,
        token_endpoint: `https://${host}/oauth/token`,
        end_session_endpoint: `https://${host}/oidc/logout`,
        revocation_endpoint: `https://${host}/oauth/revoke`,
        userinfo_endpoint: `https://${host}/userinfo`,
        jwks_uri: `https://${host}/.well-known/jwks.json`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        ...flow.metadata
      });
    }),
    http.get(onTenant("/.well-known/jwks.json"), async () => {
      const jwk = await jose.exportJWK(keyPair.publicKey);
      return HttpResponse.json({
        keys: [{ ...jwk, kid: FLOW.kid, alg: "RS256", use: "sig" }]
      });
    }),
    http.post(onTenant("/oauth/token"), async ({ request }) => {
      const body = new URLSearchParams(await request.clone().text());
      const call = { body, headers: request.headers };
      flow.tokenCalls.push(call);
      const result = await flow.tokenResponse(call);
      return result instanceof Response ? result : HttpResponse.json(result);
    }),
    http.post(onTenant("/oauth/revoke"), () => new HttpResponse(null))
  );

  beforeAll(async () => {
    keyPair = await jose.generateKeyPair("RS256");
    flow.server.listen({ onUnhandledRequest: "error" });
    flow.server.events.on("request:start", ({ request }) => {
      flow.requests.push(`${request.method} ${request.url}`);
    });
  });
  beforeEach(() => {
    flow.idTokenClaims = {};
    flow.tokenResponse = defaultTokenResponse;
    currentDomain = flow.newDomain();
    flow.tokenCalls.length = 0;
    flow.requests.length = 0;
    flow.metadata = {};
  });
  afterEach(() => flow.server.resetHandlers());
  afterAll(() => flow.server.close());
  return flow;
}

/**
 * Clears the SDK's environment variables before each test and restores them after. Call once at
 * the top level of a test file.
 */
export function isolateEnvironment() {
  beforeEach(() => {
    for (const name of Object.keys(process.env)) {
      if (ENV_PREFIXES.some((prefix) => name.startsWith(prefix))) {
        vi.stubEnv(name, undefined as never);
        delete process.env[name];
      }
    }
  });
  afterEach(() => vi.unstubAllEnvs());
}

export function createClient(options: Partial<Auth0ClientOptions> = {}) {
  return new Auth0Client({
    domain: currentDomain,
    clientId: FLOW.clientId,
    clientSecret: FLOW.clientSecret,
    secret: FLOW.secret,
    appBaseUrl: FLOW.appBaseUrl,
    ...options
  });
}

export interface BrowserRequest {
  method?: string;
  headers?: Record<string, string>;
  body?: BodyInit | Record<string, unknown>;
}

/**
 * A browser: sends the cookies it holds, and applies the `Set-Cookie` of every response.
 */
export class Browser {
  readonly cookies = new Map<string, string>();

  /**
   * @param basePath the app's Next.js `basePath`; requests carry it in the path and in
   *   `nextUrl.basePath`, as in middleware.
   */
  constructor(
    readonly client: Auth0Client,
    readonly baseUrl: string = FLOW.appBaseUrl,
    readonly basePath: string = ""
  ) {}

  /** The `Cookie` header it would send now. */
  get cookieHeader(): string {
    return [...this.cookies]
      .map(([name, value]) => `${name}=${encodeURIComponent(value)}`)
      .join("; ");
  }

  /** Builds the request it would send, without sending it. */
  request(pathOrUrl: string, init: BrowserRequest = {}): NextRequest {
    const headers = new Headers(init.headers);
    if (this.cookies.size && !headers.has("cookie")) {
      headers.set("cookie", this.cookieHeader);
    }
    let body: BodyInit | undefined;
    if (init.body !== undefined) {
      if (
        typeof init.body === "string" ||
        init.body instanceof URLSearchParams ||
        init.body instanceof FormData
      ) {
        body = init.body;
      } else {
        body = JSON.stringify(init.body);
        if (!headers.has("content-type")) {
          headers.set("content-type", "application/json");
        }
      }
    }
    const url = new URL(pathOrUrl, this.baseUrl);
    if (this.basePath && !/^https?:/.test(pathOrUrl)) {
      url.pathname = `${this.basePath}${url.pathname}`;
    }
    return new NextRequest(url, {
      method: init.method ?? "GET",
      headers,
      body,
      ...(this.basePath && { nextConfig: { basePath: this.basePath } })
    });
  }

  /** Sends a request through the middleware and keeps the cookies it sets. */
  async fetch(
    pathOrUrl: string,
    init: BrowserRequest = {}
  ): Promise<NextResponse> {
    const res = await this.client.middleware(this.request(pathOrUrl, init));
    this.apply(res);
    return res;
  }

  get(path: string, headers?: Record<string, string>) {
    return this.fetch(path, { headers });
  }

  post(
    path: string,
    body?: BrowserRequest["body"],
    headers?: Record<string, string>
  ) {
    return this.fetch(path, { method: "POST", body, headers });
  }

  /** Applies the `Set-Cookie` headers of a response, as a browser would. */
  apply(res: Response) {
    const location = res.headers.get("location");
    if (location) {
      const target = new URL(location, this.baseUrl);
      const challenge = target.searchParams.get("code_challenge");
      const nonce = target.searchParams.get("nonce");
      if (challenge && nonce) noncesByChallenge.set(challenge, nonce);
    }
    for (const header of res.headers.getSetCookie()) {
      const cookie = parseSetCookie(header);
      if (!cookie) continue;
      const expired =
        cookie.maxAge === 0 ||
        (cookie.expires !== undefined &&
          new Date(cookie.expires).getTime() <= Date.now());
      if (expired || !cookie.value) {
        this.cookies.delete(cookie.name);
      } else {
        this.cookies.set(cookie.name, cookie.value);
      }
    }
  }

  /** Names of the cookies it holds, sorted. */
  get cookieNames(): string[] {
    return [...this.cookies.keys()].sort();
  }

  /** The cookies it holds whose names start with the prefix, by name. */
  cookiesWithPrefix(prefix: string): Record<string, string> {
    return Object.fromEntries(
      [...this.cookies].filter(([name]) => name.startsWith(prefix))
    );
  }
}

/** The `Set-Cookie` of a response, parsed, by name (the last one wins). */
export function setCookies(res: Response): Record<string, ResponseCookie> {
  const out: Record<string, ResponseCookie> = {};
  for (const header of res.headers.getSetCookie()) {
    const cookie = parseSetCookie(header);
    if (cookie) out[cookie.name] = cookie;
  }
  return out;
}

/**
 * The names of the cookies a response deletes (an empty value, `Max-Age=0` or a past `Expires`).
 * `setCookies` leaves these out.
 */
export function deletedCookies(res: Response): string[] {
  return res.headers
    .getSetCookie()
    .map((header) => parseSetCookie(header))
    .filter(
      (cookie): cookie is ResponseCookie =>
        !!cookie &&
        (!cookie.value ||
          cookie.maxAge === 0 ||
          (cookie.expires !== undefined &&
            new Date(cookie.expires).getTime() <= Date.now()))
    )
    .map((cookie) => cookie.name);
}

/** The URL a redirect response points to. */
export function locationOf(res: Response): URL {
  const location = res.headers.get("location");
  if (!location) throw new Error(`No Location header (status ${res.status})`);
  return new URL(location);
}

/**
 * Runs a full login in the browser: `/auth/login`, then `/auth/callback` with the `state` the
 * login produced. Returns both responses. The token endpoint answers with `flow.tokenResponse`.
 */
export async function login(
  browser: Browser,
  options: {
    query?: Record<string, string>;
    callbackQuery?: Record<string, string>;
  } = {}
) {
  const query = new URLSearchParams(options.query).toString();
  const loginRes = await browser.get(`/auth/login${query ? `?${query}` : ""}`);
  const authorizeUrl = locationOf(loginRes);
  const state = authorizeUrl.searchParams.get("state");
  const callbackParams = new URLSearchParams({
    code: "auth-code-1",
    ...(state ? { state } : {}),
    ...options.callbackQuery
  });
  const callbackRes = await browser.get(`/auth/callback?${callbackParams}`);
  return { loginRes, authorizeUrl, state, callbackRes };
}

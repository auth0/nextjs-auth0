import { NextRequest } from "next/server.js";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi
} from "vitest";

import { getDefaultRoutes } from "../test/defaults.js";
import { generateSecret } from "../test/utils.js";
import type { SessionData } from "../types/index.js";
import { AuthClient } from "./auth-client.js";
import { decrypt, encrypt } from "./cookies.js";
import { StatelessSessionStore } from "./session/stateless-session-store.js";
import { TransactionStore } from "./transaction-store.js";

const DEFAULT = {
  domain: "auth0.local",
  clientId: "test-client-id",
  clientSecret: "test-client-secret",
  appBaseUrl: "http://localhost:3000",
  sub: "test-user-id",
  sid: "test-session-id",
  accessToken: "test-access-token",
  refreshToken: "test-refresh-token"
};

const ISSUER = `https://${DEFAULT.domain}/`;
const MY_ORG_AUDIENCE = `${ISSUER}my-org/`;
const MY_ACCOUNT_AUDIENCE = `${ISSUER}me/`;
const API_AUDIENCE = "https://api.example.com/";
const MY_ORG_REQUESTED_SCOPE =
  "openid profile email offline_access read:my_org:domains create:my_org:domains delete:my_org:domains";
const MY_ORG_GRANTED_SCOPE =
  "openid profile email offline_access read:my_org:domains create:my_org:domains";

const authorizationServerMetadata = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}authorize`,
  token_endpoint: `${ISSUER}oauth/token`,
  jwks_uri: `${ISSUER}.well-known/jwks.json`,
  response_types_supported: ["code"],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256"]
};

const tokenRequests: URLSearchParams[] = [];

const server = setupServer(
  http.get(`${ISSUER}.well-known/openid-configuration`, () =>
    HttpResponse.json(authorizationServerMetadata)
  ),
  http.post(`${ISSUER}oauth/token`, async ({ request }) => {
    const body = new URLSearchParams(await request.text());
    tokenRequests.push(body);
    return HttpResponse.json({
      token_type: "Bearer",
      access_token: "at_refreshed",
      scope: "openid profile email offline_access read:my_org:domains",
      expires_in: 3600
    });
  })
);

beforeAll(() => {
  server.listen({ onUnhandledRequest: "error" });
});

afterEach(() => {
  server.resetHandlers();
  tokenRequests.length = 0;
});

afterAll(() => {
  server.close();
});

async function createClient(
  options: Partial<ConstructorParameters<typeof AuthClient>[0]> = {}
) {
  const secret = await generateSecret(32);
  const authClient = new AuthClient({
    transactionStore: new TransactionStore({ secret }),
    sessionStore: new StatelessSessionStore({ secret }),
    domain: DEFAULT.domain,
    clientId: DEFAULT.clientId,
    clientSecret: DEFAULT.clientSecret,
    secret,
    appBaseUrl: DEFAULT.appBaseUrl,
    routes: getDefaultRoutes(),
    authorizationParameters: {
      audience: API_AUDIENCE,
      scope: {
        [API_AUDIENCE]: "openid profile email offline_access read:items",
        [MY_ORG_AUDIENCE]: MY_ORG_REQUESTED_SCOPE
      }
    },
    ...options
  });
  return { authClient, secret };
}

function createSession(myOrgExpiresAt: number): SessionData {
  const now = Math.floor(Date.now() / 1000);
  return {
    user: { sub: DEFAULT.sub },
    tokenSet: {
      accessToken: DEFAULT.accessToken,
      scope: "openid profile email offline_access read:items",
      requestedScope: "openid profile email offline_access read:items",
      audience: API_AUDIENCE,
      refreshToken: DEFAULT.refreshToken,
      expiresAt: now + 3600
    },
    accessTokens: [
      {
        accessToken: "at_my_org",
        scope: MY_ORG_GRANTED_SCOPE,
        requestedScope: MY_ORG_REQUESTED_SCOPE,
        audience: MY_ORG_AUDIENCE,
        expiresAt: myOrgExpiresAt
      }
    ],
    internal: { sid: DEFAULT.sid, createdAt: now }
  };
}

async function request(
  secret: string,
  session: SessionData | null,
  query = ""
): Promise<NextRequest> {
  const headers = new Headers();
  if (session) {
    const cookie = await encrypt(
      session,
      secret,
      Math.floor(Date.now() / 1000) + 3600
    );
    headers.append("cookie", `__session=${cookie}`);
  }
  return new NextRequest(
    new URL(`/auth/access-token/scope${query}`, DEFAULT.appBaseUrl),
    { method: "GET", headers }
  );
}

describe("GET /auth/access-token/scope", () => {
  it("returns 401 without a session", async () => {
    const { authClient, secret } = await createClient();

    const response = await authClient.handler(
      await request(secret, null, `?audience=${MY_ORG_AUDIENCE}`)
    );

    expect(response.status).toBe(401);
    expect((await response.json()).error.code).toBe("missing_session");
  });

  it("returns the granted scope of the stored token without the token", async () => {
    const { authClient, secret } = await createClient();
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);

    const response = await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent(MY_ORG_AUDIENCE)}`
      )
    );

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body).toEqual({
      audience: MY_ORG_AUDIENCE,
      scope: MY_ORG_GRANTED_SCOPE,
      expires_at: session.accessTokens![0].expiresAt
    });
    expect(JSON.stringify(body)).not.toContain("at_my_org");
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(tokenRequests).toHaveLength(0);
  });

  it("is not affected by a newer ID token from another audience", async () => {
    const { authClient, secret } = await createClient();
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);
    session.user = { sub: DEFAULT.sub, aud: DEFAULT.clientId };

    const response = await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent(MY_ORG_AUDIENCE)}`
      )
    );

    expect((await response.json()).scope).toBe(MY_ORG_GRANTED_SCOPE);
  });

  it("returns the default audience scope when no audience is passed", async () => {
    const { authClient, secret } = await createClient();
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);

    const response = await authClient.handler(await request(secret, session));

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      audience: API_AUDIENCE,
      scope: "openid profile email offline_access read:items",
      expires_at: session.tokenSet.expiresAt
    });
  });

  it("rejects an audience that is not configured", async () => {
    const { authClient, secret } = await createClient();
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);

    const response = await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent("https://other.example.com/")}`
      )
    );

    expect(response.status).toBe(400);
    expect((await response.json()).error.code).toBe("invalid_audience");
    expect(tokenRequests).toHaveLength(0);
  });

  it("accepts the My Account audience", async () => {
    const { authClient, secret } = await createClient();
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);

    const response = await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent(MY_ACCOUNT_AUDIENCE)}`
      )
    );

    expect(response.status).toBe(200);
    expect((await response.json()).audience).toBe(MY_ACCOUNT_AUDIENCE);
    expect(tokenRequests).toHaveLength(1);
    expect(tokenRequests[0].get("audience")).toBe(MY_ACCOUNT_AUDIENCE);
  });

  it("refreshes an expired token and stores it without returning it", async () => {
    const { authClient, secret } = await createClient();
    const session = createSession(Math.floor(Date.now() / 1000) - 60);

    const response = await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent(MY_ORG_AUDIENCE)}`
      )
    );

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.scope).toBe(
      "openid profile email offline_access read:my_org:domains"
    );
    expect(JSON.stringify(body)).not.toContain("at_refreshed");
    expect(tokenRequests).toHaveLength(1);
    expect(tokenRequests[0].get("grant_type")).toBe("refresh_token");
    expect(tokenRequests[0].get("audience")).toBe(MY_ORG_AUDIENCE);

    const cookie = response.cookies.get("__session");
    const { payload } = (await decrypt<SessionData>(cookie!.value, secret))!;
    expect(
      payload.accessTokens?.find((t) => t.audience === MY_ORG_AUDIENCE)
        ?.accessToken
    ).toBe("at_refreshed");
  });

  it("is available when the access token endpoint is disabled", async () => {
    const { authClient, secret } = await createClient({
      enableAccessTokenEndpoint: false
    });
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);

    const response = await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent(MY_ORG_AUDIENCE)}`
      )
    );

    expect(response.status).toBe(200);
    expect((await response.json()).scope).toBe(MY_ORG_GRANTED_SCOPE);
  });

  it("is not routed when disabled", async () => {
    const { authClient, secret } = await createClient({
      enableAccessTokenScopeEndpoint: false
    });
    const spy = vi.spyOn(authClient, "handleAccessTokenScope");
    const session = createSession(Math.floor(Date.now() / 1000) + 3600);

    await authClient.handler(
      await request(
        secret,
        session,
        `?audience=${encodeURIComponent(MY_ORG_AUDIENCE)}`
      )
    );

    expect(spy).not.toHaveBeenCalled();
  });
});

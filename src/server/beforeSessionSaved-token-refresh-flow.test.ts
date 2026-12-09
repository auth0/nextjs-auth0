import { NextRequest } from "next/server.js";
import * as jose from "jose";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import * as oauth from "oauth4webapi";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { getDefaultRoutes } from "../test/defaults.js";
import { generateSecret } from "../test/utils.js";
import { SessionData } from "../types/index.js";
import { mergePopupTokenIntoSession } from "../utils/session-helpers.js";
import { AuthClient } from "./auth-client.js";
import { decrypt, encrypt } from "./cookies.js";
import { StatelessSessionStore } from "./session/stateless-session-store.js";
import { TransactionStore } from "./transaction-store.js";

/**
 * Test suite for the beforeSessionSaved hook.
 */

// Test constants
const domain = "guabu.us.auth0.com";
const clientId = "client_123";
const clientSecret = "client-secret";
const appBaseUrl = "https://example.com";
const accessToken = "at_123";
const refreshToken = "rt_123";
const sub = "user_123";
const sid = "auth0-sid";
const alg = "RS256";

// Generate key pair for token signing
let keyPair: jose.GenerateKeyPairResult;

// OIDC Discovery metadata
const discoveryMetadata = {
  issuer: `https://${domain}/`,
  authorization_endpoint: `https://${domain}/authorize`,
  token_endpoint: `https://${domain}/oauth/token`,
  userinfo_endpoint: `https://${domain}/userinfo`,
  jwks_uri: `https://${domain}/.well-known/jwks.json`,
  end_session_endpoint: `https://${domain}/oidc/logout`
};

/**
 * MSW handlers for OAuth2 endpoints.
 * These are declarative and can be customized per test using server.use()
 */
const handlers = [
  // OIDC Discovery Endpoint
  http.get(`https://${domain}/.well-known/openid-configuration`, () => {
    return HttpResponse.json(discoveryMetadata);
  }),

  // JWKS Endpoint
  http.get(`https://${domain}/.well-known/jwks.json`, async () => {
    const jwk = await jose.exportJWK(keyPair.publicKey);
    return HttpResponse.json({ keys: [jwk] });
  }),

  // Token Exchange Endpoint
  http.post(
    `https://${domain}/oauth/token`,
    async ({ request }: { request: Request }) => {
      const body = await request.formData();
      const grantType = body.get("grant_type");

      // Authorization code grant (login flow)
      if (grantType === "authorization_code") {
        const idTokenJwt = await new jose.SignJWT({
          sub,
          sid,
          nonce: "nonce-value",
          auth_time: Math.floor(Date.now() / 1000),
          iss: discoveryMetadata.issuer,
          aud: clientId
        })
          .setProtectedHeader({ alg })
          .setIssuedAt()
          .setExpirationTime("1h")
          .sign(keyPair.privateKey);

        return HttpResponse.json({
          access_token: accessToken,
          refresh_token: refreshToken,
          id_token: idTokenJwt,
          token_type: "Bearer",
          expires_in: 86400
        } as oauth.TokenEndpointResponse);
      }

      // Refresh token grant (token refresh)
      if (grantType === "refresh_token") {
        const newAccessToken = "at_new_refreshed";
        const idTokenJwt = await new jose.SignJWT({
          sub,
          sid,
          auth_time: Math.floor(Date.now() / 1000),
          iss: discoveryMetadata.issuer,
          aud: clientId
        })
          .setProtectedHeader({ alg })
          .setIssuedAt()
          .setExpirationTime("1h")
          .sign(keyPair.privateKey);

        return HttpResponse.json({
          access_token: newAccessToken,
          refresh_token: refreshToken,
          id_token: idTokenJwt,
          token_type: "Bearer",
          expires_in: 86400
        } as oauth.TokenEndpointResponse);
      }

      // Unknown grant type
      return HttpResponse.json(
        { error: "unsupported_grant_type" } as oauth.OAuth2Error,
        { status: 400 }
      );
    }
  )
];

// Setup MSW server for all tests in this suite
const server = setupServer(...handlers);

describe("AuthClient - beforeSessionSaved hook", async () => {
  beforeAll(async () => {
    // Initialize key pair and start MSW server
    keyPair = await jose.generateKeyPair(alg);
    server.listen();
  });

  afterEach(() => {
    // Reset any custom handlers added in individual tests
    server.resetHandlers();
  });

  afterAll(() => {
    // Clean up MSW server
    server.close();
  });

  it("should call beforeSessionSaved with updated tokens after token refresh (handleAccessToken)", async () => {
    const currentAccessToken = "at_old";
    const newAccessToken = "at_new_refreshed";

    const secret = await generateSecret(32);
    const transactionStore = new TransactionStore({
      secret
    });
    const sessionStore = new StatelessSessionStore({
      secret
    });

    // Track what the hook receives
    let hookReceivedAccessToken: string | undefined;
    let hookReceivedSession: SessionData | undefined;

    const authClient = new AuthClient({
      transactionStore,
      sessionStore,

      domain: domain,
      clientId: clientId,
      clientSecret: clientSecret,

      secret,
      appBaseUrl: appBaseUrl,

      routes: getDefaultRoutes(),

      beforeSessionSaved: async (session) => {
        // Capture what the hook receives
        hookReceivedAccessToken = session.tokenSet?.accessToken;
        hookReceivedSession = session;

        // Hook can modify the session
        return {
          ...session,
          user: {
            ...session.user,
            enriched: true
          }
        };
      }
    });

    // Create an expired session that needs token refresh
    const expiresAt = Math.floor(Date.now() / 1000) - 10 * 24 * 60 * 60; // expired 10 days ago
    const originalSession: SessionData = {
      user: {
        sub: sub,
        name: "John Doe",
        email: "john@example.com",
        picture: "https://example.com/john.jpg"
      },
      tokenSet: {
        accessToken: currentAccessToken,
        scope: "openid profile email",
        refreshToken: refreshToken,
        expiresAt
      },
      internal: {
        sid: sid,
        createdAt: Math.floor(Date.now() / 1000)
      }
    };

    const maxAge = 60 * 60; // 1 hour
    const expiration = Math.floor(Date.now() / 1000 + maxAge);
    const sessionCookie = await encrypt(originalSession, secret, expiration);
    const headers = new Headers();
    headers.append("cookie", `__session=${sessionCookie}`);
    const request = new NextRequest(new URL("/auth/access-token", appBaseUrl), {
      method: "GET",
      headers
    });

    const response = await authClient.handleAccessToken(request);

    // Verify the response
    expect(response.status).toEqual(200);
    const responseBody = await response.json();
    expect(responseBody.token).toEqual(newAccessToken);

    // The hook should have received the UPDATED access token (not the old one)
    expect(hookReceivedAccessToken).toEqual(newAccessToken);
    expect(hookReceivedAccessToken).not.toEqual(currentAccessToken);

    // The hook should have received the complete updated session
    expect(hookReceivedSession?.tokenSet?.accessToken).toEqual(newAccessToken);
    expect(hookReceivedSession?.tokenSet?.refreshToken).toEqual(refreshToken);

    // Verify the session cookie is updated with hook modifications
    const updatedSessionCookie = response.cookies.get("__session");
    const { payload: updatedSession } = (await decrypt<SessionData>(
      updatedSessionCookie!.value,
      secret
    )) as jose.JWTDecryptResult<SessionData>;

    // Hook modifications should be persisted
    expect(updatedSession.user).toEqual(
      expect.objectContaining({
        enriched: true
      })
    );

    // Updated token should be in final session
    expect(updatedSession.tokenSet.accessToken).toEqual(newAccessToken);
  });

  it("should pass the previous session to beforeSessionSaved so claims missing from the refreshed ID token can be carried over", async () => {
    const claim = "https://example.com/custom_claim";
    const secret = await generateSecret(32);

    let hookPreviousSession: SessionData | undefined;
    let hookSessionUser: SessionData["user"] | undefined;

    const authClient = new AuthClient({
      transactionStore: new TransactionStore({ secret }),
      sessionStore: new StatelessSessionStore({ secret }),

      domain: domain,
      clientId: clientId,
      clientSecret: clientSecret,

      secret,
      appBaseUrl: appBaseUrl,

      routes: getDefaultRoutes(),

      beforeSessionSaved: async (session, _idToken, previousSession) => {
        hookPreviousSession = previousSession;
        hookSessionUser = session.user;

        // restore the claim when the new ID token does not include it
        return {
          ...session,
          user: {
            ...session.user,
            [claim]: session.user[claim] ?? previousSession?.user[claim]
          }
        };
      }
    });

    const originalSession: SessionData = {
      user: {
        sub: sub,
        [claim]: ["custom"]
      },
      tokenSet: {
        accessToken: "at_old",
        scope: "openid profile email",
        refreshToken: refreshToken,
        expiresAt: Math.floor(Date.now() / 1000) - 10 * 24 * 60 * 60
      },
      internal: {
        sid: sid,
        createdAt: Math.floor(Date.now() / 1000)
      }
    };

    const expiration = Math.floor(Date.now() / 1000 + 60 * 60);
    const sessionCookie = await encrypt(originalSession, secret, expiration);
    const headers = new Headers();
    headers.append("cookie", `__session=${sessionCookie}`);
    const request = new NextRequest(new URL("/auth/access-token", appBaseUrl), {
      method: "GET",
      headers
    });

    const response = await authClient.handleAccessToken(request);
    expect(response.status).toEqual(200);

    // session.user was already replaced by the refreshed ID token (no claim)...
    expect(hookSessionUser?.[claim]).toBeUndefined();
    // ...but the previous session is available to the hook
    expect(hookPreviousSession?.user[claim]).toEqual(["custom"]);

    const { payload: updatedSession } = (await decrypt<SessionData>(
      response.cookies.get("__session")!.value,
      secret
    )) as jose.JWTDecryptResult<SessionData>;
    expect(updatedSession.user[claim]).toEqual(["custom"]);
  });

  describe("My Organization permissions claim on refresh", () => {
    const claim = "urn:auth0:my_org_current_user_permissions";

    const makeClient = async (
      beforeSessionSaved?: ConstructorParameters<
        typeof AuthClient
      >[0]["beforeSessionSaved"]
    ) => {
      const secret = await generateSecret(32);
      const authClient = new AuthClient({
        transactionStore: new TransactionStore({ secret }),
        sessionStore: new StatelessSessionStore({ secret }),
        domain,
        clientId,
        clientSecret,
        secret,
        appBaseUrl,
        routes: getDefaultRoutes(),
        beforeSessionSaved
      });
      return { authClient, secret };
    };

    const sessionWith = (user: SessionData["user"]): SessionData => ({
      user,
      tokenSet: {
        accessToken: "at_old",
        scope: "openid profile email",
        refreshToken,
        expiresAt: Math.floor(Date.now() / 1000) - 10 * 24 * 60 * 60
      },
      internal: { sid, createdAt: Math.floor(Date.now() / 1000) }
    });

    const refresh = async (
      authClient: AuthClient,
      secret: string,
      session: SessionData
    ) => {
      const cookie = await encrypt(
        session,
        secret,
        Math.floor(Date.now() / 1000 + 60 * 60)
      );
      const headers = new Headers();
      headers.append("cookie", `__session=${cookie}`);
      const response = await authClient.handleAccessToken(
        new NextRequest(new URL("/auth/access-token", appBaseUrl), { headers })
      );
      expect(response.status).toEqual(200);
      const { payload } = (await decrypt<SessionData>(
        response.cookies.get("__session")!.value,
        secret
      )) as jose.JWTDecryptResult<SessionData>;
      return payload;
    };

    it("keeps the stored claim when the refreshed ID token does not include it", async () => {
      const { authClient, secret } = await makeClient();
      const updated = await refresh(
        authClient,
        secret,
        sessionWith({ sub, [claim]: ["my_org:invite_members"] })
      );

      expect(updated.tokenSet.accessToken).toEqual("at_new_refreshed");
      expect(updated.user[claim]).toEqual(["my_org:invite_members"]);
    });

    it("keeps an empty stored claim", async () => {
      const { authClient, secret } = await makeClient();
      const updated = await refresh(
        authClient,
        secret,
        sessionWith({ sub, [claim]: [] })
      );

      expect(updated.user[claim]).toEqual([]);
    });

    it("does not add the claim when the session never had it", async () => {
      const { authClient, secret } = await makeClient();
      const updated = await refresh(authClient, secret, sessionWith({ sub }));

      expect(updated.user[claim]).toBeUndefined();
    });

    it("keeps the stored claim when a beforeSessionSaved hook is configured, and the hook can still override it", async () => {
      let hookSessionClaim: unknown;
      const { authClient, secret } = await makeClient(async (session) => {
        hookSessionClaim = session.user[claim];
        return session;
      });
      const updated = await refresh(
        authClient,
        secret,
        sessionWith({ sub, [claim]: ["my_org:invite_members"] })
      );

      // the hook sees the preserved value and returns it
      expect(hookSessionClaim).toEqual(["my_org:invite_members"]);
      expect(updated.user[claim]).toEqual(["my_org:invite_members"]);

      const { authClient: overriding, secret: overridingSecret } =
        await makeClient(async (session) => ({
          ...session,
          user: { ...session.user, [claim]: ["overridden"] }
        }));
      const overridden = await refresh(
        overriding,
        overridingSecret,
        sessionWith({ sub, [claim]: ["my_org:invite_members"] })
      );
      expect(overridden.user[claim]).toEqual(["overridden"]);
    });

    it("uses the new claim when there is no previous session (login)", async () => {
      const { authClient } = await makeClient();
      const session = sessionWith({ sub, [claim]: ["from_new_id_token"] });

      const finalized = await authClient.finalizeSession(session, "id_token");

      expect(finalized.user[claim]).toEqual(["from_new_id_token"]);
    });

    it("keeps the stored claim when the new user has no org_id", async () => {
      const { authClient } = await makeClient();
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub, name: "no org id" }),
        "id_token",
        sessionWith({ sub, org_id: "org_a", [claim]: ["a"] })
      );

      expect(finalized.user[claim]).toEqual(["a"]);
    });

    it("uses the new claim when the organization differs (e.g. popup login for another org)", async () => {
      const { authClient } = await makeClient();
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub, org_id: "org_b", [claim]: [] }),
        "id_token",
        sessionWith({ sub, org_id: "org_a", [claim]: ["a:invite"] })
      );

      expect(finalized.user[claim]).toEqual([]);
    });

    it("does not carry the claim over to a different user", async () => {
      const { authClient } = await makeClient();
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub: "other_user" }),
        "id_token",
        sessionWith({ sub, [claim]: ["a:invite"] })
      );

      expect(finalized.user[claim]).toBeUndefined();
    });

    it("does not carry the claim over from a session created for a different domain", async () => {
      const { authClient } = await makeClient();
      const previous = sessionWith({ sub, [claim]: ["a:invite"] });
      previous.internal.mcd = {
        domain: "other.auth0.com",
        issuer: "https://other.auth0.com/"
      };
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub }),
        "id_token",
        previous
      );

      expect(finalized.user[claim]).toBeUndefined();
    });

    it("does not carry the claim over from a session with a different issuer", async () => {
      const { authClient } = await makeClient();
      const previous = sessionWith({ sub, [claim]: ["a:invite"] });
      previous.internal.mcd = {
        domain,
        issuer: "https://other.auth0.com/"
      };
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub }),
        "id_token",
        previous
      );

      expect(finalized.user[claim]).toBeUndefined();
    });

    it("keeps the claim when the session was created for the same domain and issuer", async () => {
      const { authClient } = await makeClient();
      const previous = sessionWith({ sub, [claim]: ["a:invite"] });
      previous.internal.mcd = {
        domain: authClient.domain,
        issuer: authClient.issuer
      };
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub }),
        "id_token",
        previous
      );

      expect(finalized.user[claim]).toEqual(["a:invite"]);
    });

    it("uses the new claim when the refreshed ID token carries it", async () => {
      const { authClient } = await makeClient();
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub, [claim]: ["new:permission"] }),
        "id_token",
        sessionWith({ sub, [claim]: ["old:permission"] })
      );

      expect(finalized.user[claim]).toEqual(["new:permission"]);
    });

    it("uses an empty new claim instead of the stored one", async () => {
      const { authClient } = await makeClient();
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub, [claim]: [] }),
        "id_token",
        sessionWith({ sub, [claim]: ["old:permission"] })
      );

      expect(finalized.user[claim]).toEqual([]);
    });

    describe("popup merge", () => {
      const popupFinalize = async (
        stored: SessionData["user"],
        popupClaims: SessionData["user"],
        storedMcd?: { domain: string; issuer: string }
      ) => {
        const { authClient } = await makeClient();
        const existing = sessionWith(stored);
        if (storedMcd) existing.internal.mcd = storedMcd;
        const previous = structuredClone(existing);
        mergePopupTokenIntoSession(
          existing,
          {
            access_token: "at_popup",
            token_type: "Bearer",
            expires_in: 3600,
            id_token: "id_token"
          } as oauth.TokenEndpointResponse,
          { audience: "https://api.example.com", scope: "openid" } as any,
          {
            iss: "https://example.auth0.com/",
            aud: "x",
            exp: 0,
            iat: 0,
            ...popupClaims
          } as oauth.IDToken,
          { domain: authClient.domain, issuer: authClient.issuer }
        );
        return authClient.finalizeSession(existing, "id_token", previous);
      };

      it("does not carry the claim onto another organization", async () => {
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub, org_id: "org_b" }
        );

        expect(finalized.user.org_id).toEqual("org_b");
        expect(finalized.user[claim]).toBeUndefined();
      });

      it("does not carry the claim onto another user", async () => {
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub: "other_user", org_id: "org_a" }
        );

        expect(finalized.user[claim]).toBeUndefined();
      });

      it("keeps the claim for the same user and organization", async () => {
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub, org_id: "org_a" }
        );

        expect(finalized.user[claim]).toEqual(["a:invite"]);
      });

      it("does not carry the claim from a session created for another issuer on the same host", async () => {
        const { authClient } = await makeClient();
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub, org_id: "org_a" },
          { domain: authClient.domain, issuer: `${authClient.issuer}other/` }
        );

        expect(finalized.user[claim]).toBeUndefined();
      });

      it("keeps the claim from a session created for the same domain and issuer", async () => {
        const { authClient } = await makeClient();
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub, org_id: "org_a" },
          { domain: authClient.domain, issuer: authClient.issuer }
        );

        expect(finalized.user[claim]).toEqual(["a:invite"]);
      });

      it("uses an explicit claim from the popup token even for another issuer", async () => {
        const { authClient } = await makeClient();
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub, org_id: "org_a", [claim]: [] },
          { domain: authClient.domain, issuer: `${authClient.issuer}other/` }
        );

        expect(finalized.user[claim]).toEqual([]);
      });

      it("uses the claim carried by the popup ID token", async () => {
        const finalized = await popupFinalize(
          { sub, org_id: "org_a", [claim]: ["a:invite"] },
          { sub, org_id: "org_b", [claim]: ["b:read"] }
        );

        expect(finalized.user[claim]).toEqual(["b:read"]);
      });
    });

    it("gives the hook its own copy of the retained permissions", async () => {
      const previous = sessionWith({ sub, [claim]: ["a", "b"] });
      const { authClient } = await makeClient(async (session) => {
        (session.user[claim] as string[]).splice(0, 1);
        return session;
      });

      const finalized = await authClient.finalizeSession(
        sessionWith({ sub }),
        "id_token",
        previous
      );

      expect(finalized.user[claim]).toEqual(["b"]);
      expect(previous.user[claim]).toEqual(["a", "b"]);
    });

    it("uses the new claim when the previous session did not have one", async () => {
      const { authClient } = await makeClient();
      const finalized = await authClient.finalizeSession(
        sessionWith({ sub, [claim]: ["from_new_id_token"] }),
        "id_token",
        sessionWith({ sub })
      );

      expect(finalized.user[claim]).toEqual(["from_new_id_token"]);
    });
  });
});

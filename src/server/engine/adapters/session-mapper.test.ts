import { describe, expect, it } from "vitest";

import type { SessionData } from "../../../types/index.js";
import {
  createSessionMapper,
  ENGINE_DEFAULT_AUDIENCE,
  sessionDomainOf
} from "./session-mapper.js";

const base = (): SessionData => ({
  user: { sub: "auth0|123", sid: "sid_1" },
  tokenSet: {
    accessToken: "at",
    expiresAt: 1000,
    scope: "openid profile"
  },
  internal: { sid: "sid_1", createdAt: 500 }
});

describe("sessionDomainOf", () => {
  it("is the host for an issuer at the root", () => {
    expect(sessionDomainOf("https://tenant.auth0.com/")).toBe(
      "tenant.auth0.com"
    );
  });

  it("keeps the port", () => {
    expect(sessionDomainOf("https://localhost:8443/")).toBe("localhost:8443");
  });

  it("keeps the path of an issuer that is not at the root of its host", () => {
    expect(sessionDomainOf("https://myorg.okta.com/oauth2/default")).toBe(
      "myorg.okta.com/oauth2/default"
    );
  });

  it("throws for a value that is not a URL", () => {
    expect(() => sessionDomainOf("not a url")).toThrow();
  });
});

describe("createSessionMapper", () => {
  describe("defaultAudienceKey", () => {
    it("is the engine's own key when no audience is configured", () => {
      expect(createSessionMapper({}).defaultAudienceKey).toBe(
        ENGINE_DEFAULT_AUDIENCE
      );
      expect(ENGINE_DEFAULT_AUDIENCE).toBe("default");
    });

    it("is the configured audience", () => {
      expect(
        createSessionMapper({ audience: "https://api.example.com" })
          .defaultAudienceKey
      ).toBe("https://api.example.com");
    });
  });

  describe("toStateData", () => {
    it("files the primary token first, under the engine's key when it has no audience", () => {
      const { toStateData } = createSessionMapper({});

      const state = toStateData(base());

      expect(state.tokenSets).toEqual([
        {
          accessToken: "at",
          expiresAt: 1000,
          scope: "openid profile",
          audience: "default"
        }
      ]);
    });

    it("files an audience-less primary token under the configured audience", () => {
      const { toStateData } = createSessionMapper({
        audience: "https://api.example.com"
      });

      expect(toStateData(base()).tokenSets[0].audience).toBe(
        "https://api.example.com"
      );
    });

    it("keeps an audience the primary token already has", () => {
      const { toStateData } = createSessionMapper({ audience: "https://a" });
      const session = base();
      session.tokenSet.audience = "https://per-login";

      expect(toStateData(session).tokenSets[0].audience).toBe(
        "https://per-login"
      );
    });

    it("treats an empty audience as none", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.tokenSet.audience = "";

      expect(toStateData(session).tokenSets[0].audience).toBe("default");
    });

    it("moves idToken and refreshToken from the token set to the session", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.tokenSet.idToken = "idt";
      session.tokenSet.refreshToken = "rt";

      const state = toStateData(session);

      expect(state.idToken).toBe("idt");
      expect(state.refreshToken).toBe("rt");
      expect(state.tokenSets[0]).not.toHaveProperty("idToken");
      expect(state.tokenSets[0]).not.toHaveProperty("refreshToken");
    });

    it("appends the other access tokens after the primary one", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.accessTokens = [
        {
          accessToken: "a2",
          audience: "https://two",
          expiresAt: 1,
          scope: "x"
        },
        {
          accessToken: "a3",
          audience: "https://three",
          expiresAt: 2,
          scope: "y"
        }
      ];

      const state = toStateData(session);

      expect(state.tokenSets.map((t) => t.accessToken)).toEqual([
        "at",
        "a2",
        "a3"
      ]);
    });

    it("renames `token_type` to the engine's `tokenType` on every entry", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      (session.tokenSet as unknown as Record<string, unknown>).token_type =
        "DPoP";
      session.accessTokens = [
        {
          accessToken: "a2",
          audience: "https://two",
          expiresAt: 1,
          scope: "x",
          token_type: "Bearer"
        } as never
      ];

      const state = toStateData(session);

      expect(state.tokenSets[0]).toMatchObject({ tokenType: "DPoP" });
      expect(state.tokenSets[0]).not.toHaveProperty("token_type");
      expect(state.tokenSets[1]).toMatchObject({ tokenType: "Bearer" });
    });

    it("keeps fields on a token entry that the engine does not read", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      (session.tokenSet as unknown as Record<string, unknown>).requestedScope =
        "a b";

      expect(toStateData(session).tokenSets[0]).toMatchObject({
        requestedScope: "a b"
      });
    });

    it("gives no token entries for a session saved without a token set", () => {
      const { toStateData } = createSessionMapper({});
      const session = { user: { sub: "x" }, internal: base().internal };

      const state = toStateData(session as unknown as SessionData);

      expect(state.tokenSets).toEqual([]);
      expect(state.idToken).toBeUndefined();
    });

    it("turns `internal.mcd` into the engine's `domain`", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.internal.mcd = {
        domain: "tenant.auth0.com",
        issuer: "https://tenant.auth0.com/"
      };

      const state = toStateData(session);

      expect(state.domain).toBe("tenant.auth0.com");
      expect(state.internal).not.toHaveProperty("mcd");
    });

    it("keeps the path of a path issuer in the engine's `domain`", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.internal.mcd = {
        domain: "myorg.okta.com",
        issuer: "https://myorg.okta.com/oauth2/default"
      };

      expect(toStateData(session).domain).toBe("myorg.okta.com/oauth2/default");
    });

    it("falls back to `mcd.domain` when the issuer cannot be read", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.internal.mcd = { domain: "tenant.auth0.com", issuer: "garbage" };

      expect(toStateData(session).domain).toBe("tenant.auth0.com");
    });

    it("sets no domain when the session has no mcd", () => {
      const { toStateData } = createSessionMapper({});

      expect(toStateData(base())).not.toHaveProperty("domain");
    });

    it("moves `internal.sessionExpiresAt` to the session", () => {
      const { toStateData } = createSessionMapper({});
      const session = base();
      session.internal.sessionExpiresAt = 9999;

      const state = toStateData(session);

      expect(state.sessionExpiresAt).toBe(9999);
      expect(state.internal).toEqual({ sid: "sid_1", createdAt: 500 });
    });

    it("passes custom fields through, on the session and in `internal`", () => {
      const { toStateData } = createSessionMapper({});
      const session = {
        ...base(),
        plan: "gold",
        internal: { ...base().internal, tenantHint: "t1" }
      } as SessionData;

      const state = toStateData(session);

      expect(state.plan).toBe("gold");
      expect(state.internal).toMatchObject({ tenantHint: "t1" });
    });

    it("passes `connectionTokenSets` through", () => {
      const { toStateData } = createSessionMapper({});
      const connectionTokenSets = [
        { accessToken: "c", expiresAt: 1, connection: "google", scope: "s" }
      ];

      const state = toStateData({ ...base(), connectionTokenSets });

      expect(state.connectionTokenSets).toEqual(connectionTokenSets);
    });

    it("drops custom fields that are named like the engine's own fields", () => {
      const { toStateData } = createSessionMapper({});
      const session = {
        ...base(),
        idToken: "custom",
        refreshToken: "custom",
        tokenSets: ["custom"],
        domain: "custom.example.com",
        sessionExpiresAt: 1
      } as unknown as SessionData;

      const state = toStateData(session);

      expect(state.idToken).toBeUndefined();
      expect(state.refreshToken).toBeUndefined();
      expect(state.tokenSets).toHaveLength(1);
      expect(state).not.toHaveProperty("domain");
      expect(state).not.toHaveProperty("sessionExpiresAt");
    });
  });

  describe("toSessionData", () => {
    const stateData = () =>
      createSessionMapper({}).toStateData({
        ...base(),
        tokenSet: { ...base().tokenSet, idToken: "idt", refreshToken: "rt" }
      });

    it("makes the first token entry the primary token and puts the id and refresh token back on it", () => {
      const { toSessionData } = createSessionMapper({});

      const session = toSessionData(stateData());

      expect(session.tokenSet).toEqual({
        accessToken: "at",
        expiresAt: 1000,
        scope: "openid profile",
        idToken: "idt",
        refreshToken: "rt"
      });
    });

    it("puts the other entries in `accessTokens`", () => {
      const { toSessionData, toStateData } = createSessionMapper({});
      const input = base();
      input.accessTokens = [
        { accessToken: "a2", audience: "https://two", expiresAt: 1, scope: "x" }
      ];

      const session = toSessionData(toStateData(input));

      expect(session.accessTokens).toEqual([
        { accessToken: "a2", audience: "https://two", expiresAt: 1, scope: "x" }
      ]);
    });

    it("has no `accessTokens` when there is only the primary token", () => {
      const { toSessionData } = createSessionMapper({});

      expect(toSessionData(stateData())).not.toHaveProperty("accessTokens");
    });

    it("removes the engine's placeholder audience but keeps a real one", () => {
      const { toSessionData, toStateData } = createSessionMapper({});
      const withPlaceholder = toSessionData(toStateData(base()));
      const input = base();
      input.tokenSet.audience = "https://per-login";
      const withAudience = toSessionData(toStateData(input));

      expect(withPlaceholder.tokenSet).not.toHaveProperty("audience");
      expect(withAudience.tokenSet.audience).toBe("https://per-login");
    });

    it("keeps a configured audience on the primary token, as a login writes it", () => {
      const mapper = createSessionMapper({
        audience: "https://api.example.com"
      });

      const session = mapper.toSessionData(mapper.toStateData(base()));

      expect(session.tokenSet.audience).toBe("https://api.example.com");
    });

    it("renames the engine's `tokenType` back to `token_type`", () => {
      const { toSessionData } = createSessionMapper({});
      const state = stateData();
      (state.tokenSets[0] as unknown as Record<string, unknown>).tokenType =
        "DPoP";

      const session = toSessionData(state);

      expect(session.tokenSet).toMatchObject({ token_type: "DPoP" });
      expect(session.tokenSet).not.toHaveProperty("tokenType");
    });

    it("turns the engine's `domain` into `internal.mcd`, with a root issuer", () => {
      const { toSessionData } = createSessionMapper({});
      const state = { ...stateData(), domain: "tenant.auth0.com" };

      expect(toSessionData(state).internal.mcd).toEqual({
        domain: "tenant.auth0.com",
        issuer: "https://tenant.auth0.com/"
      });
    });

    it("turns a domain with a path into an issuer with that path and no trailing slash", () => {
      const { toSessionData } = createSessionMapper({});
      const state = { ...stateData(), domain: "myorg.okta.com/oauth2/default" };

      expect(toSessionData(state).internal.mcd).toEqual({
        domain: "myorg.okta.com",
        issuer: "https://myorg.okta.com/oauth2/default"
      });
    });

    it("sets no mcd when the engine session has no domain", () => {
      const { toSessionData } = createSessionMapper({});

      expect(toSessionData(stateData()).internal).not.toHaveProperty("mcd");
    });

    it("moves the session's `sessionExpiresAt` into `internal`", () => {
      const { toSessionData } = createSessionMapper({});
      const state = { ...stateData(), sessionExpiresAt: 9999 };

      const session = toSessionData(state);

      expect(session.internal.sessionExpiresAt).toBe(9999);
      expect(session).not.toHaveProperty("sessionExpiresAt");
    });

    it("keeps an id token or refresh token that has no token entry, on an empty token set", () => {
      const { toSessionData } = createSessionMapper({});
      const state = { ...stateData(), tokenSets: [] };

      expect(toSessionData(state).tokenSet).toEqual({
        accessToken: "",
        expiresAt: 0,
        idToken: "idt",
        refreshToken: "rt"
      });
    });

    it("has no `tokenSet` at all when there is nothing to put in it", () => {
      const { toSessionData } = createSessionMapper({});
      const state = {
        ...stateData(),
        tokenSets: [],
        idToken: undefined,
        refreshToken: undefined
      };

      expect(toSessionData(state)).not.toHaveProperty("tokenSet");
    });

    it("has no `user` property when the engine session has none", () => {
      const { toSessionData } = createSessionMapper({});
      const state = { ...stateData(), user: undefined };

      expect(toSessionData(state)).not.toHaveProperty("user");
    });

    it("passes custom fields through and drops ones named like today's own fields", () => {
      const { toSessionData } = createSessionMapper({});
      const state = {
        ...stateData(),
        plan: "gold",
        tokenSet: "custom",
        accessTokens: "custom"
      };

      const session = toSessionData(state);

      expect(session.plan).toBe("gold");
      expect(session.tokenSet).toMatchObject({ accessToken: "at" });
      expect(session).not.toHaveProperty("accessTokens");
    });

    it("drops `mcd` and `sessionExpiresAt` custom fields in the engine's `internal`", () => {
      const { toSessionData } = createSessionMapper({});
      const state = stateData();
      (state.internal as unknown as Record<string, unknown>).mcd = {
        bogus: true
      };
      (state.internal as unknown as Record<string, unknown>).sessionExpiresAt =
        1;

      const session = toSessionData(state);

      expect(session.internal).not.toHaveProperty("mcd");
      expect(session.internal).not.toHaveProperty("sessionExpiresAt");
    });
  });

  describe("round trip", () => {
    it("returns the same session for a typical login", () => {
      const { toSessionData, toStateData } = createSessionMapper({});
      const session = base();
      session.tokenSet.idToken = "idt";
      session.tokenSet.refreshToken = "rt";

      expect(toSessionData(toStateData(session))).toEqual(session);
    });

    it("returns the same session with extra tokens, mcd, a ceiling and custom fields", () => {
      const { toSessionData, toStateData } = createSessionMapper({});
      const session = {
        ...base(),
        plan: "gold",
        accessTokens: [
          {
            accessToken: "a2",
            audience: "https://two",
            expiresAt: 1,
            scope: "x"
          }
        ],
        connectionTokenSets: [
          { accessToken: "c", expiresAt: 1, connection: "google", scope: "s" }
        ]
      } as SessionData;
      session.internal.mcd = {
        domain: "tenant.auth0.com",
        issuer: "https://tenant.auth0.com/"
      };
      session.internal.sessionExpiresAt = 9999;

      expect(toSessionData(toStateData(session))).toEqual(session);
    });
  });
  describe("internal.poppy", () => {
    const { toStateData, toSessionData } = createSessionMapper({});
    const act = {
      sub: "https://muse.example/agent.json",
      poppy_sid: "s_8Hq2",
      poppy_user_id: "u_Q7c1"
    };
    const agentSession = (): SessionData => {
      const session = base();
      session.user = { sub: "auth0|123", act };
      session.internal.sessionExpiresAt = 9999;
      return session;
    };

    it("is read from the user of a signed-in agent", () => {
      expect(toSessionData(toStateData(agentSession())).internal.poppy).toEqual(
        { sub: "auth0|123", act, sessionExpiresAt: 9999 }
      );
    });

    it("carries the sub_profile when the user has a string one", () => {
      const session = agentSession();
      session.user.sub_profile = "user";

      expect(
        toSessionData(toStateData(session)).internal.poppy?.sub_profile
      ).toBe("user");
    });

    it("is not stored: a value an app puts there is dropped and the user's is used", () => {
      const session = agentSession();
      session.internal.poppy = {
        sub: "someone-else",
        act,
        sessionExpiresAt: 1
      };

      const state = toStateData(session);

      expect(state.internal).not.toHaveProperty("poppy");
      expect(toSessionData(state).internal.poppy?.sub).toBe("auth0|123");
    });

    it("is absent for a person's session", () => {
      const session = base();
      session.internal.sessionExpiresAt = 9999;

      expect(toSessionData(toStateData(session)).internal).not.toHaveProperty(
        "poppy"
      );
    });

    it.each([
      ["no act.poppy_sid", { ...act, poppy_sid: undefined }],
      ["no act.poppy_user_id", { ...act, poppy_user_id: undefined }],
      ["no act.sub", { ...act, sub: undefined }],
      ["an act that is not an object", "agent"]
    ])("is absent when the user has %s", (_name, badAct) => {
      const session = agentSession();
      session.user = { sub: "auth0|123", act: badAct as never };

      expect(toSessionData(toStateData(session)).internal).not.toHaveProperty(
        "poppy"
      );
    });

    it("is absent when the session has no expiry", () => {
      const session = agentSession();
      delete session.internal.sessionExpiresAt;

      expect(toSessionData(toStateData(session)).internal).not.toHaveProperty(
        "poppy"
      );
    });
  });
});

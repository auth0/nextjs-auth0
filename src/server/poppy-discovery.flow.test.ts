import { afterEach, describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../errors/index.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  setupFlowServer
} from "../test/flow-harness.js";
import type { PoppyConfig } from "../types/poppy.js";

// The discovery files and the Poppy checks at construction, through the middleware.

const tenant = setupFlowServer();
isolateEnvironment();

afterEach(() => {
  vi.restoreAllMocks();
});

const POPPY_JSON = "/.well-known/poppy.json";
const PROTECTED_RESOURCE = "/.well-known/oauth-protected-resource";

// The app is served at localhost:3000, so that is the organization's domain.
function poppyConfig(overrides: Partial<PoppyConfig> = {}): PoppyConfig {
  return {
    protocol_version: "1.0",
    organization: { name: "Fernway", domain: "localhost:3000" },
    auth: { issuer: tenant.issuer },
    web: {
      browser_session_endpoint: `${tenant.issuer}poppy/${FLOW.clientId}/browser-session`
    },
    ...overrides
  };
}

describe("Poppy discovery files", () => {
  describe("when poppy is configured", () => {
    it("serves /.well-known/poppy.json as written", async () => {
      const config = poppyConfig();
      const browser = new Browser(createClient({ poppy: { config } }));

      const res = await browser.get(POPPY_JSON);

      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toBe("application/json");
      expect(await res.json()).toEqual(config);
    });

    it("serves /.well-known/oauth-protected-resource built from the config", async () => {
      const browser = new Browser(
        createClient({ poppy: { config: poppyConfig() } })
      );

      const res = await browser.get(PROTECTED_RESOURCE);

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        resource: "https://localhost:3000",
        authorization_servers: [tenant.issuer]
      });
    });

    it("serves the members of the protectedResource option as given", async () => {
      const browser = new Browser(
        createClient({
          poppy: {
            config: poppyConfig(),
            protectedResource: { scopes_supported: ["orders:write"] }
          }
        })
      );

      const body = await (await browser.get(PROTECTED_RESOURCE)).json();

      expect(body).toEqual({
        resource: "https://localhost:3000",
        authorization_servers: [tenant.issuer],
        scopes_supported: ["orders:write"]
      });
    });

    it("sets no cookies and does not roll a session on the discovery responses", async () => {
      const browser = new Browser(
        createClient({ poppy: { config: poppyConfig() } })
      );

      const res = await browser.get(POPPY_JSON);

      expect(res.headers.getSetCookie()).toEqual([]);
    });

    it("allows the files to be cached for five minutes", async () => {
      const browser = new Browser(
        createClient({ poppy: { config: poppyConfig() } })
      );

      const res = await browser.get(POPPY_JSON);

      expect(res.headers.get("cache-control")).toBe("public, max-age=300");
    });

    it("does not serve the files for other methods", async () => {
      const browser = new Browser(
        createClient({ poppy: { config: poppyConfig() } })
      );

      const res = await browser.post(POPPY_JSON);

      // Falls through to the app: a pass-through response, not the file.
      expect(res.headers.get("content-type")).not.toBe("application/json");
      expect(res.headers.get("x-middleware-next")).toBe("1");
    });

    it("leaves other /.well-known paths to the app", async () => {
      const browser = new Browser(
        createClient({ poppy: { config: poppyConfig() } })
      );

      for (const path of [
        "/.well-known/other.json",
        `${POPPY_JSON}/extra`,
        "/.well-known/openid-configuration"
      ]) {
        const res = await browser.get(path);
        expect(res.headers.get("x-middleware-next"), path).toBe("1");
      }
    });
  });

  describe("when poppy is not configured", () => {
    it("leaves both paths to the app", async () => {
      const browser = new Browser(createClient());

      for (const path of [POPPY_JSON, PROTECTED_RESOURCE]) {
        const res = await browser.get(path);
        expect(res.headers.get("x-middleware-next"), path).toBe("1");
      }
    });
  });

  describe("auth0.poppy.getDiscoveryDocument", () => {
    it("gives the documents for the two paths, and undefined for any other", async () => {
      const auth0 = createClient({ poppy: { config: poppyConfig() } });

      const poppy = await auth0.poppy.getDiscoveryDocument(POPPY_JSON);
      const resource =
        await auth0.poppy.getDiscoveryDocument(PROTECTED_RESOURCE);

      expect(poppy?.status).toBe(200);
      expect(JSON.parse(poppy!.body)).toEqual(poppyConfig());
      expect(JSON.parse(resource!.body).resource).toBe(
        "https://localhost:3000"
      );
      expect(await auth0.poppy.getDiscoveryDocument("/other")).toBeUndefined();
    });

    it("gives undefined for every path without the poppy option", async () => {
      const auth0 = createClient();

      expect(
        await auth0.poppy.getDiscoveryDocument(POPPY_JSON)
      ).toBeUndefined();
    });
  });
});

describe("Poppy options are checked when the client is created", () => {
  it("throws InvalidConfigurationError for an organization domain with a scheme", () => {
    expect(() =>
      createClient({
        poppy: {
          config: poppyConfig({
            organization: { domain: "https://localhost:3000" }
          })
        }
      })
    ).toThrow(InvalidConfigurationError);
  });

  it("throws InvalidConfigurationError when auth.issuer is not the issuer of the domain", () => {
    expect(() =>
      createClient({
        poppy: {
          config: poppyConfig({ auth: { issuer: "https://other.example/" } })
        }
      })
    ).toThrow(/auth\.issuer must match/);
  });

  it("refuses poppy with a domain resolver, since Poppy has one issuer", () => {
    expect(() =>
      createClient({
        domain: async () => tenant.domain,
        poppy: { config: poppyConfig() }
      })
    ).toThrow(/Poppy can't be used with a domain resolver/);
  });

  it("refuses poppy with enterpriseConnect", () => {
    expect(() =>
      createClient({
        enterpriseConnect: true,
        poppy: { config: poppyConfig() }
      })
    ).toThrow(/Poppy can't be used with enterpriseConnect/);
  });

  it("still allows a domain resolver without poppy", () => {
    expect(() =>
      createClient({ domain: async () => tenant.domain })
    ).not.toThrow();
  });

  it("refuses a guestSubjectPrefix other than the one Poppy guests use", () => {
    expect(() =>
      createClient({
        poppy: { config: poppyConfig(), guestSubjectPrefix: "guest|" }
      })
    ).toThrow(/guestSubjectPrefix must be "anon_poppy@"/);
  });

  it("accepts the guestSubjectPrefix Poppy guests use", () => {
    expect(() =>
      createClient({
        poppy: { config: poppyConfig(), guestSubjectPrefix: "anon_poppy@" }
      })
    ).not.toThrow();
  });

  it("refuses an agentSessionMaxAge that would refuse every agent login", () => {
    expect(() =>
      createClient({
        poppy: { config: poppyConfig(), agentSessionMaxAge: 10 }
      })
    ).toThrow(/agentSessionMaxAge/);
  });

  it("refuses a missing secret when a guest is read", async () => {
    const auth0 = createClient({
      secret: "",
      poppy: { config: poppyConfig() }
    });
    const browser = new Browser(auth0);

    await expect(auth0.poppy.getContext(browser.request("/"))).rejects.toThrow(
      /secret/
    );
  });

  describe("basePath", () => {
    it("warns at startup that agents can't reach the files under a basePath", () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/app");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      createClient({ poppy: { config: poppyConfig() } });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("/app/.well-known/poppy.json")
      );
    });

    it("doesn't warn without a basePath, or without the poppy option", () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      createClient({ poppy: { config: poppyConfig() } });
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/app");
      createClient();

      expect(warn).not.toHaveBeenCalledWith(
        expect.stringContaining(".well-known")
      );
    });
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import packageJson from "../../../package.json" with { type: "json" };
import {
  DomainResolutionError,
  DomainValidationError,
  InvalidConfigurationError
} from "../../errors/index.js";
import { createCookieContext } from "../../test/cookie-context.js";
import type { DomainResolver } from "../../types/mcd.js";
import { DEFAULT_HTTP_TIMEOUT_MS } from "../../utils/constants.js";
import type { Auth0ClientOptions } from "../types/options.js";
import { NextStatefulStateStore } from "./stores/stateful-state-store.js";
import { NextStatelessStateStore } from "./stores/stateless-state-store.js";
import { NextTransactionStore } from "./stores/transaction-store.js";

// The engine is built for real; its constructor options are recorded so the wiring can be checked.
const built = vi.hoisted(() => ({
  options: [] as Record<string, any>[],
  throwNext: undefined as unknown
}));
vi.mock("@auth0/auth0-server-js", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@auth0/auth0-server-js")>();
  class RecordingServerClient extends actual.ServerClient<any> {
    constructor(options: any) {
      built.options.push(options);
      if (built.throwNext) {
        const error = built.throwNext;
        built.throwNext = undefined;
        throw error;
      }
      super(options);
    }
  }
  return { ...actual, ServerClient: RecordingServerClient };
});

const { createEngine, withoutUnsupportedParams, MAX_RESPONSE_BODY_SIZE } =
  await import("./create-engine.js");

const valid: Auth0ClientOptions = {
  domain: "tenant.auth0.com",
  clientId: "client_123",
  clientSecret: "client_secret",
  secret: "s".repeat(64),
  appBaseUrl: "http://localhost:3000"
};

const lastEngineOptions = () => built.options.at(-1)!;

describe("createEngine", () => {
  beforeEach(() => {
    built.options.length = 0;
    built.throwNext = undefined;
    vi.stubEnv("NODE_ENV", "test");
    vi.stubEnv("AUTH0_DOMAIN", undefined as never);
    delete process.env.AUTH0_DOMAIN;
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  describe("withoutUnsupportedParams", () => {
    it("drops the parameters the engine ignores and keeps the rest", () => {
      expect(
        withoutUnsupportedParams({
          nonce: "n",
          response_type: "id_token",
          state: "s",
          audience: "https://api",
          scope: "openid",
          prompt: "login",
          custom: "x"
        })
      ).toEqual({
        audience: "https://api",
        scope: "openid",
        prompt: "login",
        custom: "x"
      });
    });

    it("drops the anonymous session transfer parameters", () => {
      const result = withoutUnsupportedParams({
        anon_transfer_token: "t",
        session_token: "s",
        keep: "me"
      });

      expect(result).toEqual({ keep: "me" });
    });
  });

  describe("pieces", () => {
    it("returns the stateless store, the transaction store and the resolved config", () => {
      const setup = createEngine(valid);

      expect(setup.sessionStore).toBeInstanceOf(NextStatelessStateStore);
      expect(setup.transactionStore).toBeInstanceOf(NextTransactionStore);
      expect(setup.config.clientId).toBe("client_123");
      expect(setup.sessionMapper.defaultAudienceKey).toBe("default");
    });

    it("uses the stateful store when the app gives a session store", () => {
      const setup = createEngine({
        ...valid,
        sessionStore: {
          get: async () => null,
          set: async () => {},
          delete: async () => {}
        }
      });

      expect(setup.sessionStore).toBeInstanceOf(NextStatefulStateStore);
    });

    it("files the login token under the configured audience", () => {
      const setup = createEngine({
        ...valid,
        authorizationParameters: {
          audience: "https://api.example.com",
          scope: "openid"
        }
      });

      expect(setup.sessionMapper.defaultAudienceKey).toBe(
        "https://api.example.com"
      );
    });

    it("lets a configuration error through as today's error", () => {
      expect(() => createEngine({ ...valid, httpTimeout: -1 })).toThrow(
        InvalidConfigurationError
      );
    });
  });

  describe("options given to the engine", () => {
    it("passes the connection settings, the identifiers and the cookie names", () => {
      createEngine({
        ...valid,
        session: { cookie: { name: "sid" } },
        transactionCookie: { prefix: "tx_" },
        httpTimeout: 4000,
        tokenRefreshBuffer: 20
      });

      expect(lastEngineOptions()).toMatchObject({
        domain: "https://tenant.auth0.com/",
        clientId: "client_123",
        clientSecret: "client_secret",
        transactionIdentifier: "tx_",
        stateIdentifier: "sid",
        enableParallelTransactions: true,
        httpTimeout: 4000,
        keepDomainPath: true,
        useMtls: false,
        tokenRefreshBuffer: 20
      });
    });

    it("gives the engine the stores it built", () => {
      const setup = createEngine(valid);

      expect(lastEngineOptions().stateStore).toBe(setup.sessionStore);
      expect(lastEngineOptions().transactionStore).toBe(setup.transactionStore);
    });

    it("sends the resolved login scope and drops the ignored authorization parameters", () => {
      createEngine({
        ...valid,
        authorizationParameters: {
          scope: "openid email",
          audience: "https://api",
          prompt: "login",
          nonce: "ignored",
          response_type: "token"
        } as never
      });

      expect(lastEngineOptions().authorizationParams).toEqual({
        scope: "openid email",
        audience: "https://api",
        prompt: "login"
      });
    });

    it("passes the default httpTimeout when none is set", () => {
      createEngine(valid);

      expect(lastEngineOptions().httpTimeout).toBe(DEFAULT_HTTP_TIMEOUT_MS);
    });

    // The default is a documented number (README, changelog), so the test does not read it back
    // from the constant: changing it must fail here.
    it("defaults httpTimeout to 30 seconds", () => {
      createEngine(valid);

      expect(lastEngineOptions().httpTimeout).toBe(30_000);
    });

    it("passes the discovery cache and enterprise connect options", () => {
      const discoveryCache = { ttl: 1 } as never;
      const enterpriseConnect = { enabled: true } as never;

      createEngine({ ...valid, discoveryCache, enterpriseConnect });

      expect(lastEngineOptions().discoveryCache).toBe(discoveryCache);
      expect(lastEngineOptions().enterpriseConnect).toBe(enterpriseConnect);
    });

    it("sends telemetry with the package name and version", () => {
      createEngine(valid);

      expect(lastEngineOptions().telemetry).toEqual({
        name: "nextjs-auth0",
        version: packageJson.version
      });
    });

    it("turns telemetry off when asked", () => {
      createEngine({ ...valid, enableTelemetry: false });

      expect(lastEngineOptions().telemetry).toEqual({ enabled: false });
    });

    describe("insecure requests", () => {
      it("are allowed by default under test, so a mock `http` server can be used", () => {
        createEngine(valid);

        expect(lastEngineOptions().allowInsecureRequests).toBe(true);
      });

      it("are not allowed by default outside test", () => {
        vi.stubEnv("NODE_ENV", "production");

        createEngine({ ...valid, appBaseUrl: "https://app.example.com" });

        expect(lastEngineOptions().allowInsecureRequests).toBe(false);
      });

      it("follow the option when it is set", () => {
        createEngine({ ...valid, allowInsecureRequests: false });

        expect(lastEngineOptions().allowInsecureRequests).toBe(false);
      });
    });

    describe("anonymous sessions", () => {
      it("give the engine no anonymous store when the feature is off", () => {
        createEngine(valid);

        expect(lastEngineOptions().anonymousStore).toBeUndefined();
        expect(lastEngineOptions().anonymousSessionIdentifier).toBeUndefined();
        expect(
          lastEngineOptions().clearAnonymousSessionOnLogin
        ).toBeUndefined();
      });

      it("give the engine no anonymous store when enabled is false", () => {
        createEngine({ ...valid, anonymousSession: { enabled: false } });

        expect(lastEngineOptions().anonymousStore).toBeUndefined();
      });

      it("give the engine a store named after the default cookie, clearing on login", () => {
        createEngine({ ...valid, anonymousSession: { enabled: true } });

        expect(lastEngineOptions().anonymousStore).toBeDefined();
        expect(lastEngineOptions().anonymousSessionIdentifier).toBe(
          "auth0_anon"
        );
        expect(lastEngineOptions().clearAnonymousSessionOnLogin).toBe(true);
      });

      it("use the configured cookie name and clear-on-login setting", () => {
        createEngine({
          ...valid,
          anonymousSession: {
            enabled: true,
            clearAnonymousSessionOnLogin: false,
            cookie: { name: "visitor" }
          }
        });

        expect(lastEngineOptions().anonymousSessionIdentifier).toBe("visitor");
        expect(lastEngineOptions().clearAnonymousSessionOnLogin).toBe(false);
      });

      it("write the anonymous cookie as `name__0`, with no session cookie domain", async () => {
        createEngine({
          ...valid,
          session: { cookie: { domain: "example.com" } },
          anonymousSession: { enabled: true }
        });
        const { ctx, res } = createCookieContext();
        const now = Math.floor(Date.now() / 1000);

        await lastEngineOptions().anonymousStore.set(
          "auth0_anon",
          { sessionToken: "t", createdAt: now, tokenSets: [] },
          false,
          ctx
        );

        expect(res.get("auth0_anon__0")).toBeDefined();
        expect(res.get("auth0_anon__0")?.domain).toBeUndefined();
        expect(res.get("auth0_anon__0")?.secure).toBe(true);
      });
    });
  });

  describe("static domain", () => {
    it("builds one engine now and returns it every time", async () => {
      const setup = createEngine(valid);

      expect(built.options).toHaveLength(1);
      expect(await setup.getEngine()).toBe(await setup.getEngine());
      expect(built.options).toHaveLength(1);
    });

    it("normalizes the domain: lowercase host, https, trailing slash", async () => {
      const setup = createEngine({ ...valid, domain: "Tenant.Auth0.COM" });

      expect(await setup.currentDomain()).toEqual({
        domain: "tenant.auth0.com",
        issuer: "https://tenant.auth0.com/"
      });
      expect(lastEngineOptions().domain).toBe("https://tenant.auth0.com/");
    });

    it("keeps the path of a domain given as a URL, for a custom authorization server", async () => {
      const setup = createEngine({
        ...valid,
        domain: "https://myorg.okta.com/oauth2/default"
      });

      expect(await setup.currentDomain()).toEqual({
        domain: "myorg.okta.com",
        issuer: "https://myorg.okta.com/oauth2/default"
      });
      expect(lastEngineOptions().domain).toBe(
        "https://myorg.okta.com/oauth2/default"
      );
    });

    it("refuses a bare `host/path` domain, as main does", () => {
      expect(() =>
        createEngine({ ...valid, domain: "myorg.okta.com/oauth2/default" })
      ).toThrow(DomainValidationError);
    });

    it("refuses a domain with a port", () => {
      expect(() =>
        createEngine({ ...valid, domain: "tenant.auth0.com:8443" })
      ).toThrow(DomainValidationError);
    });

    // ES-5 / E6: `main` constructed fine and failed with this TypeError at the first login; the
    // branch fails at construction with the same TypeError.
    it("throws `TypeError: Invalid URL` at construction for a malformed host", () => {
      expect(() =>
        createEngine({ ...valid, domain: "not a domain!!" })
      ).toThrow(TypeError);
    });

    it("turns an engine configuration error into today's InvalidConfigurationError", () => {
      built.throwNext = Object.assign(new Error("clientId is required"), {
        code: "missing_required_argument_error"
      });

      const attempt = () => createEngine(valid);

      expect(attempt).toThrow(InvalidConfigurationError);
      expect(attempt).not.toThrow(); // thrown once only: the hook is spent
    });

    it("lets an engine error it does not know through unchanged", () => {
      const unknown = new Error("surprise");
      built.throwNext = unknown;

      expect(() => createEngine(valid)).toThrow(unknown);
    });

    it("does not throw for a missing clientId, clientSecret or secret (it only logs, as main)", () => {
      expect(() =>
        createEngine({ ...valid, clientId: undefined })
      ).not.toThrow();
      expect(() =>
        createEngine({ ...valid, clientSecret: undefined })
      ).not.toThrow();
      expect(() => createEngine({ ...valid, secret: undefined })).not.toThrow();
    });
  });

  describe("domain resolver", () => {
    it("builds one engine now, whose domain is a function", async () => {
      const resolver = vi.fn(async () => "tenant.auth0.com");

      const setup = createEngine({ ...valid, domain: resolver });

      expect(built.options).toHaveLength(1);
      expect(typeof lastEngineOptions().domain).toBe("function");
      expect(resolver).not.toHaveBeenCalled();
      expect(await setup.getEngine()).toBe(await setup.getEngine());
    });

    it("calls the resolver with the request's headers and URL on every call", async () => {
      const resolver = vi.fn(async () => "tenant.auth0.com");
      const setup = createEngine({ ...valid, domain: resolver });
      const headers = new Headers({ host: "a.example.com" });
      const url = new URL("https://a.example.com/auth/login");

      await setup.currentDomain({
        reqCookies: createCookieContext().req,
        headers,
        url
      });
      await setup.currentDomain({
        reqCookies: createCookieContext().req,
        headers,
        url
      });

      expect(resolver).toHaveBeenCalledTimes(2);
      expect(resolver).toHaveBeenCalledWith({ headers, url });
    });

    it("gives the resolver empty headers and no URL when there is no request", async () => {
      const resolver = vi.fn<DomainResolver>(async () => "tenant.auth0.com");
      const setup = createEngine({ ...valid, domain: resolver });

      await setup.currentDomain();

      const arg = resolver.mock.calls[0][0];
      expect([...arg.headers.keys()]).toEqual([]);
      expect(arg.url).toBeUndefined();
    });

    it("accepts a resolver that returns a plain value", async () => {
      const setup = createEngine({ ...valid, domain: () => "other.auth0.com" });

      expect((await setup.currentDomain()).domain).toBe("other.auth0.com");
    });

    it("lets the engine ask for the issuer of each request through the function it was given", async () => {
      const resolver = vi.fn(async () => "Tenant-B.auth0.com");
      createEngine({ ...valid, domain: resolver });

      const issuer = await lastEngineOptions().domain({
        reqCookies: createCookieContext().req
      });

      expect(issuer).toBe("https://tenant-b.auth0.com/");
    });

    it("wraps a resolver that throws in DomainResolutionError with the original as cause", async () => {
      const original = new Error("db down");
      const setup = createEngine({
        ...valid,
        domain: async () => {
          throw original;
        }
      });

      const error = await setup.currentDomain().catch((e) => e);

      expect(error).toBeInstanceOf(DomainResolutionError);
      expect(error.message).toBe("Domain resolver threw an error.");
      expect(error.cause).toBe(original);
    });

    it("wraps a thrown value that is not an Error", async () => {
      const setup = createEngine({
        ...valid,
        domain: async () => {
          throw "boom";
        }
      });

      const error = await setup.currentDomain().catch((e) => e);

      expect(error).toBeInstanceOf(DomainResolutionError);
      expect(error.cause).toBeInstanceOf(Error);
      expect(error.cause.message).toBe("boom");
    });

    it("refuses an empty result", async () => {
      const setup = createEngine({ ...valid, domain: async () => "" });

      await expect(setup.currentDomain()).rejects.toMatchObject({
        message: "Domain resolver returned an empty string."
      });
    });

    it("refuses a result that is not a valid domain", async () => {
      const setup = createEngine({
        ...valid,
        domain: async () => "not a domain!!"
      });

      await expect(setup.currentDomain()).rejects.toBeInstanceOf(
        DomainValidationError
      );
    });

    it("does not allow an insecure `http` result, even under test", async () => {
      const setup = createEngine({
        ...valid,
        domain: async () => "http://localhost:8080"
      });

      await expect(setup.currentDomain()).rejects.toBeInstanceOf(
        DomainValidationError
      );
    });
  });

  describe("no domain at construction (injected at runtime)", () => {
    it("builds nothing at construction", () => {
      createEngine({ ...valid, domain: undefined });

      expect(built.options).toHaveLength(0);
    });

    it("builds the engine on first use from AUTH0_DOMAIN, then keeps it", async () => {
      const setup = createEngine({ ...valid, domain: undefined });
      vi.stubEnv("AUTH0_DOMAIN", "late.auth0.com");

      const first = await setup.getEngine();
      vi.stubEnv("AUTH0_DOMAIN", "changed.auth0.com");

      expect(await setup.getEngine()).toBe(first);
      expect((await setup.currentDomain()).domain).toBe("late.auth0.com");
      expect(built.options).toHaveLength(1);
    });

    it("throws DomainResolutionError when AUTH0_DOMAIN is not set either", async () => {
      const setup = createEngine({ ...valid, domain: undefined });

      const error = await setup.getEngine().catch((e) => e);

      expect(error).toBeInstanceOf(DomainResolutionError);
      expect(error.cause).toBeInstanceOf(InvalidConfigurationError);
      expect(error.cause.message).toBe(
        "Missing: domain: Set AUTH0_DOMAIN env var or pass domain in options."
      );
    });

    it("does not keep a failure: the next call tries again", async () => {
      const setup = createEngine({ ...valid, domain: undefined });
      await expect(setup.getEngine()).rejects.toBeInstanceOf(
        DomainResolutionError
      );

      vi.stubEnv("AUTH0_DOMAIN", "now-set.auth0.com");

      await expect(setup.getEngine()).resolves.toBeDefined();
    });
  });

  describe("fetch given to the engine", () => {
    const okResponse = () => new Response("{}", { status: 200 });

    it("adds a User-Agent with the package version", async () => {
      const customFetch = vi.fn<typeof fetch>(async () => okResponse());
      const { fetch } = createEngine({ ...valid, customFetch });

      await fetch("https://tenant.auth0.com/x");

      const init = customFetch.mock.calls[0][1] as RequestInit;
      expect(new Headers(init.headers).get("user-agent")).toBe(
        `nextjs-auth0/${packageJson.version}`
      );
    });

    it("adds no User-Agent when telemetry is off", async () => {
      const customFetch = vi.fn<typeof fetch>(async () => okResponse());
      const { fetch } = createEngine({
        ...valid,
        customFetch,
        enableTelemetry: false
      });

      await fetch("https://tenant.auth0.com/x");

      const init = customFetch.mock.calls[0][1] as RequestInit;
      expect(new Headers(init.headers).has("user-agent")).toBe(false);
    });

    it("keeps the caller's headers, and the User-Agent wins over one the caller set", async () => {
      const customFetch = vi.fn<typeof fetch>(async () => okResponse());
      const { fetch } = createEngine({ ...valid, customFetch });

      await fetch("https://tenant.auth0.com/x", {
        headers: { "x-custom": "1", "user-agent": "mine" }
      });

      const headers = new Headers(
        (customFetch.mock.calls[0][1] as RequestInit).headers
      );
      expect(headers.get("x-custom")).toBe("1");
      expect(headers.get("user-agent")).toBe(
        `nextjs-auth0/${packageJson.version}`
      );
    });

    it("keeps the headers of a Request given as input", async () => {
      const customFetch = vi.fn<typeof fetch>(async () => okResponse());
      const { fetch } = createEngine({ ...valid, customFetch });

      await fetch(
        new Request("https://tenant.auth0.com/x", {
          headers: { "x-from-request": "1" }
        })
      );

      const headers = new Headers(
        (customFetch.mock.calls[0][1] as RequestInit).headers
      );
      expect(headers.get("x-from-request")).toBe("1");
    });

    it("refuses a response that declares a body over 1 MB", async () => {
      const customFetch = vi.fn(
        async () =>
          new Response("x", {
            headers: { "content-length": String(MAX_RESPONSE_BODY_SIZE + 1) }
          })
      );
      const { fetch } = createEngine({ ...valid, customFetch });

      await expect(fetch("https://tenant.auth0.com/x")).rejects.toThrow(
        /Response body too large/
      );
    });

    it("refuses a streamed body that grows over 1 MB", async () => {
      const big = new Uint8Array(MAX_RESPONSE_BODY_SIZE + 10);
      const customFetch = vi.fn<typeof fetch>(async () => new Response(big));
      const { fetch } = createEngine({ ...valid, customFetch });

      const response = await fetch("https://tenant.auth0.com/x");

      await expect(response.arrayBuffer()).rejects.toThrow(
        /Response body too large/
      );
    });

    it("returns a body under the limit", async () => {
      const customFetch = vi.fn<typeof fetch>(
        async () => new Response("hello")
      );
      const { fetch } = createEngine({ ...valid, customFetch });

      const response = await fetch("https://tenant.auth0.com/x");

      expect(await response.text()).toBe("hello");
    });

    it("rethrows a network error unchanged", async () => {
      const failure = new TypeError("fetch failed");
      const customFetch = vi.fn(async () => {
        throw failure;
      });
      const { fetch } = createEngine({ ...valid, customFetch });

      await expect(fetch("https://tenant.auth0.com/x")).rejects.toBe(failure);
    });

    it("uses the engine's fetch for its own requests", () => {
      const setup = createEngine(valid);

      expect(lastEngineOptions().customFetch).toBe(setup.fetch);
    });
  });
});

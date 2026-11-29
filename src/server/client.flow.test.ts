import { NextRequest } from "next/server.js";
import { delay, http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  DomainResolutionError,
  EnterpriseConnectError,
  InvalidConfigurationError,
  MtlsError
} from "../errors/index.js";
import {
  nextHeadersMock,
  pagesRequest,
  releaseAppRouterCookies,
  useAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  deletedCookies,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";
import { Auth0Client } from "./client.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

afterEach(() => {
  releaseAppRouterCookies();
  vi.restoreAllMocks();
});

type ClientOptions = NonNullable<Parameters<typeof createClient>[0]>;

/** The variables a client needs to run with no options at all. */
const requiredEnv = () => ({
  AUTH0_DOMAIN: tenant.domain,
  AUTH0_CLIENT_ID: FLOW.clientId,
  AUTH0_CLIENT_SECRET: FLOW.clientSecret,
  AUTH0_SECRET: FLOW.secret,
  APP_BASE_URL: FLOW.appBaseUrl
});

function stubEnv(env: Record<string, string>) {
  for (const [name, value] of Object.entries(env)) {
    vi.stubEnv(name, value);
  }
}

const sessionCookieOf = (res: Response) =>
  Object.entries(setCookies(res)).find(([name]) =>
    name.startsWith("__session")
  )?.[1];

const txnCookieOf = (res: Response) =>
  Object.entries(setCookies(res)).find(([name]) =>
    name.startsWith("__txn_")
  )?.[1];

/** The `secure` flag of the transaction cookie of a login and of the session cookie it ends with. */
async function cookieSecurity(
  client: Auth0Client,
  base: string = FLOW.appBaseUrl
) {
  const { loginRes, callbackRes } = await login(new Browser(client, base));
  return {
    transaction: !!txnCookieOf(loginRes)?.secure,
    session: !!sessionCookieOf(callbackRes)?.secure
  };
}

interface Seen {
  method: string;
  url: string;
  headers: Headers;
}

/** Records the requests MSW sees, with their headers, until `stop()` (run by the test). */
function recordRequests() {
  const seen: Seen[] = [];
  const listener = ({ request }: { request: Request }) => {
    seen.push({
      method: request.method,
      url: request.url,
      headers: new Headers(request.headers)
    });
  };
  tenant.server.events.on("request:start", listener);
  return {
    seen,
    stop: () => tenant.server.events.removeListener("request:start", listener)
  };
}

describe("Auth0Client", () => {
  describe("environment variables", () => {
    it("runs a whole login from environment variables alone", async () => {
      stubEnv(requiredEnv());
      const client = new Auth0Client();
      const browser = new Browser(client);

      const { authorizeUrl, callbackRes } = await login(browser);

      expect(authorizeUrl.origin).toBe(`https://${tenant.domain}`);
      expect(authorizeUrl.searchParams.get("client_id")).toBe(FLOW.clientId);
      expect(authorizeUrl.searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/auth/callback`
      );
      expect(callbackRes.status).toBe(307);
      expect(tenant.tokenCalls[0].body.get("client_secret")).toBe(
        FLOW.clientSecret
      );
      const session = await client.getSession(browser.request("/"));
      expect(session?.user.sub).toBe(FLOW.sub);
    });

    it("prefers the options over the environment variables", async () => {
      stubEnv({
        ...requiredEnv(),
        AUTH0_DOMAIN: "env.auth0.com",
        AUTH0_CLIENT_ID: "env_client_id",
        AUTH0_CLIENT_SECRET: "env_client_secret",
        APP_BASE_URL: "https://env-app.example.com"
      });
      const client = createClient();

      const { authorizeUrl } = await login(new Browser(client));

      expect(authorizeUrl.origin).toBe(`https://${tenant.domain}`);
      expect(authorizeUrl.searchParams.get("client_id")).toBe(FLOW.clientId);
      expect(authorizeUrl.searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/auth/callback`
      );
      expect(tenant.tokenCalls[0].body.get("client_secret")).toBe(
        FLOW.clientSecret
      );
    });

    it("accepts AUTH0_CLIENT_ASSERTION_SIGNING_KEY as the client authentication", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});
      stubEnv({
        ...requiredEnv(),
        AUTH0_CLIENT_SECRET: "",
        AUTH0_CLIENT_ASSERTION_SIGNING_KEY: "some-signing-key"
      });

      expect(() => new Auth0Client()).not.toThrow();
      expect(error).not.toHaveBeenCalled();
    });

    it("reads several comma separated URLs from APP_BASE_URL and picks the one of the request", async () => {
      stubEnv({
        ...requiredEnv(),
        APP_BASE_URL: "https://app.example.com, https://myapp.vercel.app"
      });
      const client = new Auth0Client();

      const { authorizeUrl, loginRes } = await login(
        new Browser(client, "https://myapp.vercel.app")
      );

      expect(authorizeUrl.searchParams.get("redirect_uri")).toBe(
        "https://myapp.vercel.app/auth/callback"
      );
      expect(txnCookieOf(loginRes)?.secure).toBe(true);
    });
  });

  describe("a domain that is set after construction (standalone builds)", () => {
    const withoutDomain = () => {
      const env = requiredEnv() as Record<string, string>;
      delete env.AUTH0_DOMAIN;
      stubEnv(env);
    };

    it("does not throw at construction when there is no domain yet", () => {
      withoutDomain();

      expect(() => new Auth0Client()).not.toThrow();
    });

    it("uses AUTH0_DOMAIN when it is set after construction", async () => {
      withoutDomain();
      const client = new Auth0Client();
      vi.stubEnv("AUTH0_DOMAIN", tenant.domain);

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).origin).toBe(`https://${tenant.domain}`);
      await expect(
        client.getSession(new NextRequest("http://localhost:3000/"))
      ).resolves.toBeNull();
    });

    it("fails a request that needs the domain with a DomainResolutionError whose cause names the missing domain", async () => {
      withoutDomain();
      const client = new Auth0Client();

      const err = await new Browser(client).get("/auth/login").catch((e) => e);

      expect(err).toBeInstanceOf(DomainResolutionError);
      expect(err.cause).toBeInstanceOf(InvalidConfigurationError);
      expect(err.cause.message).toContain("Missing: domain");
    });

    // Differs from main: RD-1 `main` threw for any request, a read of the session included; the
    // domain is now needed only when the engine needs it.
    it("reads no session, and does not fail, for a request without a session cookie", async () => {
      withoutDomain();
      const client = new Auth0Client();

      await expect(
        client.getSession(new NextRequest("http://localhost:3000/"))
      ).resolves.toBeNull();
    });

    // Differs from main: RD-1 `main` threw `DomainResolutionError` for a page that is no auth route.
    it("lets a request for a page that is no auth route through", async () => {
      withoutDomain();
      const client = new Auth0Client();

      const res = await new Browser(client).get("/some-page");

      expect(res.headers.get("x-middleware-next")).toBe("1");
    });
  });

  describe("the options it checks at construction", () => {
    const valid = (): ClientOptions => ({
      domain: "options.auth0.com",
      clientId: "options_client_id",
      clientSecret: "options_client_secret",
      appBaseUrl: "https://options-app.com",
      secret: "options_secret"
    });

    // Not called through createClient: its tenant domain would be fetched by nothing here.
    const build = (extra: ClientOptions = {}) =>
      new Auth0Client({ ...valid(), ...extra });

    it.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
      "refuses tokenRefreshBuffer %s",
      (value) => {
        expect(() => build({ tokenRefreshBuffer: value })).toThrow(
          "tokenRefreshBuffer must be a non-negative number of seconds."
        );
      }
    );

    it("accepts a tokenRefreshBuffer of 0 and of 120", () => {
      expect(() => build({ tokenRefreshBuffer: 0 })).not.toThrow();
      expect(() => build({ tokenRefreshBuffer: 120 })).not.toThrow();
    });

    // Differs from main: ES-4 / HT-3 `main` accepted an invalid httpTimeout and every request then
    // failed; the branch refuses it at construction.
    it.each([0, -5, 1.5, Number.NaN, "100" as unknown as number])(
      "refuses httpTimeout %s",
      (value) => {
        expect(() => build({ httpTimeout: value })).toThrow(
          InvalidConfigurationError
        );
        expect(() => build({ httpTimeout: value })).toThrow(
          "httpTimeout must be a positive integer (milliseconds)"
        );
      }
    );

    it("refuses a scope without openid", () => {
      expect(() =>
        build({ authorizationParameters: { scope: "profile email" } })
      ).toThrow("The 'openid' scope must be included in the set of scopes.");
    });

    it("refuses a domain that is neither a string nor a function", () => {
      expect(() => build({ domain: 123 as unknown as string })).toThrow(
        InvalidConfigurationError
      );
    });

    it("refuses an appBaseUrl that is not a URL", () => {
      expect(() => build({ appBaseUrl: "not-a-url" })).toThrow(TypeError);
    });

    it("refuses an empty list of appBaseUrl", () => {
      expect(() => build({ appBaseUrl: [] })).toThrow(
        "APP_BASE_URL array configuration cannot be empty."
      );
    });

    it("refuses an appBaseUrl list with a value that is not a URL", () => {
      expect(() =>
        build({ appBaseUrl: ["https://app.example.com", "nope"] })
      ).toThrow();
    });
  });

  describe("the warnings at construction", () => {
    it.each([
      ["domain", { domain: undefined }, "AUTH0_DOMAIN"],
      ["clientId", { clientId: undefined }, "AUTH0_CLIENT_ID"],
      ["secret", { secret: undefined }, "AUTH0_SECRET"]
    ] as const)("warns about a missing %s", (key, options, envName) => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      new Auth0Client({
        domain: "test.auth0.com",
        clientId: "id",
        clientSecret: "secret",
        secret: "s".repeat(32),
        appBaseUrl: "https://example.com",
        ...options
      });

      expect(error).toHaveBeenCalledTimes(1);
      const message = String(error.mock.calls[0][0]);
      expect(message).toContain(
        "WARNING: Not all required options were provided"
      );
      expect(message).toContain(
        `Missing: ${key}: Set ${envName} env var or pass ${key} in options`
      );
    });

    it("warns about a missing client authentication", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      new Auth0Client({
        domain: "test.auth0.com",
        clientId: "id",
        secret: "s".repeat(32),
        appBaseUrl: "https://example.com"
      });

      expect(error).toHaveBeenCalledWith(
        expect.stringContaining("clientAuthentication")
      );
    });

    it("lists every missing option in one warning", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      new Auth0Client({ appBaseUrl: "https://example.com" });

      expect(error).toHaveBeenCalledTimes(1);
      const message = String(error.mock.calls[0][0]);
      for (const key of [
        "domain",
        "clientId",
        "secret",
        "clientAuthentication"
      ]) {
        expect(message).toContain(`Missing: ${key}`);
      }
    });

    it("does not warn when everything is given", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      new Auth0Client({
        domain: "test.auth0.com",
        clientId: "id",
        clientSecret: "secret",
        secret: "s".repeat(32),
        appBaseUrl: "https://example.com"
      });

      expect(error).not.toHaveBeenCalled();
    });

    it("warns when useDPoP is set and there is no key pair", () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      createClient({ useDPoP: true });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          "WARNING: useDPoP is set to true but dpopKeyPair is not provided"
        )
      );
    });

    it("does not warn about DPoP when both key variables are set", () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      stubEnv({
        AUTH0_DPOP_PRIVATE_KEY: "private",
        AUTH0_DPOP_PUBLIC_KEY: "public"
      });

      createClient({ useDPoP: true });

      expect(warn).not.toHaveBeenCalledWith(
        expect.stringContaining("dpopKeyPair is not provided")
      );
    });

    it("warns about allowInsecureRequests in production", () => {
      vi.stubEnv("NODE_ENV", "production");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      createClient({ allowInsecureRequests: true });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("allowInsecureRequests is enabled")
      );
    });

    it("warns and uses the default for an invalid mfaTokenTtl option", () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      createClient({ mfaTokenTtl: -1 });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("Invalid mfaTokenTtl option value: -1")
      );
    });

    it("warns and uses the default for an invalid AUTH0_MFA_TOKEN_TTL", () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      vi.stubEnv("AUTH0_MFA_TOKEN_TTL", "soon");

      createClient();

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          "Invalid AUTH0_MFA_TOKEN_TTL environment variable: soon"
        )
      );
    });
  });

  describe("mTLS", () => {
    const base = () => ({
      domain: "test.auth0.com",
      clientId: "test-client-id",
      appBaseUrl: "https://example.com",
      secret: "a".repeat(32)
    });

    it("accepts useMtls with a customFetch and no clientSecret", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      expect(
        () =>
          new Auth0Client({
            ...base(),
            useMtls: true,
            customFetch: globalThis.fetch
          })
      ).not.toThrow();
      expect(error).not.toHaveBeenCalled();
    });

    it("reads useMtls from AUTH0_MTLS", () => {
      vi.stubEnv("AUTH0_MTLS", "true");

      expect(
        () => new Auth0Client({ ...base(), customFetch: globalThis.fetch })
      ).not.toThrow();
    });

    it("still wants a client secret when useMtls is off", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});

      new Auth0Client(base());

      expect(error).toHaveBeenCalledWith(
        expect.stringContaining("clientAuthentication")
      );
    });

    it("refuses useMtls without a customFetch", () => {
      expect(() => new Auth0Client({ ...base(), useMtls: true })).toThrow(
        MtlsError
      );
    });

    it("refuses useMtls with a clientSecret", () => {
      expect(
        () =>
          new Auth0Client({
            ...base(),
            useMtls: true,
            clientSecret: "secret",
            customFetch: globalThis.fetch
          })
      ).toThrow(MtlsError);
    });

    it("refuses useMtls together with useDPoP", () => {
      expect(
        () =>
          new Auth0Client({
            ...base(),
            useMtls: true,
            useDPoP: true,
            customFetch: globalThis.fetch
          })
      ).toThrow(MtlsError);
    });
  });

  describe("cookie security when appBaseUrl is not configured", () => {
    it("makes the session and transaction cookies secure in production", async () => {
      vi.stubEnv("NODE_ENV", "production");
      const client = createClient({ appBaseUrl: undefined });

      expect(await cookieSecurity(client)).toEqual({
        transaction: true,
        session: true
      });
    });

    it("keeps them secure when AUTH0_COOKIE_SECURE is true in production", async () => {
      vi.stubEnv("NODE_ENV", "production");
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");
      const client = createClient({ appBaseUrl: undefined });

      expect(await cookieSecurity(client)).toEqual({
        transaction: true,
        session: true
      });
    });

    it("lets session.cookie.secure win over AUTH0_COOKIE_SECURE in production", async () => {
      vi.stubEnv("NODE_ENV", "production");
      vi.stubEnv("AUTH0_COOKIE_SECURE", "false");
      const client = createClient({
        appBaseUrl: undefined,
        session: { cookie: { secure: true } }
      });

      expect(await cookieSecurity(client)).toEqual({
        transaction: true,
        session: true
      });
    });

    it("throws when AUTH0_COOKIE_SECURE is false in production", () => {
      vi.stubEnv("NODE_ENV", "production");
      vi.stubEnv("AUTH0_COOKIE_SECURE", "false");

      expect(() => createClient({ appBaseUrl: undefined })).toThrow(
        InvalidConfigurationError
      );
    });

    it("throws when session.cookie.secure is false in production", () => {
      vi.stubEnv("NODE_ENV", "production");

      expect(() =>
        createClient({
          appBaseUrl: undefined,
          session: { cookie: { secure: false } }
        })
      ).toThrow(InvalidConfigurationError);
    });

    it("throws when transactionCookie.secure is false in production", () => {
      vi.stubEnv("NODE_ENV", "production");

      expect(() =>
        createClient({
          appBaseUrl: undefined,
          transactionCookie: { secure: false }
        })
      ).toThrow(InvalidConfigurationError);
    });

    it("throws when anonymousSession.cookie.secure is false in production", () => {
      vi.stubEnv("NODE_ENV", "production");

      expect(() =>
        createClient({
          appBaseUrl: undefined,
          anonymousSession: { enabled: true, cookie: { secure: false } }
        })
      ).toThrow(InvalidConfigurationError);
    });

    it("honors session.cookie.secure and transactionCookie.secure in development", async () => {
      vi.stubEnv("NODE_ENV", "development");
      const client = createClient({
        appBaseUrl: undefined,
        session: { cookie: { secure: true } },
        transactionCookie: { secure: true }
      });

      expect(await cookieSecurity(client)).toEqual({
        transaction: true,
        session: true
      });
    });

    it("keeps the cookies insecure and warns in development when AUTH0_COOKIE_SECURE is false", async () => {
      vi.stubEnv("NODE_ENV", "development");
      vi.stubEnv("AUTH0_COOKIE_SECURE", "false");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const client = createClient({ appBaseUrl: undefined });

      expect(await cookieSecurity(client)).toEqual({
        transaction: false,
        session: false
      });
      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("'appBaseUrl' is not configured")
      );
    });

    it("warns in development when transactionCookie.secure is false", () => {
      vi.stubEnv("NODE_ENV", "development");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      createClient({
        appBaseUrl: undefined,
        transactionCookie: { secure: false }
      });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("'appBaseUrl' is not configured")
      );
    });

    it("does not throw in development when anonymousSession.cookie.secure is false, and warns", () => {
      vi.stubEnv("NODE_ENV", "development");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      expect(() =>
        createClient({
          appBaseUrl: undefined,
          anonymousSession: { enabled: true, cookie: { secure: false } }
        })
      ).not.toThrow();
      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("'appBaseUrl' is not configured")
      );
    });
  });

  describe("cookie security when appBaseUrl is an option", () => {
    it("forces secure cookies for an https appBaseUrl, whatever the options say", async () => {
      const client = createClient({
        appBaseUrl: "https://app.example.com",
        session: { cookie: { secure: false } },
        transactionCookie: { secure: false }
      });

      expect(await cookieSecurity(client, "https://app.example.com")).toEqual({
        transaction: true,
        session: true
      });
    });

    it("forces secure cookies when every URL of a list is https", async () => {
      const client = createClient({
        appBaseUrl: ["https://a.example.com", "https://b.example.com"]
      });

      expect(await cookieSecurity(client, "https://b.example.com")).toEqual({
        transaction: true,
        session: true
      });
    });

    it("does not force secure cookies when one URL of a list is http", async () => {
      const client = createClient({
        appBaseUrl: ["https://a.example.com", "http://localhost:3000"]
      });

      expect(await cookieSecurity(client, "http://localhost:3000")).toEqual({
        transaction: false,
        session: false
      });
    });

    it("does not force secure cookies for an http appBaseUrl", async () => {
      expect(await cookieSecurity(createClient())).toEqual({
        transaction: false,
        session: false
      });
    });

    it("applies AUTH0_COOKIE_SECURE to the session cookie only, on http", async () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

      expect(await cookieSecurity(createClient())).toEqual({
        transaction: false,
        session: true
      });
    });

    it("honors the secure options on http", async () => {
      const client = createClient({
        session: { cookie: { secure: true } },
        transactionCookie: { secure: true }
      });

      expect(await cookieSecurity(client)).toEqual({
        transaction: true,
        session: true
      });
    });

    it("lets session.cookie.secure win over AUTH0_COOKIE_SECURE on http", async () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");
      const client = createClient({ session: { cookie: { secure: false } } });

      expect(await cookieSecurity(client)).toEqual({
        transaction: false,
        session: false
      });
    });
  });

  describe("cookie security when appBaseUrl comes from APP_BASE_URL", () => {
    const fromEnv = (appBaseUrl: string, options: ClientOptions = {}) => {
      stubEnv({ ...requiredEnv(), APP_BASE_URL: appBaseUrl });
      return new Auth0Client(options);
    };

    it("forces secure cookies for an https value", async () => {
      const client = fromEnv("https://app.example.com");

      expect(await cookieSecurity(client, "https://app.example.com")).toEqual({
        transaction: true,
        session: true
      });
    });

    it("forces them although the options disable secure", async () => {
      const client = fromEnv("https://app.example.com", {
        session: { cookie: { secure: false } },
        transactionCookie: { secure: false }
      });

      expect(await cookieSecurity(client, "https://app.example.com")).toEqual({
        transaction: true,
        session: true
      });
    });

    it("forces them although AUTH0_COOKIE_SECURE is false", async () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "false");
      const client = fromEnv("https://app.example.com");

      expect(await cookieSecurity(client, "https://app.example.com")).toEqual({
        transaction: true,
        session: true
      });
    });

    it("does not force them for an http value", async () => {
      const client = fromEnv("http://localhost:3000");

      expect(await cookieSecurity(client)).toEqual({
        transaction: false,
        session: false
      });
    });

    it("applies AUTH0_COOKIE_SECURE to the session cookie only, on http", async () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");
      const client = fromEnv("http://localhost:3000");

      expect(await cookieSecurity(client)).toEqual({
        transaction: false,
        session: true
      });
    });

    it("lets session.cookie.secure win over AUTH0_COOKIE_SECURE on http", async () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");
      const client = fromEnv("http://localhost:3000", {
        session: { cookie: { secure: false } }
      });

      expect(await cookieSecurity(client)).toEqual({
        transaction: false,
        session: false
      });
    });

    it("forces secure cookies when every URL of a comma separated value is https", async () => {
      const client = fromEnv(
        "https://app.example.com, https://myapp.vercel.app"
      );

      expect(await cookieSecurity(client, "https://app.example.com")).toEqual({
        transaction: true,
        session: true
      });
    });
  });

  describe("logoutStrategy", () => {
    it("logs an error and uses `auto` for a value it does not know", async () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});
      const client = createClient({ logoutStrategy: "bogus" as never });

      const res = await new Browser(client).get("/auth/logout");

      expect(error).toHaveBeenCalledWith(
        expect.stringContaining("Invalid logoutStrategy: bogus")
      );
      expect(locationOf(res).pathname).toBe("/oidc/logout");
    });
  });

  describe("routes from NEXT_PUBLIC_* variables", () => {
    // A route that is mounted answers itself; one that is not falls through to Next.js
    // (`x-middleware-next`).
    const routed = (res: Response) => !res.headers.has("x-middleware-next");

    const routes: Array<[string, string, "GET" | "POST"]> = [
      ["NEXT_PUBLIC_LOGIN_ROUTE", "/auth/login", "GET"],
      ["NEXT_PUBLIC_PROFILE_ROUTE", "/auth/profile", "GET"],
      ["NEXT_PUBLIC_ACCESS_TOKEN_ROUTE", "/auth/access-token", "GET"],
      [
        "NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE",
        "/auth/mfa/authenticators",
        "GET"
      ],
      ["NEXT_PUBLIC_MFA_CHALLENGE_ROUTE", "/auth/mfa/challenge", "POST"],
      ["NEXT_PUBLIC_MFA_VERIFY_ROUTE", "/auth/mfa/verify", "POST"],
      ["NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE", "/auth/mfa/associate", "POST"],
      [
        "NEXT_PUBLIC_PASSWORDLESS_START_ROUTE",
        "/auth/passwordless/start",
        "POST"
      ],
      [
        "NEXT_PUBLIC_PASSWORDLESS_VERIFY_ROUTE",
        "/auth/passwordless/verify",
        "POST"
      ],
      [
        "NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE",
        "/auth/passwordless/otp/challenge",
        "POST"
      ],
      [
        "NEXT_PUBLIC_PASSWORDLESS_DB_GET_TOKEN_ROUTE",
        "/auth/passwordless/otp/token",
        "POST"
      ],
      ["NEXT_PUBLIC_PASSKEY_REGISTER_ROUTE", "/auth/passkey/register", "POST"],
      [
        "NEXT_PUBLIC_PASSKEY_CHALLENGE_ROUTE",
        "/auth/passkey/challenge",
        "POST"
      ],
      [
        "NEXT_PUBLIC_PASSKEY_GET_TOKEN_ROUTE",
        "/auth/passkey/get-token",
        "POST"
      ],
      [
        "NEXT_PUBLIC_PASSKEY_ENROLLMENT_CHALLENGE_ROUTE",
        "/auth/passkey/enrollment-challenge",
        "POST"
      ],
      [
        "NEXT_PUBLIC_PASSKEY_ENROLLMENT_VERIFY_ROUTE",
        "/auth/passkey/enrollment-verify",
        "POST"
      ]
    ];

    it.each(routes)(
      "%s moves its route from %s",
      async (env, defaultPath, method) => {
        const body = method === "POST" ? {} : undefined;
        vi.stubEnv(env, "/custom/route");
        const browser = new Browser(createClient());

        const custom = await browser.fetch("/custom/route", { method, body });
        const old = await browser.fetch(defaultPath, { method, body });

        expect(routed(custom)).toBe(true);
        expect(routed(old)).toBe(false);
      }
    );

    it("moves the anonymous session logout route", async () => {
      vi.stubEnv("NEXT_PUBLIC_ANONYMOUS_SESSION_LOGOUT_ROUTE", "/custom/anon");
      const browser = new Browser(
        createClient({ anonymousSession: { enabled: true } })
      );

      const custom = await browser.fetch("/custom/anon", {
        method: "POST",
        body: {}
      });
      const old = await browser.fetch("/auth/anonymous-session/logout", {
        method: "POST",
        body: {}
      });

      expect(routed(custom)).toBe(true);
      expect(routed(old)).toBe(false);
    });

    it("sends a login to the Auth0 authorize endpoint on the moved login route", async () => {
      vi.stubEnv("NEXT_PUBLIC_LOGIN_ROUTE", "/sign-in");

      const res = await new Browser(createClient()).get("/sign-in");

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });

    it("serves the profile and the access token on their moved routes", async () => {
      vi.stubEnv("NEXT_PUBLIC_PROFILE_ROUTE", "/api/me");
      vi.stubEnv("NEXT_PUBLIC_ACCESS_TOKEN_ROUTE", "/api/token");
      const browser = new Browser(createClient());
      await login(browser);

      const profile = await browser.get("/api/me");
      const token = await browser.get("/api/token");

      expect(profile.status).toBe(200);
      expect((await profile.json()).sub).toBe(FLOW.sub);
      expect(token.status).toBe(200);
      expect((await token.json()).token).toBe("access-token-1");
    });

    it("lets options.routes win over the environment variable", async () => {
      vi.stubEnv("NEXT_PUBLIC_LOGIN_ROUTE", "/env-login");
      const browser = new Browser(
        createClient({ routes: { login: "/option-login" } })
      );

      const fromOption = await browser.get("/option-login");
      const fromEnv = await browser.get("/env-login");

      expect(routed(fromOption)).toBe(true);
      expect(routed(fromEnv)).toBe(false);
    });
  });

  describe("telemetry", () => {
    it("sends the User-Agent and the Auth0-Client header to the tenant", async () => {
      const recorder = recordRequests();

      await login(new Browser(createClient()));
      recorder.stop();

      const toTenant = recorder.seen.filter((r) =>
        r.url.startsWith(`https://${tenant.domain}/`)
      );
      expect(toTenant.map((r) => new URL(r.url).pathname)).toEqual(
        expect.arrayContaining([
          "/.well-known/openid-configuration",
          "/oauth/token"
        ])
      );
      for (const request of toTenant) {
        expect(request.headers.get("user-agent")).toMatch(
          /^nextjs-auth0\/\d+\.\d+\.\d+/
        );
        const telemetry = JSON.parse(
          Buffer.from(
            request.headers.get("auth0-client") ?? "",
            "base64"
          ).toString()
        );
        expect(telemetry.name).toBe("nextjs-auth0");
        expect(telemetry.version).toMatch(/^\d+\.\d+\.\d+/);
      }
    });

    it("sends neither header when enableTelemetry is false", async () => {
      const recorder = recordRequests();

      await login(new Browser(createClient({ enableTelemetry: false })));
      recorder.stop();

      const toTenant = recorder.seen.filter((r) =>
        r.url.startsWith(`https://${tenant.domain}/`)
      );
      expect(toTenant.length).toBeGreaterThan(0);
      for (const request of toTenant) {
        expect(request.headers.get("auth0-client")).toBeNull();
        expect(request.headers.get("user-agent") ?? "").not.toContain(
          "nextjs-auth0"
        );
      }
    });
  });

  describe("httpTimeout", () => {
    it("aborts a login when the discovery document is slower than the limit", async () => {
      tenant.server.use(
        http.get(
          `https://${tenant.domain}/.well-known/openid-configuration`,
          async () => {
            await delay(1000);
            return HttpResponse.json({});
          }
        )
      );
      const client = createClient({ httpTimeout: 100 });

      const started = Date.now();
      const res = await new Browser(client).get("/auth/login");

      expect(res.status).toBe(500);
      expect(Date.now() - started).toBeLessThan(900);
    });

    it("aborts the callback when the token endpoint is slower than the limit", async () => {
      tenant.server.use(
        http.post(`https://${tenant.domain}/oauth/token`, async () => {
          await delay(1000);
          return HttpResponse.json({});
        })
      );
      const browser = new Browser(createClient({ httpTimeout: 150 }));

      const { callbackRes } = await login(browser);

      expect(callbackRes.status).toBe(500);
      expect(
        browser.cookieNames.filter((n) => n.startsWith("__session"))
      ).toEqual([]);
    });

    it("lets a response that is quicker than the limit through", async () => {
      tenant.server.use(
        http.post(`https://${tenant.domain}/oauth/token`, async () => {
          await delay(50);
          return HttpResponse.json(
            await tenant.tokenResponse({
              body: new URLSearchParams(),
              headers: new Headers()
            })
          );
        })
      );
      const client = createClient({ httpTimeout: 5000 });

      const res = await new Browser(client).get("/auth/login");

      expect(res.status).toBe(307);
    });
  });

  describe("customFetch", () => {
    it("sends every request to the tenant through it", async () => {
      const urls: string[] = [];
      const customFetch: typeof fetch = (input, init) => {
        urls.push(input instanceof Request ? input.url : String(input));
        return fetch(input, init);
      };
      const client = createClient({ customFetch });

      const { callbackRes } = await login(new Browser(client));

      expect(callbackRes.status).toBe(307);
      const paths = urls.map((u) => new URL(u).pathname);
      expect(paths).toContain("/.well-known/openid-configuration");
      expect(paths).toContain("/oauth/token");
    });

    it("never reaches the network for what it answers itself", async () => {
      const customFetch: typeof fetch = async (input) => {
        const url = new URL(
          input instanceof Request ? input.url : String(input)
        );
        if (url.pathname === "/.well-known/openid-configuration") {
          return Response.json({
            issuer: `https://${tenant.domain}/`,
            authorization_endpoint: "https://login.custom.example/authorize",
            token_endpoint: `https://${tenant.domain}/oauth/token`,
            jwks_uri: `https://${tenant.domain}/.well-known/jwks.json`,
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["RS256"]
          });
        }
        throw new Error(`unexpected ${url}`);
      };
      const client = createClient({ customFetch });

      const res = await new Browser(client).get("/auth/login");

      expect(locationOf(res).origin).toBe("https://login.custom.example");
      expect(tenant.requests).toEqual([]);
    });

    it("fails the login when the custom fetch fails", async () => {
      const client = createClient({
        customFetch: () => Promise.reject(new Error("proxy down"))
      });

      const res = await new Browser(client).get("/auth/login");

      expect(res.status).toBe(500);
    });
  });

  describe("discoveryCache", () => {
    const discoveryCalls = () =>
      tenant.requests.filter((r) => r.includes("openid-configuration")).length;

    it("fetches the discovery document once for several logins of one client", async () => {
      const client = createClient();

      await new Browser(client).get("/auth/login");
      await new Browser(client).get("/auth/login");

      expect(discoveryCalls()).toBe(1);
    });

    // Differs from main: ES-14 `main` kept one discovery cache per client; the branch shares it
    // across the process.
    it("shares the document between two clients of the same tenant", async () => {
      await new Browser(createClient()).get("/auth/login");
      await new Browser(createClient()).get("/auth/login");

      expect(discoveryCalls()).toBe(1);
    });

    it("keeps it for a static domain even with a ttl of 0", async () => {
      const client = createClient({ discoveryCache: { ttl: 0 } });

      await new Browser(client).get("/auth/login");
      await new Browser(client).get("/auth/login");

      expect(discoveryCalls()).toBe(1);
    });

    // Differs from main, not recorded: TP-CLIENT-2 on `main` this test sees no second discovery
    // request after the ttl; the branch asks again.
    it("asks again after the ttl when the domain is a resolver", async () => {
      const domain = tenant.domain;
      const client = createClient({
        domain: async () => domain,
        discoveryCache: { ttl: 30 }
      });
      await new Browser(client).get("/auth/login");
      await new Browser(client).get("/auth/login");
      expect(discoveryCalls()).toBe(1);

      vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 60_000 });
      try {
        await new Browser(client).get("/auth/login");
      } finally {
        vi.useRealTimers();
      }

      expect(discoveryCalls()).toBe(2);
    });
  });

  describe("middleware as an exported handler", () => {
    it("works detached from the client (`export default auth0.middleware`)", async () => {
      const client = createClient();
      const { middleware } = client;

      const res = await middleware(
        new NextRequest(`${FLOW.appBaseUrl}/auth/login`)
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });

    it("accepts a plain Request", async () => {
      const client = createClient();

      const res = await client.middleware(
        new Request(`${FLOW.appBaseUrl}/auth/login`)
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });

    it("passes a plain Request on a route it does not own through to Next.js", async () => {
      const client = createClient();

      const res = await client.middleware(new Request(`${FLOW.appBaseUrl}/`));

      expect(res.headers.get("x-middleware-next")).toBe("1");
    });
  });

  describe("startInteractiveLogin", () => {
    const stale = (ts: number, size = 1900) => `${ts}:${"j".repeat(size)}`;

    it("redirects to Auth0 without a request, from a Server Action", async () => {
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startInteractiveLogin();

      expect(res.status).toBe(307);
      const url = locationOf(res);
      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.searchParams.get("redirect_uri")).toBe(
        `${FLOW.appBaseUrl}/auth/callback`
      );
      expect(txnCookieOf(res)).toBeDefined();
    });

    it("redirects with a NextRequest", async () => {
      const browser = new Browser(createClient());

      const res = await browser.client.startInteractiveLogin(
        {},
        browser.request("/start")
      );

      expect(res.status).toBe(307);
      expect(txnCookieOf(res)).toBeDefined();
    });

    it("redirects with a plain Request", async () => {
      const browser = new Browser(createClient());

      const res = await browser.client.startInteractiveLogin(
        {},
        new Request(`${FLOW.appBaseUrl}/start`)
      );

      expect(res.status).toBe(307);
      expect(txnCookieOf(res)).toBeDefined();
    });

    it("redirects with a Pages Router request", async () => {
      const browser = new Browser(createClient());

      const res = await browser.client.startInteractiveLogin(
        {},
        pagesRequest(browser, "/api/start")
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).origin).toBe(`https://${tenant.domain}`);
      expect(txnCookieOf(res)).toBeDefined();
    });

    it("sends the user to returnTo after the callback, and forwards the authorization parameters", async () => {
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startInteractiveLogin({
        returnTo: "/dashboard",
        authorizationParameters: { audience: "https://api.example.com" }
      });
      browser.apply(res);
      const url = locationOf(res);
      const done = await browser.get(
        `/auth/callback?code=c1&state=${url.searchParams.get("state")}`
      );

      expect(url.searchParams.get("audience")).toBe("https://api.example.com");
      expect(locationOf(done).pathname).toBe("/dashboard");
    });

    it("sends the user to signInReturnToPath when there is no returnTo", async () => {
      const client = createClient({ signInReturnToPath: "/home" });
      const browser = new Browser(client);
      useAppRouterCookies(browser);

      const res = await client.startInteractiveLogin();
      browser.apply(res);
      const done = await browser.get(
        `/auth/callback?code=c1&state=${locationOf(res).searchParams.get("state")}`
      );

      expect(locationOf(done).pathname).toBe("/home");
    });

    it("evicts stale transaction cookies it reads from cookies() when there is no request", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_older", stale(1000));
      browser.cookies.set("__txn_newer", stale(9999));
      useAppRouterCookies(browser);

      const res = await browser.client.startInteractiveLogin();

      expect(deletedCookies(res)).toContain("__txn_older");
    });

    it("evicts stale transaction cookies it reads from the request", async () => {
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_older", stale(1000));
      browser.cookies.set("__txn_newer", stale(9999));

      const res = await browser.client.startInteractiveLogin(
        {},
        browser.request("/start")
      );

      expect(deletedCookies(res)).toContain("__txn_older");
    });

    it("refuses a challengeMode that is not redirect or popup", async () => {
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      await expect(
        browser.client.startInteractiveLogin({
          challengeMode: "iframe" as never
        })
      ).rejects.toThrow("Invalid challengeMode: iframe");
    });
  });

  describe("startEnterpriseLogin", () => {
    const webfinger = (
      respond: (url: URL) => Response = () => HttpResponse.json({}),
      domain = tenant.domain
    ) => {
      const seen: URL[] = [];
      tenant.server.use(
        http.get(`https://${domain}/.well-known/webfinger`, ({ request }) => {
          const url = new URL(request.url);
          seen.push(url);
          return respond(url);
        })
      );
      return seen;
    };
    const notFederated = () => new HttpResponse(null, { status: 404 });

    it("redirects with the email as login_hint when the domain is federated", async () => {
      const seen = webfinger();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com",
        returnTo: "/dashboard"
      });

      expect(res).not.toBeNull();
      const url = locationOf(res!);
      expect(url.origin).toBe(`https://${tenant.domain}`);
      expect(url.searchParams.get("login_hint")).toBe("jane@acme.com");
      expect(txnCookieOf(res!)).toBeDefined();
      expect(seen).toHaveLength(1);
      expect(seen[0].searchParams.get("resource")).toBe(
        "urn:auth0:discovery:domain:acme.com"
      );
    });

    it("finishes the login at returnTo", async () => {
      webfinger();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com",
        returnTo: "/dashboard"
      });
      browser.apply(res!);
      const done = await browser.get(
        `/auth/callback?code=c1&state=${locationOf(res!).searchParams.get("state")}`
      );

      expect(locationOf(done).pathname).toBe("/dashboard");
    });

    it("forwards the authorization parameters", async () => {
      webfinger();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com",
        authorizationParameters: {
          organization: "org_123",
          connection: "acme-saml"
        }
      });

      const url = locationOf(res!);
      expect(url.searchParams.get("organization")).toBe("org_123");
      expect(url.searchParams.get("connection")).toBe("acme-saml");
      expect(url.searchParams.get("login_hint")).toBe("jane@acme.com");
    });

    it("sets login_hint from the email over one the caller gave", async () => {
      webfinger();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com",
        authorizationParameters: { login_hint: "someone-else@acme.com" }
      });

      expect(locationOf(res!).searchParams.getAll("login_hint")).toEqual([
        "jane@acme.com"
      ]);
    });

    it("returns null when the domain is not federated", async () => {
      webfinger(notFederated);
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com"
      });

      expect(res).toBeNull();
    });

    it("returns null, and asks nobody, when the email has no domain", async () => {
      const seen = webfinger();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "not-an-email"
      });

      expect(res).toBeNull();
      expect(seen).toEqual([]);
    });

    it("lowercases the email domain before it asks", async () => {
      const seen = webfinger();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      await browser.client.startEnterpriseLogin({ email: "Jane@ACME.com" });

      expect(seen[0].searchParams.get("resource")).toBe(
        "urn:auth0:discovery:domain:acme.com"
      );
    });

    it.each([429, 500])(
      "returns null when the tenant answers %s, and the app falls back to its own login",
      async (status) => {
        webfinger(() => new HttpResponse(null, { status }));
        const browser = new Browser(createClient());
        useAppRouterCookies(browser);

        const res = await browser.client.startEnterpriseLogin({
          email: "jane@acme.com"
        });

        expect(res).toBeNull();
      }
    );

    it("asks the tenant the request resolves to, in resolver mode", async () => {
      const resolved = tenant.newDomain();
      const seen = webfinger(() => HttpResponse.json({}), resolved);
      const client = createClient({ domain: async () => resolved });
      const browser = new Browser(client);
      useAppRouterCookies(browser);

      const res = await client.startEnterpriseLogin({ email: "jane@acme.com" });

      expect(seen).toHaveLength(1);
      expect(locationOf(res!).origin).toBe(`https://${resolved}`);
    });

    it("sends the WebFinger request with the telemetry User-Agent", async () => {
      webfinger();
      const recorder = recordRequests();
      const browser = new Browser(createClient());
      useAppRouterCookies(browser);

      await browser.client.startEnterpriseLogin({ email: "jane@acme.com" });
      recorder.stop();

      const request = recorder.seen.find((r) => r.url.includes("webfinger"));
      expect(request?.headers.get("user-agent")).toMatch(/^nextjs-auth0\//);
    });

    it("evicts stale transaction cookies it reads from cookies()", async () => {
      webfinger();
      const browser = new Browser(createClient());
      browser.cookies.set("__txn_older", `1000:${"j".repeat(1900)}`);
      browser.cookies.set("__txn_newer", `9999:${"j".repeat(1900)}`);
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com"
      });

      expect(deletedCookies(res!)).toContain("__txn_older");
    });
  });

  describe("Enterprise Connect mode", () => {
    const ecClient = (options: ClientOptions = {}) =>
      createClient({
        enterpriseConnect: true,
        authorizationParameters: { scope: "openid profile email" },
        ...options
      });

    type AsyncMember = Record<string, (...args: unknown[]) => Promise<unknown>>;

    const blocked: Array<[string, () => unknown[]]> = [
      ["getSession", () => []],
      ["getAccessToken", () => []],
      ["getAccessTokenForConnection", () => [{ connection: "google-oauth2" }]],
      ["revokeRefreshToken", () => []],
      ["requestSessionTransferToken", () => []],
      ["updateSession", () => [{ user: { sub: "user_1" } }]],
      ["connectAccount", () => [{ connection: "google-oauth2" }]],
      ["createFetcher", () => []]
    ];

    it.each(blocked)(
      "rejects %s with InvalidConfigurationError",
      async (m, args) => {
        const client = ecClient() as unknown as AsyncMember;

        await expect(client[m](...args())).rejects.toThrow(
          InvalidConfigurationError
        );
      }
    );

    it.each(blocked)("names %s in the error message", async (m, args) => {
      const client = ecClient() as unknown as AsyncMember;

      await expect(client[m](...args())).rejects.toThrow(
        new RegExp(`${m}\\(\\) is not available when enterpriseConnect is true`)
      );
    });

    it("rejects rather than throws, so await and catch both work", async () => {
      const client = ecClient();
      let promise!: Promise<unknown>;

      expect(() => {
        promise = client.getSession();
      }).not.toThrow();

      await expect(promise).rejects.toThrow(EnterpriseConnectError);
    });

    it("gives guidance that is specific to the method", async () => {
      const client = ecClient();

      await expect(client.getSession()).rejects.toThrow(
        /Read the user from the session store you populated in onCallback/
      );
      await expect(client.getAccessToken()).rejects.toThrow(
        /not issued refresh tokens/
      );
      await expect(client.revokeRefreshToken()).rejects.toThrow(
        /nothing to revoke/
      );
      await expect(client.updateSession({} as never)).rejects.toThrow(
        /Write to your own session store instead/
      );
    });

    it.each(["passwordless", "passkey", "mfa"])(
      "throws on the %s property",
      (member) => {
        const client = ecClient() as unknown as Record<string, unknown>;

        expect(() => client[member]).toThrow(EnterpriseConnectError);
        expect(() => client[member]).toThrow(
          new RegExp(`${member} is not available when enterpriseConnect`)
        );
      }
    );

    it("throws synchronously from buildSessionTransferRedirect", () => {
      const client = ecClient();

      expect(() =>
        client.buildSessionTransferRedirect("https://app.example.com/login", {
          sessionTransferToken: "stt"
        } as never)
      ).toThrow(/buildSessionTransferRedirect\(\) is not available/);
    });

    it("blocks getTokenByBackchannelAuth, which needs state across requests", async () => {
      const client = ecClient() as unknown as AsyncMember;

      await expect(client.getTokenByBackchannelAuth()).rejects.toThrow(
        /auth_req_id/
      );
    });

    it("keeps the routes working: the login redirect is served", async () => {
      const res = await new Browser(ecClient()).get("/auth/login");

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });

    it("keeps startInteractiveLogin, startEnterpriseLogin and customTokenExchange as methods", () => {
      const client = ecClient();

      expect(typeof client.startInteractiveLogin).toBe("function");
      expect(typeof client.startEnterpriseLogin).toBe("function");
      expect(typeof client.customTokenExchange).toBe("function");
    });

    // Differs from main, not recorded: TP-CLIENT-3 on `main` (4.33.0) an Enterprise Connect client
    // cannot start a login, with or without a request: `startInteractiveLogin` throws
    // `EnterpriseConnectError: resolveRequestContext() is not available when enterpriseConnect is
    // true`. The branch starts the login.
    it("starts a login with a request", async () => {
      const browser = new Browser(ecClient());

      const res = await browser.client.startInteractiveLogin(
        {},
        browser.request("/start")
      );

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });

    it("starts a login without a request, from a Server Action", async () => {
      const browser = new Browser(ecClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startInteractiveLogin();

      expect(res.status).toBe(307);
      expect(locationOf(res).pathname).toBe("/authorize");
    });

    it("starts an enterprise login for a federated email", async () => {
      tenant.server.use(
        http.get(`https://${tenant.domain}/.well-known/webfinger`, () =>
          HttpResponse.json({})
        )
      );
      const browser = new Browser(ecClient());
      useAppRouterCookies(browser);

      const res = await browser.client.startEnterpriseLogin({
        email: "jane@acme.com"
      });

      expect(locationOf(res!).searchParams.get("login_hint")).toBe(
        "jane@acme.com"
      );
    });

    // Differs from main: ES-15 / CB-5 the engine prints the Enterprise Connect warnings, in its own
    // wording ("[Auth0] Enterprise Connect: ..."), where `main` printed "WARNING: ...".
    describe("configuration warnings", () => {
      const offlineAccess = expect.stringContaining(
        '"offline_access" in scope has no effect'
      );
      const staticOrganization = expect.stringContaining(
        'static "organization" is set'
      );

      it("warns when offline_access is in an explicit scope", () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        ecClient({
          authorizationParameters: {
            scope: "openid profile email offline_access",
            organization: "org_abc123"
          }
        });

        expect(warn).toHaveBeenCalledWith(offlineAccess);
      });

      it("warns when the scope is left at the default, which has offline_access", () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        ecClient({ authorizationParameters: { organization: "org_abc123" } });

        expect(warn).toHaveBeenCalledWith(offlineAccess);
      });

      it("does not warn about scope when offline_access is absent", () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        ecClient();

        expect(warn).not.toHaveBeenCalledWith(offlineAccess);
      });

      // Differs from main, not recorded: TP-CLIENT-1 `main` matched whole words of the scope and
      // stayed quiet for `offline_access_audit`; the engine looks for the text and warns.
      it("also warns for a scope that only contains the text offline_access", () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        ecClient({
          authorizationParameters: {
            scope: "openid profile email offline_access_audit",
            organization: "org_abc123"
          }
        });

        expect(warn).toHaveBeenCalledWith(offlineAccess);
      });

      it("warns when a static organization is configured", () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        ecClient({
          authorizationParameters: {
            scope: "openid profile email",
            organization: "org_abc123"
          }
        });

        expect(warn).toHaveBeenCalledWith(staticOrganization);
      });

      it("does not warn about an organization when there is none", () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

        ecClient();

        expect(warn).not.toHaveBeenCalledWith(staticOrganization);
      });
    });

    describe("without enterpriseConnect", () => {
      it("leaves getSession returning null and gives no Enterprise Connect warning", async () => {
        const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
        const browser = new Browser(
          createClient({
            authorizationParameters: { scope: "openid profile email" }
          })
        );
        useAppRouterCookies(browser);

        await expect(browser.client.getSession()).resolves.toBeNull();
        expect(warn).not.toHaveBeenCalledWith(
          expect.stringContaining("Enterprise Connect")
        );
      });
    });
  });

  describe("buildSessionTransferRedirect", () => {
    const result = {
      sessionTransferToken: "stt_opaque_123",
      issuedTokenType:
        "urn:auth0:params:oauth:token-type:session_transfer_token",
      expiresIn: 60,
      tokenType: "N_A"
    };

    it("redirects to the target with the session_transfer_token", () => {
      const res = createClient().buildSessionTransferRedirect(
        "https://app.example.com/auth/login",
        result
      );

      expect(res.status).toBeGreaterThanOrEqual(300);
      expect(res.status).toBeLessThan(400);
      const url = new URL(res.headers.get("location")!);
      expect(url.origin + url.pathname).toBe(
        "https://app.example.com/auth/login"
      );
      expect(url.searchParams.get("session_transfer_token")).toBe(
        "stt_opaque_123"
      );
    });

    it("appends the organization when given", () => {
      const res = createClient().buildSessionTransferRedirect(
        "https://app.example.com/auth/login",
        result,
        { organization: "org_abc" }
      );

      expect(
        new URL(res.headers.get("location")!).searchParams.get("organization")
      ).toBe("org_abc");
    });
  });

  describe("the public API", () => {
    it("has the anonymous session methods", () => {
      expect(typeof Auth0Client.prototype.createAnonymousSession).toBe(
        "function"
      );
      expect(typeof Auth0Client.prototype.getAnonymousSession).toBe("function");
    });

    it("builds a client with no anonymous session configuration", () => {
      expect(createClient()).toBeInstanceOf(Auth0Client);
    });
  });
});

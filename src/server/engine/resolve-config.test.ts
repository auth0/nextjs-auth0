import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  InvalidConfigurationError,
  MtlsError,
  MtlsErrorCode
} from "../../errors/index.js";
import {
  DEFAULT_MFA_CONTEXT_TTL_SECONDS,
  DEFAULT_SCOPES
} from "../../utils/constants.js";
import type { Auth0ClientOptions } from "../types/options.js";
import { resolveConfig } from "./resolve-config.js";

// Every variable `resolveConfig` reads, cleared before each test so the host environment cannot leak in.
const ENV_VARS = [
  "AUTH0_DOMAIN",
  "AUTH0_CLIENT_ID",
  "AUTH0_CLIENT_SECRET",
  "AUTH0_CLIENT_ASSERTION_SIGNING_KEY",
  "AUTH0_CLIENT_ASSERTION_SIGNING_ALG",
  "AUTH0_SECRET",
  "AUTH0_MTLS",
  "AUTH0_MFA_TOKEN_TTL",
  "AUTH0_COOKIE_SECURE",
  "AUTH0_COOKIE_SAME_SITE",
  "AUTH0_COOKIE_PATH",
  "AUTH0_COOKIE_TRANSIENT",
  "AUTH0_COOKIE_DOMAIN",
  "AUTH0_DPOP_PRIVATE_KEY",
  "AUTH0_DPOP_PUBLIC_KEY",
  "APP_BASE_URL",
  "NEXT_PUBLIC_BASE_PATH",
  "NEXT_PUBLIC_LOGIN_ROUTE",
  "NEXT_PUBLIC_PROFILE_ROUTE",
  "NEXT_PUBLIC_ACCESS_TOKEN_ROUTE",
  "NEXT_PUBLIC_FEDERATED_DOMAIN_ROUTE",
  "NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE",
  "NEXT_PUBLIC_MFA_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_MFA_VERIFY_ROUTE",
  "NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_START_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_VERIFY_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_PASSWORDLESS_DB_GET_TOKEN_ROUTE",
  "NEXT_PUBLIC_PASSKEY_REGISTER_ROUTE",
  "NEXT_PUBLIC_PASSKEY_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_PASSKEY_GET_TOKEN_ROUTE",
  "NEXT_PUBLIC_PASSKEY_ENROLLMENT_CHALLENGE_ROUTE",
  "NEXT_PUBLIC_PASSKEY_ENROLLMENT_VERIFY_ROUTE",
  "NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE",
  "NEXT_PUBLIC_ANONYMOUS_SESSION_LOGOUT_ROUTE"
];

const valid: Auth0ClientOptions = {
  domain: "tenant.auth0.com",
  clientId: "client_123",
  clientSecret: "client_secret",
  secret: "s".repeat(64),
  appBaseUrl: "http://localhost:3000"
};

describe("resolveConfig", () => {
  let error: ReturnType<typeof vi.spyOn>;
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    for (const name of ENV_VARS) vi.stubEnv(name, undefined as never);
    for (const name of ENV_VARS) delete process.env[name];
    vi.stubEnv("NODE_ENV", "test");
    error = vi.spyOn(console, "error").mockImplementation(() => {});
    warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  describe("options and environment variables", () => {
    it("reads every connection option from the options", () => {
      const config = resolveConfig({
        ...valid,
        clientAssertionSigningAlg: "ES256"
      });

      expect(config).toMatchObject({
        domain: "tenant.auth0.com",
        clientId: "client_123",
        clientSecret: "client_secret",
        secret: "s".repeat(64),
        appBaseUrl: "http://localhost:3000",
        clientAssertionSigningAlg: "ES256"
      });
    });

    it("falls back to the environment variables", () => {
      vi.stubEnv("AUTH0_DOMAIN", "env.auth0.com");
      vi.stubEnv("AUTH0_CLIENT_ID", "env_client");
      vi.stubEnv("AUTH0_CLIENT_SECRET", "env_secret");
      vi.stubEnv("AUTH0_SECRET", "e".repeat(64));
      vi.stubEnv("APP_BASE_URL", "http://env.example.com");
      vi.stubEnv("AUTH0_CLIENT_ASSERTION_SIGNING_ALG", "PS256");

      const config = resolveConfig({});

      expect(config).toMatchObject({
        domain: "env.auth0.com",
        clientId: "env_client",
        clientSecret: "env_secret",
        secret: "e".repeat(64),
        appBaseUrl: "http://env.example.com",
        clientAssertionSigningAlg: "PS256"
      });
      expect(error).not.toHaveBeenCalled();
    });

    it("prefers an option over the environment variable", () => {
      vi.stubEnv("AUTH0_DOMAIN", "env.auth0.com");
      vi.stubEnv("AUTH0_CLIENT_ID", "env_client");

      const config = resolveConfig(valid);

      expect(config.domain).toBe("tenant.auth0.com");
      expect(config.clientId).toBe("client_123");
    });

    it("splits a comma-separated APP_BASE_URL into trimmed URLs and drops empty entries", () => {
      vi.stubEnv(
        "APP_BASE_URL",
        " http://a.example.com , http://b.example.com ,, "
      );

      expect(
        resolveConfig({ ...valid, appBaseUrl: undefined }).appBaseUrl
      ).toEqual(["http://a.example.com", "http://b.example.com"]);
    });

    it("keeps a single APP_BASE_URL as a string", () => {
      vi.stubEnv("APP_BASE_URL", "http://a.example.com");

      expect(
        resolveConfig({ ...valid, appBaseUrl: undefined }).appBaseUrl
      ).toBe("http://a.example.com");
    });

    it("accepts a domain resolver function", () => {
      const resolver = async () => "tenant.auth0.com";

      expect(resolveConfig({ ...valid, domain: resolver }).domain).toBe(
        resolver
      );
    });

    it.each([42, {}, true])(
      "refuses a domain that is neither a string nor a function (%j)",
      (domain) => {
        expect(() =>
          resolveConfig({ ...valid, domain: domain as never })
        ).toThrow(
          new InvalidConfigurationError(
            "You must provide either a domain string or a DomainResolver function."
          )
        );
      }
    );

    it("uses the documented defaults for the rest", () => {
      const config = resolveConfig(valid);

      expect(config).toMatchObject({
        enableParallelTransactions: true,
        useMtls: false,
        tokenRefreshBuffer: 0,
        signInReturnToPath: "/",
        logoutStrategy: "auto",
        enableAccessTokenEndpoint: true,
        enableConnectAccountEndpoint: false,
        mfaTokenTtl: DEFAULT_MFA_CONTEXT_TTL_SECONDS
      });
    });

    it("passes the options through unchanged", () => {
      const options = { ...valid, signInReturnToPath: "/home" };

      expect(resolveConfig(options).options).toBe(options);
      expect(resolveConfig(options).signInReturnToPath).toBe("/home");
    });

    it("treats an empty signInReturnToPath as `/`", () => {
      expect(
        resolveConfig({ ...valid, signInReturnToPath: "" }).signInReturnToPath
      ).toBe("/");
    });

    it("honours explicit values for the feature switches", () => {
      const config = resolveConfig({
        ...valid,
        enableParallelTransactions: false,
        enableAccessTokenEndpoint: false,
        enableConnectAccountEndpoint: true,
        tokenRefreshBuffer: 30
      });

      expect(config).toMatchObject({
        enableParallelTransactions: false,
        enableAccessTokenEndpoint: false,
        enableConnectAccountEndpoint: true,
        tokenRefreshBuffer: 30
      });
    });
  });

  describe("missing options", () => {
    it("logs one error naming everything missing, and does not throw", () => {
      expect(() => resolveConfig({})).not.toThrow();

      expect(error).toHaveBeenCalledTimes(1);
      const message = error.mock.calls[0][0] as string;
      expect(message).toContain("Not all required options were provided");
      expect(message).toContain("Missing: domain: Set AUTH0_DOMAIN");
      expect(message).toContain("Missing: clientId: Set AUTH0_CLIENT_ID");
      expect(message).toContain("Missing: secret: Set AUTH0_SECRET");
      expect(message).toContain("Missing: clientAuthentication");
    });

    it("names only what is missing", () => {
      resolveConfig({ ...valid, domain: undefined });

      const message = error.mock.calls[0][0] as string;
      expect(message).toContain("Missing: domain");
      expect(message).not.toContain("Missing: clientId");
      expect(message).not.toContain("Missing: secret");
      expect(message).not.toContain("clientAuthentication");
    });

    it("logs nothing when everything is provided", () => {
      resolveConfig(valid);

      expect(error).not.toHaveBeenCalled();
    });

    it("accepts a client assertion signing key as client authentication", () => {
      resolveConfig({
        ...valid,
        clientSecret: undefined,
        clientAssertionSigningKey: "pem"
      });

      expect(error).not.toHaveBeenCalled();
    });

    it("accepts mTLS as client authentication", () => {
      resolveConfig({
        ...valid,
        clientSecret: undefined,
        useMtls: true,
        customFetch: fetch
      });

      expect(error).not.toHaveBeenCalled();
    });
  });

  describe("DPoP", () => {
    it("warns when useDPoP is on but there is no key pair", () => {
      resolveConfig({ ...valid, useDPoP: true });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          "useDPoP is set to true but dpopKeyPair is not provided"
        )
      );
    });

    it("does not warn with a key pair in the options", () => {
      resolveConfig({
        ...valid,
        useDPoP: true,
        dpopKeyPair: {} as never
      });

      expect(warn).not.toHaveBeenCalled();
    });

    it("does not warn when both key environment variables are set", () => {
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", "private");
      vi.stubEnv("AUTH0_DPOP_PUBLIC_KEY", "public");

      resolveConfig({ ...valid, useDPoP: true });

      expect(warn).not.toHaveBeenCalled();
    });

    it("warns when only one key environment variable is set", () => {
      vi.stubEnv("AUTH0_DPOP_PRIVATE_KEY", "private");

      resolveConfig({ ...valid, useDPoP: true });

      expect(warn).toHaveBeenCalled();
    });

    it("does not warn when DPoP is off", () => {
      resolveConfig(valid);

      expect(warn).not.toHaveBeenCalled();
    });
  });

  describe("mfaTokenTtl", () => {
    it("uses a valid option", () => {
      expect(resolveConfig({ ...valid, mfaTokenTtl: 120 }).mfaTokenTtl).toBe(
        120
      );
    });

    it.each([0, -5, Number.NaN, Number.POSITIVE_INFINITY])(
      "warns and uses the default for an invalid option (%s)",
      (value) => {
        expect(
          resolveConfig({ ...valid, mfaTokenTtl: value }).mfaTokenTtl
        ).toBe(DEFAULT_MFA_CONTEXT_TTL_SECONDS);
        expect(warn).toHaveBeenCalledWith(
          expect.stringContaining("Invalid mfaTokenTtl option value")
        );
      }
    );

    it("uses a valid environment variable when there is no option", () => {
      vi.stubEnv("AUTH0_MFA_TOKEN_TTL", "300");

      expect(resolveConfig(valid).mfaTokenTtl).toBe(300);
    });

    it("prefers the option over the environment variable", () => {
      vi.stubEnv("AUTH0_MFA_TOKEN_TTL", "300");

      expect(resolveConfig({ ...valid, mfaTokenTtl: 90 }).mfaTokenTtl).toBe(90);
    });

    it.each(["abc", "0", "-1", ""])(
      "warns and uses the default for an invalid environment variable (%j)",
      (value) => {
        vi.stubEnv("AUTH0_MFA_TOKEN_TTL", value);

        expect(resolveConfig(valid).mfaTokenTtl).toBe(
          DEFAULT_MFA_CONTEXT_TTL_SECONDS
        );
        expect(warn).toHaveBeenCalledWith(
          expect.stringContaining("Invalid AUTH0_MFA_TOKEN_TTL")
        );
      }
    );
  });

  describe("tokenRefreshBuffer", () => {
    it.each([0, 1, 30.5])("accepts %s", (value) => {
      expect(
        resolveConfig({ ...valid, tokenRefreshBuffer: value })
          .tokenRefreshBuffer
      ).toBe(value);
    });

    it.each([-1, Number.NaN, Number.POSITIVE_INFINITY, "10"])(
      "throws a TypeError for %j",
      (value) => {
        expect(() =>
          resolveConfig({ ...valid, tokenRefreshBuffer: value as never })
        ).toThrow(
          new TypeError(
            "tokenRefreshBuffer must be a non-negative number of seconds."
          )
        );
      }
    );

    it("treats null as not set", () => {
      expect(
        resolveConfig({ ...valid, tokenRefreshBuffer: null as never })
          .tokenRefreshBuffer
      ).toBe(0);
    });
  });

  // ES-4 (HT-3): `main` accepted an invalid value and every request then failed; the branch
  // refuses it at construction. Accepted.
  describe("httpTimeout", () => {
    it.each([1, 5000])("accepts %s", (value) => {
      expect(() =>
        resolveConfig({ ...valid, httpTimeout: value })
      ).not.toThrow();
    });

    it.each([0, -1, 1.5, Number.NaN, "5000"])("refuses %j", (value) => {
      expect(() =>
        resolveConfig({ ...valid, httpTimeout: value as never })
      ).toThrow(
        new InvalidConfigurationError(
          "httpTimeout must be a positive integer (milliseconds)"
        )
      );
    });

    it("treats null and undefined as not set", () => {
      expect(() =>
        resolveConfig({ ...valid, httpTimeout: null as never })
      ).not.toThrow();
      expect(() => resolveConfig(valid)).not.toThrow();
    });
  });

  describe("session cookie", () => {
    it("has the defaults", () => {
      expect(resolveConfig(valid).sessionCookie).toEqual({
        name: "__session",
        secure: false,
        sameSite: "lax",
        path: "/",
        transient: false,
        domain: undefined
      });
    });

    it("reads the options", () => {
      expect(
        resolveConfig({
          ...valid,
          session: {
            cookie: {
              name: "sid",
              secure: false,
              sameSite: "strict",
              path: "/app",
              transient: true,
              domain: "example.com"
            }
          }
        }).sessionCookie
      ).toEqual({
        name: "sid",
        secure: false,
        sameSite: "strict",
        path: "/app",
        transient: true,
        domain: "example.com"
      });
    });

    it("reads the environment variables", () => {
      vi.stubEnv("AUTH0_COOKIE_SAME_SITE", "none");
      vi.stubEnv("AUTH0_COOKIE_PATH", "/env-path");
      vi.stubEnv("AUTH0_COOKIE_TRANSIENT", "true");
      vi.stubEnv("AUTH0_COOKIE_DOMAIN", "env.example.com");

      expect(resolveConfig(valid).sessionCookie).toMatchObject({
        sameSite: "none",
        path: "/env-path",
        transient: true,
        domain: "env.example.com"
      });
    });

    it("prefers the option over the environment variable", () => {
      vi.stubEnv("AUTH0_COOKIE_SAME_SITE", "none");
      vi.stubEnv("AUTH0_COOKIE_PATH", "/env-path");

      expect(
        resolveConfig({
          ...valid,
          session: { cookie: { sameSite: "strict", path: "/opt" } }
        }).sessionCookie
      ).toMatchObject({ sameSite: "strict", path: "/opt" });
    });

    it("uses NEXT_PUBLIC_BASE_PATH for the path when nothing else sets it", () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base");

      expect(resolveConfig(valid).sessionCookie.path).toBe("/base");
    });

    it("prefers AUTH0_COOKIE_PATH over NEXT_PUBLIC_BASE_PATH", () => {
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base");
      vi.stubEnv("AUTH0_COOKIE_PATH", "/cookie");

      expect(resolveConfig(valid).sessionCookie.path).toBe("/cookie");
    });

    it("reads `secure` from AUTH0_COOKIE_SECURE", () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

      expect(resolveConfig(valid).sessionCookie.secure).toBe(true);
    });

    it("treats any AUTH0_COOKIE_SECURE other than `true` as false", () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "yes");

      expect(resolveConfig(valid).sessionCookie.secure).toBe(false);
    });

    it("prefers the `secure` option over AUTH0_COOKIE_SECURE", () => {
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

      expect(
        resolveConfig({ ...valid, session: { cookie: { secure: false } } })
          .sessionCookie.secure
      ).toBe(false);
    });
  });

  describe("transaction cookie", () => {
    it("has the defaults", () => {
      expect(resolveConfig(valid).transactionCookie).toEqual({
        prefix: "__txn_",
        secure: false,
        sameSite: "lax",
        path: "/",
        maxAge: 3600,
        domain: undefined
      });
    });

    it("reads the options", () => {
      expect(
        resolveConfig({
          ...valid,
          transactionCookie: {
            prefix: "t_",
            secure: false,
            sameSite: "strict",
            path: "/app",
            maxAge: 60,
            domain: "example.com"
          }
        }).transactionCookie
      ).toEqual({
        prefix: "t_",
        secure: false,
        sameSite: "strict",
        path: "/app",
        maxAge: 60,
        domain: "example.com"
      });
    });

    it("treats an empty prefix as the default", () => {
      expect(
        resolveConfig({ ...valid, transactionCookie: { prefix: "" } })
          .transactionCookie.prefix
      ).toBe("__txn_");
    });

    it("takes the domain from AUTH0_COOKIE_DOMAIN, and the path from NEXT_PUBLIC_BASE_PATH", () => {
      vi.stubEnv("AUTH0_COOKIE_DOMAIN", "env.example.com");
      vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/base");

      expect(resolveConfig(valid).transactionCookie).toMatchObject({
        domain: "env.example.com",
        path: "/base"
      });
    });

    it("does not read the session cookie's AUTH0_COOKIE_PATH or AUTH0_COOKIE_SECURE", () => {
      vi.stubEnv("AUTH0_COOKIE_PATH", "/cookie");
      vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

      expect(resolveConfig(valid).transactionCookie).toMatchObject({
        path: "/",
        secure: false
      });
    });
  });

  describe("anonymous session cookie", () => {
    it("is left undefined when anonymous sessions are not configured", () => {
      expect(resolveConfig(valid).anonymousSession).toBeUndefined();
    });

    it("does not change the caller's object when it forces `secure`", () => {
      const anonymousSession = {
        enabled: true,
        cookie: { secure: false }
      };

      const config = resolveConfig({
        ...valid,
        appBaseUrl: "https://app.example.com",
        anonymousSession
      });

      expect(config.anonymousSession?.cookie?.secure).toBe(true);
      expect(anonymousSession.cookie.secure).toBe(false);
    });
  });

  describe("forcing cookies to `secure`", () => {
    it("forces every cookie to secure for an https appBaseUrl, whatever the options say", () => {
      const config = resolveConfig({
        ...valid,
        appBaseUrl: "https://app.example.com",
        session: { cookie: { secure: false } },
        transactionCookie: { secure: false },
        anonymousSession: { enabled: true, cookie: { secure: false } }
      });

      expect(config.sessionCookie.secure).toBe(true);
      expect(config.transactionCookie.secure).toBe(true);
      expect(config.anonymousSession?.cookie?.secure).toBe(true);
    });

    it("forces secure when every URL in an array is https", () => {
      const config = resolveConfig({
        ...valid,
        appBaseUrl: ["https://a.example.com", "https://b.example.com"]
      });

      expect(config.sessionCookie.secure).toBe(true);
      expect(config.transactionCookie.secure).toBe(true);
    });

    it("does not force secure when one URL in an array is http", () => {
      const config = resolveConfig({
        ...valid,
        appBaseUrl: ["https://a.example.com", "http://localhost:3000"]
      });

      expect(config.sessionCookie.secure).toBe(false);
      expect(config.transactionCookie.secure).toBe(false);
    });

    it("leaves cookies as configured for an http appBaseUrl", () => {
      const config = resolveConfig({
        ...valid,
        session: { cookie: { secure: false } }
      });

      expect(config.sessionCookie.secure).toBe(false);
    });

    describe("with no appBaseUrl", () => {
      const noBaseUrl = { ...valid, appBaseUrl: undefined };

      it("forces secure in production", () => {
        vi.stubEnv("NODE_ENV", "production");

        const config = resolveConfig(noBaseUrl);

        expect(config.sessionCookie.secure).toBe(true);
        expect(config.transactionCookie.secure).toBe(true);
      });

      it.each([
        [
          "session",
          { session: { cookie: { secure: false } } },
          "Session cookies must be marked secure in production"
        ],
        [
          "transaction",
          { transactionCookie: { secure: false } },
          "Transaction cookies must be marked secure in production"
        ],
        [
          "anonymous session",
          { anonymousSession: { enabled: true, cookie: { secure: false } } },
          "Anonymous session cookies must be marked secure in production"
        ]
      ])(
        "throws in production when the %s cookie is explicitly insecure",
        (_label, extra, message) => {
          vi.stubEnv("NODE_ENV", "production");

          expect(() => resolveConfig({ ...noBaseUrl, ...extra })).toThrow(
            InvalidConfigurationError
          );
          expect(() => resolveConfig({ ...noBaseUrl, ...extra })).toThrow(
            message
          );
        }
      );

      it("throws in production when AUTH0_COOKIE_SECURE is `false`", () => {
        vi.stubEnv("NODE_ENV", "production");
        vi.stubEnv("AUTH0_COOKIE_SECURE", "false");

        expect(() => resolveConfig(noBaseUrl)).toThrow(
          "Session cookies must be marked secure in production"
        );
      });

      it("warns in development when a cookie is explicitly insecure", () => {
        vi.stubEnv("NODE_ENV", "development");

        const config = resolveConfig({
          ...noBaseUrl,
          session: { cookie: { secure: false } }
        });

        expect(warn).toHaveBeenCalledWith(
          expect.stringContaining("cookies are explicitly marked insecure")
        );
        expect(config.sessionCookie.secure).toBe(false);
      });

      it("does not warn in development when nothing is explicitly insecure", () => {
        vi.stubEnv("NODE_ENV", "development");

        resolveConfig(noBaseUrl);

        expect(warn).not.toHaveBeenCalled();
      });

      it("does not warn outside development", () => {
        resolveConfig({ ...noBaseUrl, session: { cookie: { secure: false } } });

        expect(warn).not.toHaveBeenCalled();
      });
    });
  });

  describe("allowInsecureRequests", () => {
    it("warns in production", () => {
      vi.stubEnv("NODE_ENV", "production");

      resolveConfig({
        ...valid,
        appBaseUrl: "https://app.example.com",
        allowInsecureRequests: true
      });

      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining(
          "allowInsecureRequests is enabled in a production"
        )
      );
    });

    it("does not warn elsewhere", () => {
      resolveConfig({ ...valid, allowInsecureRequests: true });

      expect(warn).not.toHaveBeenCalled();
    });
  });

  describe("scope", () => {
    it("defaults to the default scopes", () => {
      const config = resolveConfig(valid);

      expect(config.authorizationParameters.scope).toBe(DEFAULT_SCOPES);
      expect(config.loginScope).toBe(DEFAULT_SCOPES);
    });

    it("keeps a scope string that includes openid", () => {
      const config = resolveConfig({
        ...valid,
        authorizationParameters: { scope: "openid email" }
      });

      expect(config.loginScope).toBe("openid email");
    });

    it("writes the resolved scope back into the caller's authorizationParameters", () => {
      const authorizationParameters: Auth0ClientOptions["authorizationParameters"] =
        { audience: "https://api" };

      resolveConfig({ ...valid, authorizationParameters });

      expect(authorizationParameters.scope).toBe(DEFAULT_SCOPES);
    });

    it("throws when the scope does not include openid", () => {
      expect(() =>
        resolveConfig({
          ...valid,
          authorizationParameters: { scope: "profile email" }
        })
      ).toThrow(
        "The 'openid' scope must be included in the set of scopes. See https://auth0.com/docs"
      );
    });

    it("takes the login scope for the configured audience from a scope map", () => {
      const config = resolveConfig({
        ...valid,
        authorizationParameters: {
          audience: "https://api.example.com",
          scope: {
            "https://api.example.com": "openid read:x",
            "https://other": "write:y"
          }
        }
      });

      expect(config.loginScope).toBe("openid read:x");
    });

    it("adds the default scopes for the audience when a scope map has none for it", () => {
      const config = resolveConfig({
        ...valid,
        authorizationParameters: {
          audience: "https://api.example.com",
          scope: { "https://other": "write:y" }
        }
      });

      expect(config.loginScope).toBe(DEFAULT_SCOPES);
      expect(config.authorizationParameters.scope).toMatchObject({
        "https://other": "write:y",
        "https://api.example.com": DEFAULT_SCOPES
      });
    });

    it("refuses a scope map without an audience", () => {
      expect(() =>
        resolveConfig({
          ...valid,
          authorizationParameters: { scope: { "https://api": "openid" } }
        })
      ).toThrow(InvalidConfigurationError);
    });
  });

  describe("appBaseUrl arrays", () => {
    it("throws for an empty array", () => {
      expect(() => resolveConfig({ ...valid, appBaseUrl: [] })).toThrow(
        new InvalidConfigurationError(
          "APP_BASE_URL array configuration cannot be empty."
        )
      );
    });

    it("throws for an APP_BASE_URL that holds only separators", () => {
      vi.stubEnv("APP_BASE_URL", " , ,");

      expect(() => resolveConfig({ ...valid, appBaseUrl: undefined })).toThrow(
        "APP_BASE_URL array configuration cannot be empty."
      );
    });

    // `main`'s Auth0Client throws the same bare `TypeError: Invalid URL` for an invalid entry: it
    // reads the protocol of every URL before any list check. The friendly "contains invalid URLs"
    // message in `main`'s `dynamic-base-url.test.ts` is only reachable by building the internal
    // `AuthClient` directly.
    it("throws a TypeError for an invalid URL in the array, as main's Auth0Client does", () => {
      expect(() =>
        resolveConfig({
          ...valid,
          appBaseUrl: ["https://valid.com", "not-a-url", "also-invalid"]
        })
      ).toThrow(/^Invalid URL$/);
      expect(() =>
        resolveConfig({ ...valid, appBaseUrl: ["not-a-url"] })
      ).toThrow(TypeError);
    });

    it("accepts several valid URLs", () => {
      expect(
        resolveConfig({
          ...valid,
          appBaseUrl: ["http://localhost:3000", "http://localhost:3001"]
        }).appBaseUrl
      ).toEqual(["http://localhost:3000", "http://localhost:3001"]);
    });
  });

  describe("logoutStrategy", () => {
    it.each(["auto", "oidc", "v2"] as const)("accepts %s", (strategy) => {
      expect(
        resolveConfig({ ...valid, logoutStrategy: strategy }).logoutStrategy
      ).toBe(strategy);
      expect(error).not.toHaveBeenCalled();
    });

    it("logs an error and falls back to `auto` for an invalid value", () => {
      const config = resolveConfig({
        ...valid,
        logoutStrategy: "nope" as never
      });

      expect(config.logoutStrategy).toBe("auto");
      expect(error).toHaveBeenCalledWith(
        'Invalid logoutStrategy: nope. Must be one of: auto, oidc, v2. Defaulting to "auto"'
      );
    });
  });

  describe("routes", () => {
    it("has the default routes", () => {
      expect(resolveConfig(valid).routes).toMatchObject({
        login: "/auth/login",
        logout: "/auth/logout",
        callback: "/auth/callback",
        backChannelLogout: "/auth/backchannel-logout",
        profile: "/auth/profile",
        accessToken: "/auth/access-token",
        federatedDomain: "/auth/federated-domain",
        connectAccount: "/auth/connect",
        mfaAuthenticators: "/auth/mfa/authenticators",
        mfaChallenge: "/auth/mfa/challenge",
        mfaVerify: "/auth/mfa/verify",
        mfaAssociate: "/auth/mfa/associate",
        passwordlessStart: "/auth/passwordless/start",
        passwordlessVerify: "/auth/passwordless/verify",
        passwordlessDbOtpChallenge: "/auth/passwordless/otp/challenge",
        passwordlessDbGetToken: "/auth/passwordless/otp/token",
        passkeyRegister: "/auth/passkey/register",
        passkeyChallenge: "/auth/passkey/challenge",
        passkeyGetToken: "/auth/passkey/get-token",
        passkeyEnrollmentChallenge: "/auth/passkey/enrollment-challenge",
        passkeyEnrollmentVerify: "/auth/passkey/enrollment-verify",
        anonymousSession: "/auth/anonymous-session",
        anonymousSessionLogout: "/auth/anonymous-session/logout"
      });
    });

    it.each([
      ["NEXT_PUBLIC_LOGIN_ROUTE", "login"],
      ["NEXT_PUBLIC_PROFILE_ROUTE", "profile"],
      ["NEXT_PUBLIC_ACCESS_TOKEN_ROUTE", "accessToken"],
      ["NEXT_PUBLIC_FEDERATED_DOMAIN_ROUTE", "federatedDomain"],
      ["NEXT_PUBLIC_MFA_AUTHENTICATORS_ROUTE", "mfaAuthenticators"],
      ["NEXT_PUBLIC_MFA_CHALLENGE_ROUTE", "mfaChallenge"],
      ["NEXT_PUBLIC_MFA_VERIFY_ROUTE", "mfaVerify"],
      ["NEXT_PUBLIC_MFA_ASSOCIATE_ROUTE", "mfaAssociate"],
      ["NEXT_PUBLIC_PASSWORDLESS_START_ROUTE", "passwordlessStart"],
      ["NEXT_PUBLIC_PASSWORDLESS_VERIFY_ROUTE", "passwordlessVerify"],
      [
        "NEXT_PUBLIC_PASSWORDLESS_DB_OTP_CHALLENGE_ROUTE",
        "passwordlessDbOtpChallenge"
      ],
      ["NEXT_PUBLIC_PASSWORDLESS_DB_GET_TOKEN_ROUTE", "passwordlessDbGetToken"],
      ["NEXT_PUBLIC_PASSKEY_REGISTER_ROUTE", "passkeyRegister"],
      ["NEXT_PUBLIC_PASSKEY_CHALLENGE_ROUTE", "passkeyChallenge"],
      ["NEXT_PUBLIC_PASSKEY_GET_TOKEN_ROUTE", "passkeyGetToken"],
      [
        "NEXT_PUBLIC_PASSKEY_ENROLLMENT_CHALLENGE_ROUTE",
        "passkeyEnrollmentChallenge"
      ],
      [
        "NEXT_PUBLIC_PASSKEY_ENROLLMENT_VERIFY_ROUTE",
        "passkeyEnrollmentVerify"
      ],
      ["NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE", "anonymousSession"],
      ["NEXT_PUBLIC_ANONYMOUS_SESSION_LOGOUT_ROUTE", "anonymousSessionLogout"]
    ] as const)("reads %s into `%s`", (envName, route) => {
      vi.stubEnv(envName, "/custom");

      expect(resolveConfig(valid).routes[route]).toBe("/custom");
    });

    it("does not read the callback, logout, back-channel or connect routes from the environment", () => {
      vi.stubEnv("NEXT_PUBLIC_CALLBACK_ROUTE", "/x");
      vi.stubEnv("NEXT_PUBLIC_LOGOUT_ROUTE", "/x");

      const { routes } = resolveConfig(valid);

      expect(routes.callback).toBe("/auth/callback");
      expect(routes.logout).toBe("/auth/logout");
    });

    it("lets `options.routes` override both the defaults and the environment", () => {
      vi.stubEnv("NEXT_PUBLIC_LOGIN_ROUTE", "/env-login");

      const { routes } = resolveConfig({
        ...valid,
        routes: { login: "/option-login", callback: "/cb" }
      });

      expect(routes.login).toBe("/option-login");
      expect(routes.callback).toBe("/cb");
      expect(routes.logout).toBe("/auth/logout");
    });

    it("lets an explicit `undefined` in `options.routes` override a default", () => {
      const { routes } = resolveConfig({
        ...valid,
        routes: { login: undefined }
      });

      expect(routes.login).toBeUndefined();
    });
  });

  describe("mTLS", () => {
    const mtls: Auth0ClientOptions = {
      ...valid,
      clientSecret: undefined,
      useMtls: true,
      customFetch: fetch
    };

    it("accepts mTLS with a custom fetch and no client secret", () => {
      expect(resolveConfig(mtls).useMtls).toBe(true);
    });

    it("reads AUTH0_MTLS=true", () => {
      vi.stubEnv("AUTH0_MTLS", "true");

      expect(resolveConfig({ ...mtls, useMtls: undefined }).useMtls).toBe(true);
    });

    it("prefers the option over AUTH0_MTLS", () => {
      vi.stubEnv("AUTH0_MTLS", "true");

      expect(resolveConfig({ ...valid, useMtls: false }).useMtls).toBe(false);
    });

    it("refuses mTLS with DPoP", () => {
      expect(() => resolveConfig({ ...mtls, useDPoP: true })).toThrow(
        MtlsError
      );
      try {
        resolveConfig({ ...mtls, useDPoP: true });
      } catch (e) {
        expect((e as MtlsError).code).toBe(
          MtlsErrorCode.MTLS_INCOMPATIBLE_CLIENT_AUTH
        );
        expect((e as Error).message).toContain(
          "useMtls and useDPoP cannot be used together"
        );
      }
    });

    it("refuses mTLS without a custom fetch", () => {
      try {
        resolveConfig({ ...mtls, customFetch: undefined });
        expect.unreachable();
      } catch (e) {
        expect(e).toBeInstanceOf(MtlsError);
        expect((e as MtlsError).code).toBe(
          MtlsErrorCode.MTLS_REQUIRES_CUSTOM_FETCH
        );
      }
    });

    it.each([
      ["clientSecret", { clientSecret: "s" }],
      ["clientAssertionSigningKey", { clientAssertionSigningKey: "pem" }]
    ])("refuses mTLS combined with %s", (_label, extra) => {
      try {
        resolveConfig({ ...mtls, ...extra });
        expect.unreachable();
      } catch (e) {
        expect(e).toBeInstanceOf(MtlsError);
        expect((e as MtlsError).code).toBe(
          MtlsErrorCode.MTLS_INCOMPATIBLE_CLIENT_AUTH
        );
        expect((e as Error).message).toContain("cannot be combined");
      }
    });

    it("does not check any of this when mTLS is off", () => {
      expect(() =>
        resolveConfig({ ...valid, useDPoP: true, dpopKeyPair: {} as never })
      ).not.toThrow();
    });
  });
});

import { describe, expect, it, vi } from "vitest";

import { InvalidConfigurationError } from "../errors/index.js";
import {
  nextHeadersMock,
  releaseAppRouterCookies,
  useAppRouterCookies
} from "../test/access-token-helpers.js";
import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  locationOf,
  login,
  setCookies,
  setupFlowServer
} from "../test/flow-harness.js";
import type { Auth0ClientOptions } from "./types/options.js";

vi.mock("next/headers.js", () => nextHeadersMock());

const tenant = setupFlowServer();
isolateEnvironment();

const redirectUri = (res: Response) =>
  locationOf(res).searchParams.get("redirect_uri");

/** The cookies of a login that matter for `Secure`: the transaction and the session. */
async function secureFlags(
  options: Parameters<typeof createClient>[0],
  baseUrl: string = FLOW.appBaseUrl
) {
  const browser = new Browser(createClient(options), baseUrl);
  const { loginRes, callbackRes } = await login(browser);
  const cookiesOf = (res: Response, prefix: string) =>
    Object.values(setCookies(res)).filter(
      (c) => c.name.startsWith(prefix) && c.value
    );
  const [txn] = cookiesOf(loginRes, "__txn_");
  const [session] = cookiesOf(callbackRes, "__session");
  return { txn: !!txn.secure, session: !!session.secure };
}

describe("appBaseUrl as a single string", () => {
  it("is the origin of the callback URL, whatever the request says", async () => {
    const browser = new Browser(
      createClient({ appBaseUrl: "https://app.example.com" }),
      "http://internal-host:8080"
    );

    const res = await browser.get("/auth/login", {
      "x-forwarded-host": "other.example.com"
    });

    expect(redirectUri(res)).toBe("https://app.example.com/auth/callback");
  });

  it("is the redirect_uri of the code exchange too", async () => {
    const browser = new Browser(
      createClient({ appBaseUrl: "https://app.example.com" }),
      "https://app.example.com"
    );

    await login(browser);

    expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
      "https://app.example.com/auth/callback"
    );
  });

  it("can have a path", async () => {
    const browser = new Browser(
      createClient({ appBaseUrl: "https://app.example.com/base" }),
      "https://app.example.com"
    );

    const res = await browser.get("/auth/login");

    expect(redirectUri(res)).toBe("https://app.example.com/base/auth/callback");
  });

  it("refuses a value that is not a URL when the client is built", () => {
    expect(() => createClient({ appBaseUrl: "not-a-url" })).toThrow(TypeError);
  });
});

describe("appBaseUrl as a list of origins", () => {
  const origins = ["https://app.example.com", "https://myapp.vercel.app"];

  it("is refused when it is empty", () => {
    expect(() => createClient({ appBaseUrl: [] })).toThrow(
      /APP_BASE_URL array configuration cannot be empty/
    );
  });

  it("is refused when an entry is not a URL", () => {
    expect(() =>
      createClient({ appBaseUrl: ["https://valid.com", "not-a-url"] })
    ).toThrow();
  });

  it("uses the entry that is the origin of the request", async () => {
    const client = createClient({ appBaseUrl: origins });

    const first = await new Browser(client, origins[0]).get("/auth/login");
    const second = await new Browser(client, origins[1]).get("/auth/login");

    expect(redirectUri(first)).toBe("https://app.example.com/auth/callback");
    expect(redirectUri(second)).toBe("https://myapp.vercel.app/auth/callback");
  });

  it("matches on the forwarded host and protocol of a proxy", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client, "http://internal-host:3000");

    const res = await browser.get("/auth/login", {
      "x-forwarded-proto": "https",
      "x-forwarded-host": "myapp.vercel.app"
    });

    expect(redirectUri(res)).toBe("https://myapp.vercel.app/auth/callback");
  });

  it("reads the first value of a forwarded header that has several", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client, "http://internal-host:3000");

    const res = await browser.get("/auth/login", {
      "x-forwarded-proto": "https, http",
      "x-forwarded-host": "app.example.com, proxy.internal"
    });

    expect(redirectUri(res)).toBe("https://app.example.com/auth/callback");
  });

  it("refuses a request from an origin that is not in the list", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client, "https://evil.example.com");

    await expect(browser.get("/auth/login")).rejects.toMatchObject({
      name: "InvalidConfigurationError",
      message: expect.stringContaining(
        "does not contain a match for the current request origin"
      )
    });
    expect(browser.cookieNames).toEqual([]);
  });

  it("refuses a forwarded host that is not in the list, even when the request itself is from a listed origin", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client, origins[0]);

    await expect(
      browser.get("/auth/login", {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "evil.example.com"
      })
    ).rejects.toMatchObject({ name: "InvalidConfigurationError" });
  });

  it("finishes a login on the origin it started on", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client, origins[1]);

    const { callbackRes } = await login(browser);

    expect(callbackRes.status).toBe(307);
    expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
      "https://myapp.vercel.app/auth/callback"
    );
  });

  it("reads APP_BASE_URL as a list when it has commas", async () => {
    vi.stubEnv(
      "APP_BASE_URL",
      "https://app.example.com, https://myapp.vercel.app"
    );
    const client = createClient({ appBaseUrl: undefined });

    const res = await new Browser(client, origins[1]).get("/auth/login");

    expect(redirectUri(res)).toBe("https://myapp.vercel.app/auth/callback");
  });

  it("needs a request to choose from the list", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client);
    useAppRouterCookies(browser);

    await expect(client.startInteractiveLogin()).rejects.toMatchObject({
      name: "InvalidConfigurationError",
      message: expect.stringContaining("a request context is not available")
    });
    releaseAppRouterCookies();
  });

  it("is used with the request when startInteractiveLogin is given one", async () => {
    const client = createClient({ appBaseUrl: origins });
    const browser = new Browser(client, origins[1]);

    const res = await client.startInteractiveLogin({}, browser.request("/"));

    expect(redirectUri(res)).toBe("https://myapp.vercel.app/auth/callback");
  });
});

describe("appBaseUrl left out: it is the origin of the request", () => {
  const dynamic = () => createClient({ appBaseUrl: undefined });

  it("takes the url of the request", async () => {
    const res = await new Browser(
      dynamic(),
      "http://myapp.example.com:4000"
    ).get("/auth/login");

    expect(redirectUri(res)).toBe(
      "http://myapp.example.com:4000/auth/callback"
    );
  });

  it("takes the host header over the url", async () => {
    const res = await new Browser(dynamic(), "http://internal:3000").get(
      "/auth/login",
      { host: "public.example.com" }
    );

    expect(redirectUri(res)).toBe("http://public.example.com/auth/callback");
  });

  it("takes the forwarded host and protocol over both", async () => {
    const res = await new Browser(dynamic(), "http://internal:3000").get(
      "/auth/login",
      {
        host: "internal:3000",
        "x-forwarded-proto": "https",
        "x-forwarded-host": "public.example.com"
      }
    );

    expect(redirectUri(res)).toBe("https://public.example.com/auth/callback");
  });

  it("takes the first of several forwarded values", async () => {
    const res = await new Browser(dynamic(), "http://internal:3000").get(
      "/auth/login",
      {
        "x-forwarded-proto": "https,http",
        "x-forwarded-host": "public.example.com, cdn.example.net"
      }
    );

    expect(redirectUri(res)).toBe("https://public.example.com/auth/callback");
  });

  it("refuses a protocol that is not http or https", async () => {
    await expect(
      new Browser(dynamic(), "http://internal:3000").get("/auth/login", {
        "x-forwarded-proto": "javascript",
        "x-forwarded-host": "public.example.com"
      })
    ).rejects.toMatchObject({
      name: "InvalidConfigurationError",
      message: expect.stringContaining(
        "the request origin could not be determined"
      )
    });
  });

  it("sends the origin it inferred to the token endpoint, and returns there after the login", async () => {
    const browser = new Browser(dynamic(), "https://public.example.com");

    const { callbackRes } = await login(browser, {
      query: { returnTo: "/dashboard" }
    });

    expect(tenant.tokenCalls[0].body.get("redirect_uri")).toBe(
      "https://public.example.com/auth/callback"
    );
    expect(locationOf(callbackRes).origin).toBe("https://public.example.com");
    expect(locationOf(callbackRes).pathname).toBe("/dashboard");
  });

  it("needs a request when there is none to take it from", async () => {
    const client = dynamic();
    const browser = new Browser(client);
    useAppRouterCookies(browser);

    await expect(client.startInteractiveLogin()).rejects.toMatchObject({
      name: "InvalidConfigurationError",
      message: expect.stringContaining("a request context is not available")
    });
    releaseAppRouterCookies();
  });
});

describe("the Secure flag of the cookies follows appBaseUrl", () => {
  it("is off for an http appBaseUrl", async () => {
    expect(await secureFlags({ appBaseUrl: "http://localhost:3000" })).toEqual({
      txn: false,
      session: false
    });
  });

  it("is on for an https appBaseUrl", async () => {
    expect(
      await secureFlags(
        { appBaseUrl: "https://app.example.com" },
        "https://app.example.com"
      )
    ).toEqual({ txn: true, session: true });
  });

  it("is on for an https appBaseUrl even when the options turn it off", async () => {
    expect(
      await secureFlags(
        {
          appBaseUrl: "https://app.example.com",
          session: { cookie: { secure: false } },
          transactionCookie: { secure: false }
        },
        "https://app.example.com"
      )
    ).toEqual({ txn: true, session: true });
  });

  it("is on for an https APP_BASE_URL even when AUTH0_COOKIE_SECURE is false", async () => {
    vi.stubEnv("APP_BASE_URL", "https://app.example.com");
    vi.stubEnv("AUTH0_COOKIE_SECURE", "false");

    expect(
      await secureFlags({ appBaseUrl: undefined }, "https://app.example.com")
    ).toEqual({ txn: true, session: true });
  });

  it("is on when every entry of a list is https", async () => {
    expect(
      await secureFlags(
        {
          appBaseUrl: ["https://app.example.com", "https://myapp.vercel.app"],
          session: { cookie: { secure: false } }
        },
        "https://myapp.vercel.app"
      )
    ).toEqual({ txn: true, session: true });
  });

  it("follows the options on an http appBaseUrl", async () => {
    expect(
      await secureFlags({
        appBaseUrl: "http://localhost:3000",
        session: { cookie: { secure: true } },
        transactionCookie: { secure: true }
      })
    ).toEqual({ txn: true, session: true });
  });

  it("follows AUTH0_COOKIE_SECURE for the session on an http appBaseUrl, and not for the transaction", async () => {
    vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

    expect(await secureFlags({ appBaseUrl: "http://localhost:3000" })).toEqual({
      txn: false,
      session: true
    });
  });

  it("lets session.cookie.secure win over AUTH0_COOKIE_SECURE on an http appBaseUrl", async () => {
    vi.stubEnv("AUTH0_COOKIE_SECURE", "true");

    expect(
      await secureFlags({
        appBaseUrl: "http://localhost:3000",
        session: { cookie: { secure: false } }
      })
    ).toEqual({ txn: false, session: false });
  });

  describe("with no appBaseUrl", () => {
    it("is off in development, and a warning says appBaseUrl is not configured", async () => {
      vi.stubEnv("NODE_ENV", "development");
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

      const flags = await secureFlags({
        appBaseUrl: undefined,
        session: { cookie: { secure: false } },
        transactionCookie: { secure: false }
      });

      expect(flags).toEqual({ txn: false, session: false });
      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("'appBaseUrl' is not configured")
      );
      warn.mockRestore();
    });

    it("is on by default in production", async () => {
      vi.stubEnv("NODE_ENV", "production");

      expect(
        await secureFlags({ appBaseUrl: undefined }, "https://app.example.com")
      ).toEqual({ txn: true, session: true });
    });

    const refused: [
      string,
      { env?: Record<string, string>; options?: Partial<Auth0ClientOptions> }
    ][] = [
      ["AUTH0_COOKIE_SECURE=false", { env: { AUTH0_COOKIE_SECURE: "false" } }],
      [
        "session.cookie.secure false",
        { options: { session: { cookie: { secure: false } } } }
      ],
      [
        "transactionCookie.secure false",
        { options: { transactionCookie: { secure: false } } }
      ],
      [
        "anonymousSession.cookie.secure false",
        {
          options: {
            anonymousSession: { enabled: true, cookie: { secure: false } }
          }
        }
      ]
    ];
    it.each(refused)("refuses %s in production", (_name, { env, options }) => {
      vi.stubEnv("NODE_ENV", "production");
      for (const [name, value] of Object.entries(env ?? {})) {
        vi.stubEnv(name, value);
      }

      expect(() => createClient({ appBaseUrl: undefined, ...options })).toThrow(
        InvalidConfigurationError
      );
    });
  });
});

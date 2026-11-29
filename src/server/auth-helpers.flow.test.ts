import { IncomingMessage, ServerResponse } from "http";
import { Socket } from "net";
import React from "react";
import type { NextApiRequest, NextApiResponse } from "next";
import { redirect } from "next/navigation.js";
import { NextRequest, NextResponse } from "next/server.js";
import ReactDOMServer from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  Browser,
  createClient,
  FLOW,
  isolateEnvironment,
  login,
  setupFlowServer
} from "../test/flow-harness.js";

// The App Router forms read the session with `cookies()`. It is backed by `jar.cookies`, which a
// test points at the browser's cookies.
const jar = vi.hoisted(() => ({ cookies: new Map<string, string>() }));

vi.mock("next/headers.js", () => ({
  headers: vi.fn().mockResolvedValue(new Headers()),
  cookies: vi.fn(async () => ({
    getAll: () => [...jar.cookies].map(([name, value]) => ({ name, value })),
    get: (name: string) =>
      jar.cookies.has(name)
        ? { name, value: jar.cookies.get(name) }
        : undefined,
    has: (name: string) => jar.cookies.has(name),
    set: (cookie: string | { name: string; value: string }, value?: string) => {
      const [name, val] =
        typeof cookie === "string"
          ? [cookie, value ?? ""]
          : [cookie.name, cookie.value];
      if (val) {
        jar.cookies.set(name, val);
      } else {
        jar.cookies.delete(name);
      }
    },
    delete: (name: string) => jar.cookies.delete(name)
  }))
}));

// `redirect()` is the real one, which throws NEXT_REDIRECT; the mock only lets a test see the call.
vi.mock("next/navigation.js", async (importActual) => {
  const actual = await importActual<typeof import("next/navigation.js")>();
  return { ...actual, redirect: vi.fn(actual.redirect) };
});

const tenant = setupFlowServer();
isolateEnvironment();

const defaultTokenResponse = tenant.tokenResponse;
beforeEach(() => {
  tenant.tokenResponse = defaultTokenResponse;
  jar.cookies = new Map();
  vi.mocked(redirect).mockClear();
});

/** A client and a browser with a login session; `cookies()` is the browser's. */
async function loggedIn(options: Parameters<typeof createClient>[0] = {}) {
  const client = createClient(options);
  const browser = new Browser(client);
  await login(browser);
  jar.cookies = browser.cookies;
  return { client, browser };
}

/** A client with no session; `cookies()` is empty. */
function loggedOut(options: Parameters<typeof createClient>[0] = {}) {
  const client = createClient(options);
  return { client, browser: new Browser(client) };
}

/** A Pages Router request, with the cookies of the browser (none when it has none). */
function pagesRequest(browser: Browser) {
  return Object.assign(new IncomingMessage(new Socket()), {
    headers: browser.cookies.size ? { cookie: browser.cookieHeader } : {},
    cookies: Object.fromEntries(browser.cookies)
  });
}

function pagesApiMock(browser: Browser) {
  const req = pagesRequest(browser) as unknown as NextApiRequest;
  const res = new ServerResponse(req) as unknown as NextApiResponse;
  res.status = vi.fn().mockReturnValue(res);
  res.json = vi.fn();
  return { req, res };
}

function pagesContext(browser: Browser, resolvedUrl = "/protected") {
  const req = pagesRequest(browser);
  return { resolvedUrl, req, res: new ServerResponse(req), query: {} };
}

const notAuthenticated = {
  error: "not_authenticated",
  description:
    "The user does not have an active session or is not authenticated"
};

describe("withApiAuthRequired, App Router", () => {
  // Main: "should protect an API route".
  it("answers 401 with a JSON error and does not call the handler when there is no session", async () => {
    const { client, browser } = loggedOut();
    const route = vi.fn(async () => NextResponse.json({ protected: true }));
    const handler = client.withApiAuthRequired(route);

    const res = (await handler(
      browser.request("/api/protected"),
      {}
    )) as Response;

    expect(res.status).toBe(401);
    expect(await res.json()).toEqual(notAuthenticated);
    expect(route).not.toHaveBeenCalled();
  });

  it("answers 401 for a session cookie that cannot be read", async () => {
    const { client, browser } = loggedOut();
    jar.cookies = new Map([["__session", "not-a-session"]]);
    browser.cookies.set("__session", "not-a-session");
    const handler = client.withApiAuthRequired(async () =>
      NextResponse.json({ protected: true })
    );

    const res = (await handler(
      browser.request("/api/protected"),
      {}
    )) as Response;

    expect(res.status).toBe(401);
  });

  // Main: "allow access to an API route with a valid session".
  it("runs the handler and returns its answer when there is a session", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withApiAuthRequired(async () =>
      NextResponse.json({ foo: "bar" })
    );

    const res = (await handler(
      browser.request("/api/protected"),
      {}
    )) as Response;

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ foo: "bar" });
  });

  // Main: "allow access to an API route that updates the cookies".
  it("keeps the cookies and headers the handler sets on its answer", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withApiAuthRequired(async () => {
      const res = NextResponse.json({ foo: "bar" });
      res.cookies.set("foo", "bar");
      res.headers.set("baz", "bar");
      return res;
    });

    const res = (await handler(
      browser.request("/api/protected"),
      {}
    )) as NextResponse;

    expect(res.status).toBe(200);
    expect(res.cookies.get("foo")?.value).toBe("bar");
    expect(res.headers.get("baz")).toBe("bar");
  });

  // Main: "should allow access when called with a plain Request (Next.js 16 proxy.ts scenario)".
  it("accepts a plain Request and hands the handler a NextRequest", async () => {
    const { client, browser } = await loggedIn();
    const seen: unknown[] = [];
    const handler = client.withApiAuthRequired(async (req: Request) => {
      seen.push(req);
      return NextResponse.json({ foo: "bar" });
    });
    const request = new Request(`${FLOW.appBaseUrl}/api/protected`, {
      headers: { cookie: browser.cookieHeader }
    });

    const res = (await handler(request as never, {})) as Response;

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ foo: "bar" });
    expect(seen[0]).toBeInstanceOf(NextRequest);
  });

  it("returns a plain Response of the handler as a NextResponse, with its status and headers", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withApiAuthRequired(
      async () =>
        new Response("created", {
          status: 201,
          headers: { "x-from-handler": "yes" }
        })
    );

    const res = (await handler(
      browser.request("/api/protected"),
      {}
    )) as Response;

    expect(res).toBeInstanceOf(NextResponse);
    expect(res.status).toBe(201);
    expect(res.headers.get("x-from-handler")).toBe("yes");
    expect(await res.text()).toBe("created");
  });

  it("passes the request and the route context to the handler", async () => {
    const { client, browser } = await loggedIn();
    const route = vi.fn(async () => NextResponse.json({}));
    const handler = client.withApiAuthRequired(route);
    const request = browser.request("/api/items/7?x=1");
    const context = { params: Promise.resolve({ id: "7" }) };

    await handler(request, context);

    expect(route).toHaveBeenCalledTimes(1);
    expect(route).toHaveBeenCalledWith(request, context);
  });

  it("lets the handler read the session", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withApiAuthRequired(async () => {
      const session = await client.getSession();
      return NextResponse.json({ sub: session?.user.sub });
    });

    const res = (await handler(
      browser.request("/api/protected"),
      {}
    )) as Response;

    expect(await res.json()).toEqual({ sub: FLOW.sub });
  });

  it("lets an error of the handler through", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withApiAuthRequired(async () => {
      throw new Error("handler failed");
    });

    await expect(
      handler(browser.request("/api/protected"), {})
    ).rejects.toThrow("handler failed");
  });
});

describe("withApiAuthRequired, Pages Router", () => {
  // Main: pages router "should protect an API route".
  it("answers 401 with a JSON error and does not call the handler when there is no session", async () => {
    const { client, browser } = loggedOut();
    const { req, res } = pagesApiMock(browser);
    const route = vi.fn();
    const handler = client.withApiAuthRequired(route);

    await handler(req, res);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith(notAuthenticated);
    expect(route).not.toHaveBeenCalled();
  });

  // Main: pages router "allow access to an API route with a valid session".
  it("runs the handler with the request and the response when there is a session", async () => {
    const { client, browser } = await loggedIn();
    const { req, res } = pagesApiMock(browser);
    const handler = client.withApiAuthRequired(
      async (_req: NextApiRequest, response: NextApiResponse) =>
        response.status(200).json({ foo: "bar" })
    );

    await handler(req, res);

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json).toHaveBeenCalledWith({ foo: "bar" });
  });

  it("waits for an asynchronous handler", async () => {
    const { client, browser } = await loggedIn();
    const { req, res } = pagesApiMock(browser);
    const order: string[] = [];
    const handler = client.withApiAuthRequired(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      order.push("handler done");
    });

    await handler(req, res);
    order.push("wrapper done");

    expect(order).toEqual(["handler done", "wrapper done"]);
  });

  it("reads the session from the request it is given", async () => {
    const { client, browser } = await loggedIn();
    // `cookies()` has nothing: the Pages Router form must use the request.
    jar.cookies = new Map();
    const { req, res } = pagesApiMock(browser);
    const route = vi.fn(async (_req, response) => response.status(204).end());
    const handler = client.withApiAuthRequired(route);

    await handler(req, res);

    expect(route).toHaveBeenCalledTimes(1);
  });
});

describe("withPageAuthRequired, App Router", () => {
  const page = () => Promise.resolve(React.createElement("div", {}, "foo"));

  // Main: "should protect a page".
  it("redirects to the login route when there is no session", async () => {
    const { client } = loggedOut();
    const handler = client.withPageAuthRequired(page);

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledWith("/auth/login");
  });

  it("redirects to the login route for a session cookie that cannot be read", async () => {
    const { client } = loggedOut();
    jar.cookies = new Map([["__session", "not-a-session"]]);
    const handler = client.withPageAuthRequired(page);

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledWith("/auth/login");
  });

  // Main: "should protect a page and redirect to returnTo option".
  it("adds the returnTo option to the login URL, encoded", async () => {
    const { client } = loggedOut();
    const handler = client.withPageAuthRequired(page, { returnTo: "/foo" });

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledWith("/auth/login?returnTo=%2Ffoo");
  });

  it("encodes a returnTo with a query string and special characters", async () => {
    const { client } = loggedOut();
    const handler = client.withPageAuthRequired(page, {
      returnTo: "/foo?bar=baz&qux=a b#x"
    });

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledWith(
      `/auth/login?returnTo=${encodeURIComponent("/foo?bar=baz&qux=a b#x")}`
    );
  });

  // Main: "should protect a page and redirect to returnTo fn option".
  it("calls a returnTo function with the page props and uses what it returns", async () => {
    const { client } = loggedOut();
    const handler = client.withPageAuthRequired(page, {
      async returnTo({ params, searchParams }: any) {
        const query = new URLSearchParams(await searchParams).toString();
        return `/foo/${(await params).slug}${query ? `?${query}` : ""}`;
      }
    });

    await expect(
      handler({
        params: Promise.resolve({ slug: "bar" }),
        searchParams: Promise.resolve({ foo: "bar" })
      })
    ).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledWith(
      "/auth/login?returnTo=%2Ffoo%2Fbar%3Ffoo%3Dbar"
    );
  });

  it("accepts a returnTo function that is not async", async () => {
    const { client } = loggedOut();
    const handler = client.withPageAuthRequired(page, {
      returnTo: () => "/sync"
    });

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledWith("/auth/login?returnTo=%2Fsync");
  });

  // Main: "should allow access to a page with a valid session".
  it("renders the page when there is a session", async () => {
    const { client } = await loggedIn();
    const handler = client.withPageAuthRequired(page);

    const res = await handler({});

    expect(ReactDOMServer.renderToString(res as React.ReactElement)).toBe(
      "<div>foo</div>"
    );
    expect(redirect).not.toHaveBeenCalled();
  });

  it("passes the page props to the page", async () => {
    const { client } = await loggedIn();
    const inner = vi.fn(page);
    const handler = client.withPageAuthRequired(inner);
    const props = {
      params: Promise.resolve({ slug: "bar" }),
      searchParams: Promise.resolve({ a: "1" })
    };

    await handler(props);

    expect(inner).toHaveBeenCalledTimes(1);
    expect(inner).toHaveBeenCalledWith(props);
  });

  it("does not call the page when it redirects", async () => {
    const { client } = loggedOut();
    const inner = vi.fn(page);
    const handler = client.withPageAuthRequired(inner);

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(inner).not.toHaveBeenCalled();
  });

  // Main: "should use a custom login url" (it passed the URL to the factory).
  it("uses the login route of the `routes` option", async () => {
    const { client } = loggedOut({
      routes: { login: "/api/auth/custom-login" }
    });
    const handler = client.withPageAuthRequired(page);

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledWith("/api/auth/custom-login");
  });

  it("uses the login route of NEXT_PUBLIC_LOGIN_ROUTE", async () => {
    vi.stubEnv("NEXT_PUBLIC_LOGIN_ROUTE", "/env-login");
    const { client } = loggedOut();
    const handler = client.withPageAuthRequired(page, { returnTo: "/x" });

    await expect(handler({})).rejects.toThrowError("NEXT_REDIRECT");

    expect(redirect).toHaveBeenCalledWith("/env-login?returnTo=%2Fx");
  });
});

describe("withPageAuthRequired, Pages Router", () => {
  const redirectTo = (destination: string) => ({
    redirect: { destination, permanent: false }
  });

  // Main: pages router "should protect a page".
  it("redirects to the login route with the page URL as returnTo when there is no session", async () => {
    const { client, browser } = loggedOut();
    const handler = client.withPageAuthRequired();

    const res = await handler(pagesContext(browser) as never);

    expect(res).toEqual(
      redirectTo(`/auth/login?returnTo=${encodeURIComponent("/protected")}`)
    );
  });

  it("keeps the query string of the page URL in the returnTo", async () => {
    const { client, browser } = loggedOut();
    const handler = client.withPageAuthRequired();

    const res = await handler(
      pagesContext(browser, "/protected?a=1&b=2") as never
    );

    expect(res).toEqual(
      redirectTo(
        `/auth/login?returnTo=${encodeURIComponent("/protected?a=1&b=2")}`
      )
    );
  });

  // Main: "should accept a custom returnTo url", "should preserve multiple query params in the returnTo URL".
  it("uses the returnTo option instead of the page URL", async () => {
    const { client, browser } = loggedOut();
    const handler = client.withPageAuthRequired({
      returnTo: "/foo?bar=baz&qux=quux"
    });

    const res = await handler(pagesContext(browser) as never);

    expect(res).toEqual(
      redirectTo(
        `/auth/login?returnTo=${encodeURIComponent("/foo?bar=baz&qux=quux")}`
      )
    );
  });

  // Main: "should use a custom login url".
  it("uses the login route of the `routes` option", async () => {
    const { client, browser } = loggedOut({
      routes: { login: "/api/auth/custom-login" }
    });
    const handler = client.withPageAuthRequired();

    const res = await handler(pagesContext(browser) as never);

    expect(res).toEqual(
      redirectTo(
        `/api/auth/custom-login?returnTo=${encodeURIComponent("/protected")}`
      )
    );
  });

  it("does not call getServerSideProps when it redirects", async () => {
    const { client, browser } = loggedOut();
    const getServerSideProps = vi.fn(async () => ({ props: {} }));
    const handler = client.withPageAuthRequired({ getServerSideProps });

    await handler(pagesContext(browser) as never);

    expect(getServerSideProps).not.toHaveBeenCalled();
  });

  // Main: "should allow access to a page with a valid session".
  it("gives the page the user of the session", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withPageAuthRequired();
    const context = pagesContext(browser);
    const session = await client.getSession(context.req as never);

    const res = await handler(context as never);

    expect(session?.user.sub).toBe(FLOW.sub);
    expect(res).toEqual({ props: { user: session?.user } });
  });

  // Main: "should accept custom server-side props".
  it("merges the props of getServerSideProps with the user, and gives it the context", async () => {
    const { client, browser } = await loggedIn();
    const getServerSideProps = vi.fn().mockResolvedValue({
      props: { customProp: "value" }
    });
    const handler = client.withPageAuthRequired({ getServerSideProps });
    const context = pagesContext(browser);
    const session = await client.getSession(context.req as never);

    const res = await handler(context as never);

    expect(res).toEqual({
      props: { customProp: "value", user: session?.user }
    });
    expect(getServerSideProps).toHaveBeenCalledWith(
      expect.objectContaining({
        req: expect.any(IncomingMessage),
        res: expect.any(ServerResponse),
        query: {},
        resolvedUrl: "/protected"
      })
    );
  });

  // Main: "should allow to override the user prop", "... with async props".
  it("lets getServerSideProps override the user prop", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withPageAuthRequired({
      getServerSideProps: async () => ({ props: { user: { sub: "foo" } } })
    });

    const res = await handler(pagesContext(browser) as never);

    expect(res).toEqual({ props: { user: { sub: "foo" } } });
  });

  it("lets getServerSideProps override the user prop with async props", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withPageAuthRequired({
      getServerSideProps: async () => ({
        props: Promise.resolve({ user: { sub: "foo" } })
      })
    });

    const res = await handler(pagesContext(browser) as never);

    expect(res).toEqual({ props: { user: { sub: "foo" } } });
  });

  // Main: "should allow access to a page with a valid session and async props".
  it("adds the user to async props", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withPageAuthRequired({
      getServerSideProps: () => Promise.resolve({ props: Promise.resolve({}) })
    });
    const context = pagesContext(browser);
    const session = await client.getSession(context.req as never);

    const res = await handler(context as never);

    expect(res).toEqual({ props: { user: session?.user } });
  });

  it("keeps the other keys of the result of getServerSideProps", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withPageAuthRequired({
      getServerSideProps: async () => ({
        props: { a: 1 },
        notFound: false,
        revalidate: 5
      })
    });

    const res: any = await handler(pagesContext(browser) as never);

    expect(res).toMatchObject({
      props: { a: 1 },
      notFound: false,
      revalidate: 5
    });
    expect(res.props.user.sub).toBe(FLOW.sub);
  });

  // Main: "should save session when getServerSideProps completes async". Main replaced
  // `updateSession` with a mock; here it runs for real and sets the cookie on the response.
  it("lets getServerSideProps save the session after an await", async () => {
    const { client, browser } = await loggedIn();
    const handler = client.withPageAuthRequired({
      async getServerSideProps(ctx) {
        await Promise.resolve();
        const session = await client.getSession(ctx.req as never);
        await client.updateSession(ctx.req as never, ctx.res as never, {
          ...session!,
          test: "Hello World!"
        });
        return { props: {} };
      }
    });
    const context = pagesContext(browser);

    const res: any = await handler(context as never);

    expect(res.props.user.sub).toBe(FLOW.sub);
    const setCookie = context.res.getHeader("set-cookie");
    expect(String(setCookie)).toContain("__session");
  });
});

/**
 * @vitest-environment jsdom
 */

import React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { SWRConfig } from "swr";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AnonymousSession } from "../../types/index.js";
import { useAnonymousSession } from "./use-anonymous-session.js";

const session: AnonymousSession = {
  id: "anon@uuid-1",
  accessToken: "tok",
  expiresAt: Math.floor(Date.now() / 1000) + 3600,
  metadata: {}
};

// Fresh SWR cache per hook so tests do not share state.
const wrapper = ({ children }: { children: React.ReactNode }) =>
  React.createElement(
    SWRConfig,
    {
      value: {
        provider: () => new Map(),
        shouldRetryOnError: false,
        dedupingInterval: 0
      }
    },
    children
  );

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("useAnonymousSession (coverage)", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  const savedRoute = process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE;
  const savedBasePath = process.env.NEXT_PUBLIC_BASE_PATH;

  beforeEach(() => {
    delete process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE;
    delete process.env.NEXT_PUBLIC_BASE_PATH;
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    if (savedRoute === undefined)
      delete process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE;
    else process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE = savedRoute;
    if (savedBasePath === undefined) delete process.env.NEXT_PUBLIC_BASE_PATH;
    else process.env.NEXT_PUBLIC_BASE_PATH = savedBasePath;
  });

  it("invalidate() from the error state refetches and recovers once the route succeeds", async () => {
    fetchMock.mockImplementationOnce(
      async () => new Response("", { status: 500 })
    );
    fetchMock.mockImplementation(async () => jsonResponse(session));

    const { result } = renderHook(() => useAnonymousSession(), { wrapper });

    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.error?.message).toBe(
      "Failed to load anonymous session"
    );
    expect(result.current.anonymous).toBeNull();
    expect(result.current.isLoading).toBe(false);

    await act(async () => {
      await result.current.invalidate();
    });

    await waitFor(() => expect(result.current.anonymous).toEqual(session));
    expect(result.current.error).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("uses the default route, then the env route, with the base path applied", async () => {
    fetchMock.mockImplementation(
      async () => new Response(null, { status: 204 })
    );

    const first = renderHook(() => useAnonymousSession(), { wrapper });
    await waitFor(() => expect(first.result.current.isLoading).toBe(false));
    expect(fetchMock).toHaveBeenCalledWith("/auth/anonymous-session");

    process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE = "/env/anon";
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    const second = renderHook(() => useAnonymousSession(), { wrapper });
    await waitFor(() => expect(second.result.current.isLoading).toBe(false));
    expect(fetchMock).toHaveBeenCalledWith("/docs/env/anon");
  });

  it("prefers the route option over the env route", async () => {
    process.env.NEXT_PUBLIC_ANONYMOUS_SESSION_ROUTE = "/env/anon";
    fetchMock.mockImplementation(async () => jsonResponse(session));

    const { result } = renderHook(
      () => useAnonymousSession({ route: "/opt/anon" }),
      { wrapper }
    );

    await waitFor(() => expect(result.current.anonymous).toEqual(session));
    expect(fetchMock).toHaveBeenCalledWith("/opt/anon");
    expect(fetchMock).not.toHaveBeenCalledWith("/env/anon");
  });

  it("reports isLoading while the first request is pending and no session yet", () => {
    fetchMock.mockImplementation(() => new Promise(() => {}));

    const { result } = renderHook(() => useAnonymousSession(), { wrapper });

    expect(result.current.isLoading).toBe(true);
    expect(result.current.anonymous).toBeNull();
    expect(result.current.error).toBeNull();
  });
});

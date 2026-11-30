/**
 * @vitest-environment jsdom
 */

import React from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { SWRConfig } from "swr";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { User } from "../../types/index.js";
import { useUser } from "./use-user.js";

const user: User = {
  sub: "user_1",
  name: "User One",
  email: "one@example.com"
};

const wrapper = ({ children }: { children: React.ReactNode }) => (
  <SWRConfig
    value={{
      provider: () => new Map(),
      shouldRetryOnError: false,
      dedupingInterval: 0
    }}
  >
    {children}
  </SWRConfig>
);

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("useUser (coverage)", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  const savedRoute = process.env.NEXT_PUBLIC_PROFILE_ROUTE;
  const savedBasePath = process.env.NEXT_PUBLIC_BASE_PATH;

  beforeEach(() => {
    delete process.env.NEXT_PUBLIC_PROFILE_ROUTE;
    delete process.env.NEXT_PUBLIC_BASE_PATH;
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    if (savedRoute === undefined) delete process.env.NEXT_PUBLIC_PROFILE_ROUTE;
    else process.env.NEXT_PUBLIC_PROFILE_ROUTE = savedRoute;
    if (savedBasePath === undefined) delete process.env.NEXT_PUBLIC_BASE_PATH;
    else process.env.NEXT_PUBLIC_BASE_PATH = savedBasePath;
  });

  it("reports an Unauthorized error and no user when the profile route answers a non-2xx status", async () => {
    fetchMock.mockImplementation(async () => new Response("", { status: 401 }));

    const { result } = renderHook(() => useUser(), { wrapper });

    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.error?.message).toBe("Unauthorized");
    expect(result.current.user).toBeNull();
    expect(result.current.isLoading).toBe(false);
    expect(fetchMock).toHaveBeenCalledWith("/auth/profile");
  });

  it("invalidate() from the error state refetches and recovers once the route succeeds", async () => {
    fetchMock.mockImplementationOnce(
      async () => new Response("", { status: 401 })
    );
    fetchMock.mockImplementation(async () => jsonResponse(user));

    const { result } = renderHook(() => useUser(), { wrapper });
    await waitFor(() => expect(result.current.error).toBeTruthy());

    await act(async () => {
      await result.current.invalidate();
    });

    await waitFor(() => expect(result.current.user).toEqual(user));
    expect(result.current.error).toBeNull();
    expect(result.current.isLoading).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("invalidate() while the first request is still loading triggers a fresh fetch", async () => {
    let release: (res: Response) => void = () => {};
    fetchMock.mockImplementationOnce(
      () => new Promise<Response>((resolve) => (release = resolve))
    );
    fetchMock.mockImplementation(async () => jsonResponse(user));

    const { result } = renderHook(() => useUser(), { wrapper });

    expect(result.current.isLoading).toBe(true);
    expect(result.current.user).toBeUndefined();
    expect(result.current.error).toBeUndefined();

    await act(async () => {
      await result.current.invalidate();
    });

    await waitFor(() => expect(result.current.user).toEqual(user));
    expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2);

    // let the stale first request settle so it does not outlive the test
    await act(async () => {
      release(jsonResponse(user));
    });
  });

  it("returns a null user without an error when the route answers 204", async () => {
    fetchMock.mockImplementation(
      async () => new Response(null, { status: 204 })
    );

    const { result } = renderHook(() => useUser(), { wrapper });

    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await waitFor(() => expect(result.current.isLoading).toBe(false));
    expect(result.current.user).toBeNull();
    expect(result.current.error).toBeUndefined();
  });

  it("fetches the route option in preference to the env route and the default", async () => {
    process.env.NEXT_PUBLIC_PROFILE_ROUTE = "/env/profile";
    fetchMock.mockImplementation(async () => jsonResponse(user));

    const { result } = renderHook(
      () => useUser({ route: "/tenant-a/profile" }),
      {
        wrapper
      }
    );

    await waitFor(() => expect(result.current.user).toEqual(user));
    expect(fetchMock).toHaveBeenCalledWith("/tenant-a/profile");
    expect(fetchMock).not.toHaveBeenCalledWith("/env/profile");
  });

  it("falls back to NEXT_PUBLIC_PROFILE_ROUTE and applies NEXT_PUBLIC_BASE_PATH", async () => {
    process.env.NEXT_PUBLIC_PROFILE_ROUTE = "/env/profile";
    process.env.NEXT_PUBLIC_BASE_PATH = "/docs";
    fetchMock.mockImplementation(async () => jsonResponse(user));

    const { result } = renderHook(() => useUser(), { wrapper });

    await waitFor(() => expect(result.current.user).toEqual(user));
    expect(fetchMock).toHaveBeenCalledWith("/docs/env/profile");
  });
});

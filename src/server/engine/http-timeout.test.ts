import { describe, expect, it, vi } from "vitest";

import { withHttpTimeout } from "./http-timeout.js";

describe("withHttpTimeout", () => {
  it.each([undefined, null])(
    "returns the fetch as it is when httpTimeout is %s",
    (timeout) => {
      const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));

      expect(withHttpTimeout(fetchImpl, timeout)).toBe(fetchImpl);
    }
  );

  it("wraps the fetch when a timeout is set, and passes the request through", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));

    const wrapped = withHttpTimeout(fetchImpl, 5000);
    const response = await wrapped("https://tenant.auth0.com/x", {
      method: "POST"
    });

    expect(wrapped).not.toBe(fetchImpl);
    expect(await response.text()).toBe("ok");
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0][0]).toBe("https://tenant.auth0.com/x");
    expect(fetchImpl.mock.calls[0][1]).toMatchObject({ method: "POST" });
  });

  it("aborts a request that takes longer than the timeout", async () => {
    const fetchImpl = vi.fn(
      (_input: RequestInfo | URL, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(init.signal!.reason)
          );
        })
    );

    const wrapped = withHttpTimeout(fetchImpl, 20);

    await expect(
      wrapped("https://tenant.auth0.com/slow")
    ).rejects.toBeDefined();
  });

  it("does not abort a request that finishes in time", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("fast"));

    const response = await withHttpTimeout(
      fetchImpl,
      2000
    )("https://x.example.com/");

    expect(await response.text()).toBe("fast");
  });
});

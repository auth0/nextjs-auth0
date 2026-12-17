import { afterEach, describe, expect, it, vi } from "vitest";

import { createCookieContext } from "../../../test/cookie-context.js";
import type { CookieContext } from "./context.js";
import { NextCookieHandler } from "./cookie-handler.js";

describe("NextCookieHandler", () => {
  describe("reading", () => {
    it("getCookie returns the request cookie value", () => {
      const { ctx } = createCookieContext({ a: "1" });
      const handler = new NextCookieHandler({ sessionName: "__session" });

      expect(handler.getCookie("a", ctx)).toBe("1");
    });

    it("getCookie returns undefined for a missing cookie or without a context", () => {
      const { ctx } = createCookieContext({ a: "1" });
      const handler = new NextCookieHandler({ sessionName: "__session" });

      expect(handler.getCookie("missing", ctx)).toBeUndefined();
      expect(handler.getCookie("a")).toBeUndefined();
    });

    it("getCookies returns every request cookie, not only the session's", () => {
      const { ctx } = createCookieContext({
        a: "1",
        __session__0: "chunk",
        __txn_state: "txn"
      });
      const handler = new NextCookieHandler({ sessionName: "__session" });

      expect(handler.getCookies(ctx)).toEqual({
        a: "1",
        __session__0: "chunk",
        __txn_state: "txn"
      });
    });

    it("getCookies returns an empty object without a context", () => {
      const handler = new NextCookieHandler({ sessionName: "__session" });

      expect(handler.getCookies()).toEqual({});
    });
  });

  describe("setCookie", () => {
    it("writes the value and options to the response cookies", () => {
      const { ctx, res } = createCookieContext();
      const handler = new NextCookieHandler({ sessionName: "__session" });

      handler.setCookie(
        "__txn_abc",
        "value",
        {
          httpOnly: true,
          sameSite: "lax",
          secure: true,
          path: "/",
          maxAge: 60
        },
        ctx
      );

      expect(res.get("__txn_abc")).toMatchObject({
        name: "__txn_abc",
        value: "value",
        httpOnly: true,
        sameSite: "lax",
        secure: true,
        path: "/",
        maxAge: 60
      });
    });

    it("mirrors the write into the request cookies (read-after-write)", () => {
      const { ctx, req } = createCookieContext();
      const handler = new NextCookieHandler({ sessionName: "__session" });

      handler.setCookie("__txn_abc", "value", {}, ctx);

      expect(handler.getCookie("__txn_abc", ctx)).toBe("value");
      expect(req.get("__txn_abc")?.value).toBe("value");
    });

    it("does nothing without a response cookie store (read-only call)", () => {
      const { ctx, req } = createCookieContext();
      const readOnly: CookieContext = { reqCookies: ctx.reqCookies };
      const handler = new NextCookieHandler({ sessionName: "__session" });

      handler.setCookie("a", "1", {}, readOnly);

      expect(req.get("a")).toBeUndefined();
    });

    it("does nothing without a context", () => {
      const handler = new NextCookieHandler({ sessionName: "__session" });

      expect(() => handler.setCookie("a", "1", {})).not.toThrow();
    });

    describe("domain", () => {
      it("adds the domain to the session cookie", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          domain: "example.com"
        });

        handler.setCookie("__session", "v", { path: "/" }, ctx);

        expect(res.get("__session")?.domain).toBe("example.com");
      });

      it("adds the domain to each session chunk `name__<n>`", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          domain: "example.com"
        });

        handler.setCookie("__session__0", "v", {}, ctx);
        handler.setCookie("__session__12", "v", {}, ctx);

        expect(res.get("__session__0")?.domain).toBe("example.com");
        expect(res.get("__session__12")?.domain).toBe("example.com");
      });

      it("does not add the domain to cookies that are not the session's", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          domain: "example.com"
        });

        handler.setCookie("__txn_state", "v", {}, ctx);
        handler.setCookie("__session__x", "v", {}, ctx);
        handler.setCookie("__session_other", "v", {}, ctx);
        handler.setCookie("x__session__0", "v", {}, ctx);

        for (const name of [
          "__txn_state",
          "__session__x",
          "__session_other",
          "x__session__0"
        ]) {
          expect(res.get(name)?.domain).toBeUndefined();
        }
      });

      it("keeps a domain the caller already set", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          domain: "example.com"
        });

        handler.setCookie("__session", "v", { domain: "other.com" }, ctx);

        expect(res.get("__session")?.domain).toBe("other.com");
      });

      it("matches the session name literally, not as a pattern", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "my.session",
          domain: "example.com"
        });

        handler.setCookie("my.session__0", "v", {}, ctx);
        handler.setCookie("myXsession__0", "v", {}, ctx);

        expect(res.get("my.session__0")?.domain).toBe("example.com");
        expect(res.get("myXsession__0")?.domain).toBeUndefined();
      });

      it("adds nothing when no domain is configured", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({ sessionName: "__session" });

        handler.setCookie("__session", "v", {}, ctx);

        expect(res.get("__session")?.domain).toBeUndefined();
      });
    });

    describe("transient", () => {
      it("drops maxAge from session cookies", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          transient: true
        });

        handler.setCookie("__session__0", "v", { maxAge: 100 }, ctx);

        expect(res.get("__session__0")?.maxAge).toBeUndefined();
      });

      it("keeps maxAge on cookies that are not the session's", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          transient: true
        });

        handler.setCookie("__txn_state", "v", { maxAge: 100 }, ctx);

        expect(res.get("__txn_state")?.maxAge).toBe(100);
      });

      it("keeps maxAge when not transient", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({ sessionName: "__session" });

        handler.setCookie("__session__0", "v", { maxAge: 100 }, ctx);

        expect(res.get("__session__0")?.maxAge).toBe(100);
      });

      it("keeps the other attributes when dropping maxAge", () => {
        const { ctx, res } = createCookieContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          transient: true,
          domain: "example.com"
        });

        handler.setCookie(
          "__session__0",
          "v",
          { maxAge: 100, httpOnly: true, secure: true, path: "/app" },
          ctx
        );

        expect(res.get("__session__0")).toMatchObject({
          httpOnly: true,
          secure: true,
          path: "/app",
          domain: "example.com"
        });
      });
    });

    describe("write errors", () => {
      function throwingContext(extra: Partial<CookieContext> = {}) {
        const { ctx, req } = createCookieContext();
        const resCookies = {
          set: vi.fn(() => {
            throw new Error("Cookies can only be modified in a Server Action");
          })
        } as unknown as CookieContext["resCookies"];
        return { ctx: { ...ctx, resCookies, ...extra }, req };
      }

      it("rethrows a refused write", () => {
        const { ctx } = throwingContext();
        const handler = new NextCookieHandler({ sessionName: "__session" });

        expect(() => handler.setCookie("a", "1", {}, ctx)).toThrow(
          "Cookies can only be modified"
        );
      });

      it("swallows the error and flags writeFailed with ignoreWriteErrors", () => {
        const { ctx, req } = throwingContext({ ignoreWriteErrors: true });
        const handler = new NextCookieHandler({ sessionName: "__session" });

        expect(() => handler.setCookie("a", "1", {}, ctx)).not.toThrow();
        expect(ctx.writeFailed).toBe(true);
        // A write that did not happen is not mirrored.
        expect(req.get("a")).toBeUndefined();
      });

      it("swallows a refused delete with ignoreWriteErrors", () => {
        const { ctx } = throwingContext({ ignoreWriteErrors: true });
        const handler = new NextCookieHandler({ sessionName: "__session" });

        expect(() => handler.deleteCookie("a", ctx)).not.toThrow();
        expect(ctx.writeFailed).toBe(true);
      });
    });

    describe("when the request and response cookies are the same store (Server Action)", () => {
      function aliasedContext() {
        const jar = {
          set: vi.fn(),
          delete: vi.fn(),
          get: vi.fn(),
          getAll: vi.fn(() => [])
        };
        const ctx = {
          reqCookies: jar,
          resCookies: jar
        } as unknown as CookieContext;
        return { ctx, jar };
      }

      it("sets once, with every attribute, and does not mirror a bare set", () => {
        const { ctx, jar } = aliasedContext();
        const handler = new NextCookieHandler({ sessionName: "__session" });

        handler.setCookie(
          "__session__0",
          "v",
          { httpOnly: true, secure: true, sameSite: "lax", maxAge: 5 },
          ctx
        );

        expect(jar.set).toHaveBeenCalledTimes(1);
        expect(jar.set).toHaveBeenCalledWith("__session__0", "v", {
          httpOnly: true,
          secure: true,
          sameSite: "lax",
          maxAge: 5
        });
      });

      it("deletes once, with the cookie's own attributes, and does not mirror a bare delete", () => {
        const { ctx, jar } = aliasedContext();
        const handler = new NextCookieHandler({
          sessionName: "__session",
          domain: "example.com"
        });

        handler.deleteCookie("__session__0", ctx, { path: "/", secure: true });

        expect(jar.delete).not.toHaveBeenCalled();
        expect(jar.set).toHaveBeenCalledTimes(1);
        expect(jar.set).toHaveBeenCalledWith("__session__0", "", {
          path: "/",
          secure: true,
          domain: "example.com",
          maxAge: 0
        });
      });
    });
  });

  describe("deleteCookie", () => {
    afterEach(() => vi.useRealTimers());

    it("writes an empty value with maxAge 0 and the given attributes", () => {
      const { ctx, res } = createCookieContext({ __txn_abc: "x" });
      const handler = new NextCookieHandler({ sessionName: "__session" });

      handler.deleteCookie("__txn_abc", ctx, {
        path: "/app",
        secure: true,
        sameSite: "lax",
        httpOnly: true
      });

      expect(res.get("__txn_abc")).toMatchObject({
        value: "",
        maxAge: 0,
        path: "/app",
        secure: true,
        sameSite: "lax",
        httpOnly: true
      });
    });

    it("removes the cookie from the request cookies (read-after-delete)", () => {
      const { ctx, req } = createCookieContext({ __txn_abc: "x" });
      const handler = new NextCookieHandler({ sessionName: "__session" });

      handler.deleteCookie("__txn_abc", ctx);

      expect(req.has("__txn_abc")).toBe(false);
    });

    it("adds the domain to the deletion of a session cookie so the browser deletes it", () => {
      const { ctx, res } = createCookieContext({ __session__0: "x" });
      const handler = new NextCookieHandler({
        sessionName: "__session",
        domain: "example.com"
      });

      handler.deleteCookie("__session__0", ctx, { path: "/" });

      expect(res.get("__session__0")).toMatchObject({
        domain: "example.com",
        maxAge: 0
      });
    });

    it("does not add the domain to the deletion of other cookies", () => {
      const { ctx, res } = createCookieContext({ __txn_abc: "x" });
      const handler = new NextCookieHandler({
        sessionName: "__session",
        domain: "example.com"
      });

      handler.deleteCookie("__txn_abc", ctx, { path: "/" });

      expect(res.get("__txn_abc")?.domain).toBeUndefined();
    });

    it("does nothing without a response cookie store", () => {
      const { ctx, req } = createCookieContext({ a: "1" });
      const handler = new NextCookieHandler({ sessionName: "__session" });

      handler.deleteCookie("a", { reqCookies: ctx.reqCookies });

      expect(req.has("a")).toBe(true);
    });
  });
});

import { NextRequest } from "next/server.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { SessionData } from "../../types/index.js";
import type { ReadonlyRequestCookies } from "../types/cookies.js";
import { AbstractSessionStore } from "./abstract-session-store.js";

type Cookies = Parameters<AbstractSessionStore["get"]>[0];
type ResCookies = Parameters<AbstractSessionStore["set"]>[1];

// The smallest subclass: an app that extends the base class only has to implement these three.
class InMemorySessionStore extends AbstractSessionStore {
  sessions = new Map<string, SessionData>();

  async get(reqCookies: Cookies): Promise<SessionData | null> {
    const id = reqCookies.get(this.sessionCookieName)?.value;
    return (id && this.sessions.get(id)) || null;
  }

  async set(
    _reqCookies: Cookies | ReadonlyRequestCookies,
    resCookies: ResCookies,
    session: SessionData
  ): Promise<void> {
    const id = session.internal.sid;
    this.sessions.set(id, session);
    resCookies.set(this.sessionCookieName, id, {
      ...this.cookieConfig,
      maxAge: this.calculateMaxAge(session.internal.createdAt)
    });
  }

  async delete(reqCookies: Cookies, resCookies: ResCookies): Promise<void> {
    const id = reqCookies.get(this.sessionCookieName)?.value;
    if (id) {
      this.sessions.delete(id);
    }
    resCookies.delete(this.sessionCookieName);
  }
}

const NOW = 1_700_000_000;

describe("AbstractSessionStore", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW * 1000);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe("constructor", () => {
    it("should apply the defaults", () => {
      const store = new InMemorySessionStore({ secret: "secret" });

      expect(store.secret).toBe("secret");
      expect(store.sessionCookieName).toBe("__session");
      expect(store.isRolling).toBe(true);
      expect(store.store).toBeUndefined();
      expect(store.cookieConfig).toEqual({
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        path: "/",
        domain: undefined,
        transient: undefined
      });
    });

    it("should apply the given options", () => {
      const sessionDataStore = {
        get: vi.fn(),
        set: vi.fn(),
        delete: vi.fn()
      };
      const store = new InMemorySessionStore({
        secret: "secret",
        rolling: false,
        store: sessionDataStore,
        cookieOptions: {
          name: "my-session",
          sameSite: "strict",
          secure: true,
          path: "/app",
          domain: "example.com",
          transient: true
        }
      });

      expect(store.isRolling).toBe(false);
      expect(store.store).toBe(sessionDataStore);
      expect(store.sessionCookieName).toBe("my-session");
      expect(store.cookieConfig).toEqual({
        httpOnly: true,
        sameSite: "strict",
        secure: true,
        path: "/app",
        domain: "example.com",
        transient: true
      });
    });
  });

  describe("shouldRollSession", () => {
    const req = () => new NextRequest("https://example.com/dashboard");

    it("should be false when rolling is disabled, without calling the hook", async () => {
      const beforeSessionRolled = vi.fn().mockReturnValue(true);
      const store = new InMemorySessionStore({
        secret: "secret",
        rolling: false,
        beforeSessionRolled
      });

      expect(await store.shouldRollSession(req())).toBe(false);
      expect(beforeSessionRolled).not.toHaveBeenCalled();
    });

    it("should be true when rolling is enabled and there is no hook", async () => {
      const store = new InMemorySessionStore({ secret: "secret" });

      expect(await store.shouldRollSession(req())).toBe(true);
    });

    it("should follow a synchronous hook, passing it the request", async () => {
      const beforeSessionRolled = vi.fn().mockReturnValue(false);
      const store = new InMemorySessionStore({
        secret: "secret",
        beforeSessionRolled
      });
      const request = req();

      expect(await store.shouldRollSession(request)).toBe(false);
      expect(beforeSessionRolled).toHaveBeenCalledWith(request);
    });

    it("should follow an asynchronous hook", async () => {
      const store = new InMemorySessionStore({
        secret: "secret",
        beforeSessionRolled: async () => false
      });

      expect(await store.shouldRollSession(req())).toBe(false);
    });

    it("should roll the session and warn when the hook throws", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const store = new InMemorySessionStore({
        secret: "secret",
        beforeSessionRolled: async () => {
          throw new Error("boom");
        }
      });

      expect(await store.shouldRollSession(req())).toBe(true);
      expect(warn).toHaveBeenCalledTimes(1);
    });
  });

  describe("epoch", () => {
    it("should return the seconds since the unix epoch", () => {
      const store = new InMemorySessionStore({ secret: "secret" });

      expect(store.epoch()).toBe(NOW);
    });
  });

  describe("calculateMaxAge", () => {
    it("should be the absolute duration when rolling is disabled", () => {
      const store = new InMemorySessionStore({
        secret: "secret",
        rolling: false,
        absoluteDuration: 500
      });

      expect(store.calculateMaxAge(NOW - 100)).toBe(500);
    });

    it("should be the inactivity duration while the absolute duration is far away", () => {
      const store = new InMemorySessionStore({
        secret: "secret",
        inactivityDuration: 100,
        absoluteDuration: 1000
      });

      expect(store.calculateMaxAge(NOW - 10)).toBe(100);
    });

    it("should be capped by the time left until the absolute duration", () => {
      const store = new InMemorySessionStore({
        secret: "secret",
        inactivityDuration: 100,
        absoluteDuration: 1000
      });

      expect(store.calculateMaxAge(NOW - 950)).toBe(50);
    });

    it("should be 0 once the absolute duration has passed", () => {
      const store = new InMemorySessionStore({
        secret: "secret",
        inactivityDuration: 100,
        absoluteDuration: 1000
      });

      expect(store.calculateMaxAge(NOW - 2000)).toBe(0);
    });

    it("should default to a one day inactivity and three day absolute duration", () => {
      const store = new InMemorySessionStore({ secret: "secret" });

      expect(store.calculateMaxAge(NOW)).toBe(60 * 60 * 24);
      expect(store.calculateMaxAge(NOW - 60 * 60 * 24 * 2.5)).toBe(
        60 * 60 * 12
      );
    });
  });

  describe("deleteByReqCookies", () => {
    it("should do nothing unless a subclass overrides it", async () => {
      const store = new InMemorySessionStore({ secret: "secret" });

      await expect(
        store.deleteByReqCookies({} as Cookies)
      ).resolves.toBeUndefined();
    });
  });
});

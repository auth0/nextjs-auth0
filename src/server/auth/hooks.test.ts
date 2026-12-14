import type { StateData } from "@auth0/auth0-server-js";
import { describe, expect, it, vi } from "vitest";

import { createSessionMapper } from "../engine/adapters/session-mapper.js";
import type { EngineSetup } from "../engine/create-engine.js";
import type { BeforeSessionSavedHook } from "../types/hooks.js";
import { createLoginHook, createRefreshHook } from "./hooks.js";

// What the hooks do with the engine's `previousStateData`. The engine hands it over on a refresh
// and on an MFA step-up of the same session, and not on a login. The hooks pass it on as the
// third argument of the app's `beforeSessionSaved`, and call it with two arguments when there is
// none. An engine that does not pass it must not break the hook.

const mapper = createSessionMapper({ audience: undefined });

function setup(beforeSessionSaved?: BeforeSessionSavedHook): EngineSetup {
  return {
    config: { domain: "tenant.auth0.com", options: { beforeSessionSaved } },
    sessionMapper: mapper
  } as unknown as EngineSetup;
}

function state(accessToken: string, extra: Record<string, unknown> = {}) {
  return {
    user: { sub: "auth0|user_1", ...extra },
    idToken: `id-${accessToken}`,
    tokenSets: [
      {
        accessToken,
        audience: "default",
        scope: "openid",
        expiresAt: 1_900_000_000
      }
    ],
    internal: { sid: "sid_1", createdAt: 1_800_000_000 }
  } as unknown as StateData;
}

const NEW = state("at-new", { claim: "new" });
const OLD = state("at-old", { claim: "old" });

/** An app hook that records exactly the arguments it was called with. */
function recordingHook() {
  const calls: unknown[][] = [];
  const hook = vi.fn(async (...args: unknown[]) => {
    calls.push(args);
    return args[0] as never;
  }) as unknown as BeforeSessionSavedHook;
  return { hook, calls };
}

describe.each([
  ["createRefreshHook", (s: EngineSetup) => createRefreshHook(s)],
  ["createLoginHook", (s: EngineSetup) => createLoginHook(s)]
])("%s", (_name, create) => {
  it("calls the app's hook with the session as stored before, when the engine gives it", async () => {
    const { hook, calls } = recordingHook();
    const engineHook = create(setup(hook));

    await engineHook.beforeSessionSaved(NEW, { previousStateData: OLD });

    expect(calls).toHaveLength(1);
    const [session, idToken, previousSession] = calls[0] as [any, any, any];
    expect(calls[0]).toHaveLength(3);
    expect(session.tokenSet.accessToken).toBe("at-new");
    expect(session.user.claim).toBe("new");
    expect(idToken).toBe("id-at-new");
    // The previous session is the public shape, converted from the engine's.
    expect(previousSession.tokenSet.accessToken).toBe("at-old");
    expect(previousSession.user.claim).toBe("old");
    expect(previousSession.internal).toMatchObject({ sid: "sid_1" });
  });

  it("calls the app's hook with exactly two arguments when the engine gives no previous state", async () => {
    const { hook, calls } = recordingHook();
    const engineHook = create(setup(hook));

    await engineHook.beforeSessionSaved(NEW, {});

    expect(calls).toHaveLength(1);
    // Two, not three with an `undefined`: an app can count them, and an older engine must not
    // change what the hook sees.
    expect(calls[0]).toHaveLength(2);
    expect(calls[0][1]).toBe("id-at-new");
  });

  it("does not let a change to the previous session reach what is saved", async () => {
    // The engine passes a copy of the stored session, so this is about the two objects the hook
    // gets: the new session and the previous one.
    const mutating: BeforeSessionSavedHook = async (
      session,
      _idToken,
      previous
    ) => {
      (previous as any).user.claim = "tampered";
      (previous as any).tokenSet.accessToken = "tampered";
      return session;
    };
    const engineHook = create(setup(mutating));

    const saved = await engineHook.beforeSessionSaved(NEW, {
      previousStateData: structuredClone(OLD)
    });

    expect(saved.user?.claim).toBe("new");
    expect(saved.tokenSets[0].accessToken).toBe("at-new");
  });

  it("lets the app carry a value over from the previous session", async () => {
    const carryOver: BeforeSessionSavedHook = async (
      session,
      _idToken,
      previous
    ) => ({
      ...session,
      user: {
        ...session.user,
        visits: ((previous?.user.visits as number) ?? 0) + 1
      }
    });
    const engineHook = create(setup(carryOver));

    const first = await engineHook.beforeSessionSaved(NEW, {});
    const second = await engineHook.beforeSessionSaved(NEW, {
      previousStateData: first
    });

    expect(first.user?.visits).toBe(1);
    expect(second.user?.visits).toBe(2);
  });

  it("without an app hook, applies the default claim filter whether or not there is a previous state", async () => {
    const engineHook = create(setup(undefined));
    const withClaims = state("at-new", {
      sub: "auth0|u",
      sid: "drop-me",
      name: "Ada"
    });

    const alone = await engineHook.beforeSessionSaved(withClaims, {});
    const withPrevious = await engineHook.beforeSessionSaved(withClaims, {
      previousStateData: OLD
    });

    for (const saved of [alone, withPrevious]) {
      expect(saved.user).toMatchObject({ sub: "auth0|u", name: "Ada" });
      expect(saved.user).not.toHaveProperty("sid");
    }
  });

  it("keeps the session's own internal data whatever the app's hook returns", async () => {
    const reset: BeforeSessionSavedHook = async (session) => ({
      ...session,
      internal: { sid: "forged", createdAt: 1 }
    });
    const engineHook = create(setup(reset));

    const saved = await engineHook.beforeSessionSaved(NEW, {
      previousStateData: OLD
    });

    expect(saved.internal).toMatchObject({
      sid: "sid_1",
      createdAt: 1_800_000_000
    });
  });
});

describe("the refresh hook", () => {
  it("says it ran, and that the app's hook failed when it throws", async () => {
    const failing: BeforeSessionSavedHook = async () => {
      throw new Error("hook failed");
    };
    const engineHook = createRefreshHook(setup(failing));

    expect(engineHook.ran).toBe(false);
    await expect(
      engineHook.beforeSessionSaved(NEW, { previousStateData: OLD })
    ).rejects.toThrow("hook failed");

    expect(engineHook.failed).toBe(true);
    expect(engineHook.ran).toBe(false);
  });
});

import { hkdf } from "@panva/hkdf";
import * as jose from "jose";

import type { SessionData, SessionDataStore } from "../types/index.js";
import { setCookies, type Browser } from "./flow-harness.js";

/**
 * Helpers for the session flow tests. They use no SDK internals: v4 and v3 cookies are built here
 * with `jose`, so the same file runs against `main` and against the branch.
 */

export const SESSION_NAME = "__session";

/** Matches `__session` and its chunks `__session__<n>` (the names of both versions). */
export function isSessionCookieName(name: string, base = SESSION_NAME) {
  return (
    name === base ||
    new RegExp(`^${base.replace(/\W/g, "\\$&")}__\\d+$`).test(name)
  );
}

/** The session cookies a response writes (not the ones it deletes), by name. */
export function writtenSessionCookies(res: Response, base = SESSION_NAME) {
  return Object.fromEntries(
    Object.entries(setCookies(res)).filter(
      ([name, cookie]) =>
        isSessionCookieName(name, base) && !!cookie.value && cookie.maxAge !== 0
    )
  );
}

/** Names the response deletes (empty value or `Max-Age=0`), sorted. */
export function deletedCookieNames(res: Response) {
  return Object.entries(setCookies(res))
    .filter(([, cookie]) => !cookie.value || cookie.maxAge === 0)
    .map(([name]) => name)
    .sort();
}

/** Every `Set-Cookie` line the response carries for a name (a name can be written twice). */
export function setCookieLines(res: Response, name: string) {
  return res.headers
    .getSetCookie()
    .filter((line) => line.startsWith(`${name}=`));
}

const encryptionKey = (secret: string) =>
  hkdf("sha256", secret, "", "JWE CEK", 32);
const signingKey = (secret: string) =>
  hkdf("sha256", secret, "", "JWS Cookie Signing", 32);

/**
 * A cookie value in the v4 format (and the `main` format): a JWE `dir` / `A256GCM` whose key is
 * derived from the secret, holding the payload. `headers` add v3 style `iat`/`uat`/`exp`.
 */
export async function encryptV4(
  payload: jose.JWTPayload,
  secret: string,
  options: {
    expiresInSeconds?: number;
    headers?: { iat: number; uat: number; exp: number };
  } = {}
) {
  const expiration =
    Math.floor(Date.now() / 1000) + (options.expiresInSeconds ?? 3600);
  return new jose.EncryptJWT(payload)
    .setProtectedHeader({ enc: "A256GCM", alg: "dir", ...options.headers })
    .setExpirationTime(expiration)
    .encrypt(await encryptionKey(secret));
}

/** A v3 signed cookie value (`<value>.<signature>`) of the stateful session id. */
export async function signV3(name: string, value: string, secret: string) {
  const { signature } = await new jose.FlattenedSign(
    new TextEncoder().encode(`${name}=${value}`)
  )
    .setProtectedHeader({ alg: "HS256", b64: false, crit: ["b64"] })
    .sign(await signingKey(secret));
  return `${value}.${signature}`;
}

/** Splits a value into the v4 chunks `<name>__0`, `<name>__1`, ... of `size` characters. */
export function chunkV4(value: string, name = SESSION_NAME, size = 3500) {
  const chunks: Record<string, string> = {};
  for (let i = 0; i * size < value.length; i++) {
    chunks[`${name}__${i}`] = value.slice(i * size, (i + 1) * size);
  }
  return chunks;
}

/** A session as v4 stores it. */
export function v4Session(overrides: Partial<SessionData> = {}): SessionData {
  return {
    user: { sub: "auth0|v4_user", name: "V4 User", email: "v4@example.com" },
    tokenSet: {
      accessToken: "v4-access-token",
      refreshToken: "v4-refresh-token",
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      scope: "openid profile email offline_access"
    },
    internal: { sid: "v4-sid", createdAt: Math.floor(Date.now() / 1000) },
    ...overrides
  };
}

/** A v3 (`appSession`) payload and its protected-header times. */
export function v3Payload() {
  const iat = Math.floor(Date.now() / 1000) - 120;
  return {
    headers: { iat, uat: iat, exp: iat + 86400 },
    payload: {
      user: { sub: "auth0|v3_user", sid: "v3-sid", name: "V3 User" },
      idToken: "v3-id-token",
      accessToken: "v3-access-token",
      accessTokenScope: "openid profile",
      accessTokenExpiresAt: iat + 3600,
      refreshToken: "v3-refresh-token"
    }
  };
}

export interface MemoryStoreOptions {
  /** Adds an atomic `update` (returns `false` when the row is gone). */
  withUpdate?: boolean;
  /** Adds `deleteByLogoutToken`. */
  withDeleteByLogoutToken?: boolean;
}

/**
 * A consumer's `SessionDataStore` in memory, with a log of the calls. The rows are the
 * `SessionData` the SDK hands over.
 */
export class MemoryStore implements SessionDataStore {
  readonly rows = new Map<string, SessionData>();
  readonly calls: string[] = [];
  update?: (id: string, session: SessionData) => Promise<boolean>;
  deleteByLogoutToken?: (claims: {
    sub?: string;
    sid?: string;
    iss?: string;
  }) => Promise<void>;

  constructor(options: MemoryStoreOptions = {}) {
    if (options.withUpdate) {
      this.update = async (id, session) => {
        this.calls.push(`update:${id}`);
        if (!this.rows.has(id)) {
          return false;
        }
        this.rows.set(id, structuredClone(session));
        return true;
      };
    }
    if (options.withDeleteByLogoutToken) {
      this.deleteByLogoutToken = async ({ sid }) => {
        this.calls.push(`deleteByLogoutToken:${sid}`);
        for (const [id, row] of this.rows) {
          if (row.internal.sid === sid) this.rows.delete(id);
        }
      };
    }
  }

  async get(id: string) {
    this.calls.push(`get:${id}`);
    const row = this.rows.get(id);
    return row ? structuredClone(row) : null;
  }

  async set(id: string, session: SessionData) {
    this.calls.push(`set:${id}`);
    this.rows.set(id, structuredClone(session));
  }

  async delete(id: string) {
    this.calls.push(`delete:${id}`);
    this.rows.delete(id);
  }

  /** Calls of one kind (`set`, `get`, `delete`, `update`), in order. */
  callsOf(kind: string) {
    return this.calls.filter((c) => c.startsWith(`${kind}:`));
  }
}

export interface CookieWrite {
  name: string;
  value: string;
  options: Record<string, unknown>;
}

/**
 * The `cookies()` store of a Server Action or a Route Handler, backed by a browser's cookie jar:
 * reads come from the jar, writes (and deletes) go to the jar and are logged with their options.
 */
export function actionStore(browser: Browser) {
  const writes: CookieWrite[] = [];
  const write = (name: string, value: string, options: object = {}) => {
    writes.push({ name, value, options: { ...options } });
    const maxAge = (options as { maxAge?: number }).maxAge;
    if (!value || maxAge === 0) browser.cookies.delete(name);
    else browser.cookies.set(name, value);
  };
  return {
    writes,
    getAll: () =>
      [...browser.cookies].map(([name, value]) => ({ name, value })),
    get: (name: string) =>
      browser.cookies.has(name)
        ? { name, value: browser.cookies.get(name)! }
        : undefined,
    has: (name: string) => browser.cookies.has(name),
    set(
      nameOrCookie:
        string | (CookieWrite["options"] & { name: string; value: string }),
      value?: string,
      options?: object
    ) {
      if (typeof nameOrCookie === "string") {
        write(nameOrCookie, value ?? "", options);
      } else {
        const { name, value: v, ...rest } = nameOrCookie;
        write(name, v, rest);
      }
      return this;
    },
    delete(nameOrCookie: string | { name: string }) {
      const name =
        typeof nameOrCookie === "string" ? nameOrCookie : nameOrCookie.name;
      write(name, "", { maxAge: 0 });
      return this;
    },
    /** The last write for a name. */
    lastWrite: (name: string) => writes.filter((w) => w.name === name).at(-1)
  };
}

/** A Pages Router response (`ServerResponse`-like) that keeps its headers. */
export function pagesResponse() {
  const headers: Record<string, string | string[]> = {};
  const setHeaderCalls: string[] = [];
  return {
    headers,
    setHeaderCalls,
    setHeader(name: string, value: string | string[]) {
      setHeaderCalls.push(name.toLowerCase());
      headers[name.toLowerCase()] = value;
    },
    appendHeader(name: string, value: string | string[]) {
      const key = name.toLowerCase();
      const existing = headers[key];
      headers[key] = [
        ...(existing === undefined ? [] : [existing].flat()),
        ...[value].flat()
      ];
    },
    getHeader: (name: string) => headers[name.toLowerCase()],
    getHeaders: () => headers,
    /** The `set-cookie` values as an array. */
    get setCookies(): string[] {
      const v = headers["set-cookie"];
      return v === undefined ? [] : [v].flat();
    }
  };
}

/** Applies `Set-Cookie` lines to a browser, as if a response carried them. */
export function applyCookieLines(browser: Browser, lines: string[]) {
  const headers = new Headers();
  for (const line of lines) headers.append("set-cookie", line);
  browser.apply(new Response(null, { headers }));
}

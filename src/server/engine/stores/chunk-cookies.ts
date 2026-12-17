import type {
  CookieHandler,
  CookieSerializeOptions
} from "@auth0/auth0-server-js";

import {
  CHUNK_SEPARATOR,
  chunkCookieName,
  chunkIndexOf
} from "../../utils/chunks.js";
import type { CookieContext } from "../adapters/context.js";

// The engine names chunk `i` of `name` as `name.<i>`.
const ENGINE_SEPARATOR = ".";

/**
 * Chunked cookies of the engine's stateless stores, written under the names of the legacy cookie
 * format and cleared of leftover chunks.
 *
 * Used by the stateless session store and the anonymous store.
 */

// The chunks `name__0` to `name__4` that every save and delete clears at least (`MAX_CHUNKS`),
// whether or not the request carried them. See `clearChunks`.
const MAX_CHUNKS = 5;

// The highest index (exclusive) that the sweep walks one by one. The SDK never writes a chunk
// this high: a chunk is about 3 KB and a request carries 8 to 16 KB of cookies at most. A chunk
// above it can only have been sent by someone else, and is deleted by its own name instead, so
// the work follows the number of cookies in the request and not an index in one of their names.
const MAX_SWEEP = 32;

/**
 * Wraps a cookie handler so that an engine store writes its chunks as `name__<i>`, the names of
 * the legacy cookie format.
 *
 * The engine's stateless stores name chunk `i` of `name` as `name.<i>`. This handler stores it as
 * `name__<i>` instead, so the browser holds one chunk family whichever version wrote it: after a
 * rollback, in a rolling deploy or behind a canary, an earlier version overwrites and sweeps the
 * same names.
 * Two families side by side make the `Cookie` header about twice the cookie size, which can
 * exceed proxy limits (`431 Request Header Fields Too Large`).
 *
 * This is about the names only. The value is in the engine's format, and an earlier version reads
 * it as no session. So in a rolling deploy or behind a canary, a user can be signed in on a
 * request that reaches a new instance and signed out on one that reaches an old instance, until
 * every instance runs the new version. After a rollback, the user is signed out once.
 *
 * - `getCookies()` lists `name__<i>` as `name.<i>`, and hides cookies really named `name.<i>`
 *   (v3 `appSession.<i>` when the session name is `appSession`), so they are never joined into
 *   the value.
 * - Every other cookie name is passed through unchanged.
 */
export function withChunkCookieNames(
  handler: CookieHandler<CookieContext>,
  name: string
): CookieHandler<CookieContext> {
  const enginePrefix = `${name}${ENGINE_SEPARATOR}`;
  const cookiePrefix = `${name}${CHUNK_SEPARATOR}`;
  // Matched as strictly as the engine does (no leading zeros), so the names map one to one. The
  // digits are carried over as written.
  const isEngineChunk = (key: string) =>
    chunkIndexOf(key, name, ENGINE_SEPARATOR, { strict: true }) !== undefined;
  const isCookieChunk = (key: string) =>
    chunkIndexOf(key, name, undefined, { strict: true }) !== undefined;

  const toCookieName = (key: string): string =>
    isEngineChunk(key)
      ? `${cookiePrefix}${key.slice(enginePrefix.length)}`
      : key;

  return {
    getCookie: (key, ctx) => handler.getCookie(toCookieName(key), ctx),

    getCookies: (ctx) => {
      const result: Record<string, string> = {};
      for (const [key, value] of Object.entries(handler.getCookies(ctx))) {
        if (isEngineChunk(key)) {
          continue;
        }
        const engineKey = isCookieChunk(key)
          ? `${enginePrefix}${key.slice(cookiePrefix.length)}`
          : key;
        result[engineKey] = value;
      }
      return result;
    },

    setCookie: (key, value, options, ctx) =>
      handler.setCookie(toCookieName(key), value, options, ctx),

    deleteCookie: (key, ctx, options) =>
      handler.deleteCookie(toCookieName(key), ctx, options)
  };
}

/**
 * Runs an engine save (`set`) or delete of the chunked cookie `name`, then clears the chunks it
 * left behind and the unchunked `name` (see {@link clearChunks}): after a save, the chunks above
 * the ones just written; after a delete, all of them.
 */
export async function withChunkClearing(
  handler: CookieHandler<CookieContext>,
  ctx: CookieContext | undefined,
  {
    name,
    deleteOptions,
    operation
  }: {
    name: string;
    deleteOptions: CookieSerializeOptions;
    operation: "set" | "delete";
  },
  run: () => Promise<void>
): Promise<void> {
  // From the request as it arrived, before the engine changes the request cookies.
  const seen = getSeenChunks(name, ctx);
  await run();
  clearChunks(handler, ctx, {
    name,
    from: operation === "set" ? countWrittenChunks(name, ctx) : 0,
    seen,
    deleteOptions
  });
}

/**
 * The chunks of `name` that the request carries, by their real cookie names and indexes. Read it
 * before the engine's save or delete changes the request cookies.
 *
 * The names come from the browser, so nothing here may loop up to an index in one of them: a
 * cookie named `name__9999999999` is one entry, not ten billion.
 */
function getSeenChunks(
  name: string,
  ctx?: CookieContext
): { cookieName: string; index: number }[] {
  return (ctx?.reqCookies.getAll() ?? []).flatMap(({ name: cookieName }) => {
    const index = chunkIndexOf(cookieName, name);
    return index === undefined ? [] : [{ cookieName, index }];
  });
}

/**
 * The number of chunks the engine's save just wrote: `name__0` up to the first chunk with no
 * value. Every write is mirrored into the request cookies, and the engine deletes the chunks it
 * did not write.
 */
function countWrittenChunks(name: string, ctx?: CookieContext): number {
  let count = 0;
  while (ctx?.reqCookies.get(chunkCookieName(name, count))?.value) {
    count++;
  }
  return count;
}

/**
 * Deletes the chunks `name__<from>` up to the highest one the request carried (at least
 * `name__<MAX_CHUNKS - 1>`, at most `name__<MAX_SWEEP - 1>`), every chunk of `name` from index
 * `from` up that the request carried by its own name, and the unchunked `name`. The engine only deletes the
 * chunks it finds in the request, so a chunk written by a parallel save (two tabs, a bigger value
 * saved a moment earlier) would stay behind, the pieces would no longer join into a valid value,
 * and the user would lose the session. The browser ignores deletes of cookies it does not have.
 *
 * The cost is the number of cookies in the request, never the size of an index in one of them.
 *
 * Pass `from` = the chunks just written after a save, `0` after a delete. A name written in this
 * response is never deleted here: the response keeps one entry per cookie name, so the delete would
 * replace the write.
 */
function clearChunks(
  handler: CookieHandler<CookieContext>,
  ctx: CookieContext | undefined,
  {
    name,
    from,
    seen,
    deleteOptions
  }: {
    name: string;
    from: number;
    seen: { cookieName: string; index: number }[];
    deleteOptions: CookieSerializeOptions;
  }
): void {
  if (!ctx) {
    return;
  }
  // Chunks `from` up to the highest the request carried (at least `MAX_CHUNKS`), without gaps: a
  // parallel save can have written the ones in between. Never past `MAX_SWEEP`.
  const highestSeen = seen.reduce((max, { index }) => Math.max(max, index), -1);
  const sweepTo = Math.min(Math.max(MAX_CHUNKS, highestSeen + 1), MAX_SWEEP);
  const names = new Set<string>();
  for (let index = from; index < sweepTo; index++) {
    names.add(chunkCookieName(name, index));
  }
  // Every chunk the request carried, by the name the browser sent: `chunkIndexOf` reads
  // `name__007` as chunk 7, which is not the name of that cookie, and an index above `MAX_SWEEP`
  // is not walked.
  for (const { cookieName, index } of seen) {
    if (index >= from) {
      names.add(cookieName);
    }
  }
  for (const chunkName of names) {
    handler.deleteCookie(chunkName, ctx, deleteOptions);
  }
  handler.deleteCookie(name, ctx, deleteOptions);
}

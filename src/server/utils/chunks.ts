import type { RequestCookie, RequestCookies } from "@edge-runtime/cookies";

/** Read access shared by `RequestCookies` and the `cookies()` store from `next/headers`. */
type ChunkSource = Pick<RequestCookies, "get" | "getAll">;

// Current format `{name}__{index}`, legacy (v3) format `{name}.{index}`.
export const CHUNK_SEPARATOR = "__";
const LEGACY_CHUNK_SEPARATOR = ".";

/**
 * The cookie name of chunk `index` of `name`: `<name>__<index>`.
 */
export function chunkCookieName(name: string, index: number): string {
  return `${name}${CHUNK_SEPARATOR}${index}`;
}

/**
 * The chunk index in a cookie named `<name><separator><index>`, or `undefined` when the cookie is
 * not a chunk of `name`. The name is compared as plain text, so characters such as `.` in it match
 * only themselves.
 *
 * - default: any digits, as the legacy cookie format matched its chunks (`name__01` is chunk 1)
 * - `strict`: no leading zeros, as the engine matches its chunks (`getChunkIndex`)
 */
export function chunkIndexOf(
  cookieName: string,
  name: string,
  separator: string = CHUNK_SEPARATOR,
  { strict = false }: { strict?: boolean } = {}
): number | undefined {
  const prefix = `${name}${separator}`;
  if (!cookieName.startsWith(prefix)) {
    return undefined;
  }
  const index = cookieName.slice(prefix.length);
  const pattern = strict ? /^(0|[1-9]\d*)$/ : /^\d+$/;
  return pattern.test(index) ? Number(index) : undefined;
}

/**
 * Retrieves all cookies from the request that are chunks of `name`: `{name}__{digits}`, or
 * `{name}.{digits}` for the legacy format.
 *
 * @param reqCookies - The cookies from the request.
 * @param name - The base name of the cookies to retrieve.
 * @returns An array of cookies matching the chunked-cookie shape.
 */
export const getAllChunkedCookies = (
  reqCookies: ChunkSource,
  name: string,
  isLegacyCookie?: boolean
): RequestCookie[] => {
  const separator = separatorOf(isLegacyCookie);
  return reqCookies
    .getAll()
    .filter(
      (cookie) => chunkIndexOf(cookie.name, name, separator) !== undefined
    );
};

/**
 * Retrieves a chunked cookie by its name from the request cookies.
 * If a regular cookie with the given name exists, it returns its value.
 * Otherwise, it attempts to retrieve and combine all chunks of the cookie.
 *
 * @param name - The name of the cookie to retrieve.
 * @param reqCookies - The request cookies object.
 * @returns The combined value of the chunked cookie, or `undefined` if the cookie does not exist or is incomplete.
 */
export function getChunkedCookie(
  name: string,
  reqCookies: ChunkSource,
  isLegacyCookie?: boolean
): string | undefined {
  // Check if regular cookie exists
  const cookie = reqCookies.get(name);
  if (cookie?.value) {
    // If the base cookie exists, return its value (handles non-chunked case)
    return cookie.value;
  }

  const separator = separatorOf(isLegacyCookie);
  const indexOf = (cookieName: string) =>
    chunkIndexOf(cookieName, name, separator)!;
  const chunks = getAllChunkedCookies(reqCookies, name, isLegacyCookie).sort(
    // Sort numerically by the index in the cookie name
    (first, second) => indexOf(first.name) - indexOf(second.name)
  );

  if (chunks.length === 0) {
    return undefined;
  }

  // Validate sequence integrity - check for missing chunks
  const highestIndex = indexOf(chunks[chunks.length - 1].name);
  if (chunks.length !== highestIndex + 1) {
    console.warn(
      `Incomplete chunked cookie '${name}': Found ${chunks.length} chunks, expected ${highestIndex + 1}`
    );
    return undefined;
  }

  // Combine all chunks
  return chunks.map((c) => c.value).join("");
}

function separatorOf(isLegacyCookie?: boolean): string {
  return isLegacyCookie ? LEGACY_CHUNK_SEPARATOR : CHUNK_SEPARATOR;
}

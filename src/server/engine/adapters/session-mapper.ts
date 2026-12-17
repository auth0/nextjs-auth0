import type {
  TokenSet as EngineTokenSet,
  StateData
} from "@auth0/auth0-server-js";

import type {
  AccessTokenSet,
  SessionData,
  TokenSet,
  User
} from "../../../types/index.js";
import type { MCDMetadata } from "../../../types/mcd.js";
import type { PoppyActClaim, PoppyAgentState } from "../../../types/poppy.js";

// The engine's cache key for "no specific audience" (engine `getAccessToken`). Never sent.
export const ENGINE_DEFAULT_AUDIENCE = "default";

export interface SessionMapperOptions {
  /**
   * `authorizationParameters.audience`, the same value given to the engine.
   */
  audience?: string;
}

export interface SessionMapper {
  toStateData(session: SessionData): StateData;
  toSessionData(stateData: StateData): SessionData;
  /**
   * The audience the engine files the login token under: the configured one, else its own key.
   */
  defaultAudienceKey: string;
}

type TokenEntry = Record<string, unknown>;

/**
 * The domain the engine keeps in a session for an issuer (with `keepDomainPath`): the host, then
 * the path when the issuer is not at the root of its host (`myorg.okta.com/oauth2/default`).
 */
export function sessionDomainOf(issuer: string): string {
  const { host, pathname } = new URL(issuer);
  return pathname === "/" ? host : `${host}${pathname}`;
}

/**
 * The public `mcd` for a session domain of the engine: the host as `domain`, and the issuer, with
 * the path kept as given (no trailing slash is added to a path issuer).
 */
function toMcd(domain: string): MCDMetadata {
  const slash = domain.indexOf("/");
  return slash === -1
    ? { domain, issuer: `https://${domain}/` }
    : { domain: domain.slice(0, slash), issuer: `https://${domain}` };
}

/**
 * The engine's session domain for the public `mcd`. The path is kept in `issuer` only, so the
 * domain is read from it, and from `domain` when the issuer cannot be read.
 */
function fromMcd(mcd: MCDMetadata): string {
  try {
    return sessionDomainOf(mcd.issuer);
  } catch {
    return mcd.domain;
  }
}

/**
 * Converts between `SessionData` (the public shape: `getSession()`, `updateSession()`,
 * hooks, `SessionDataStore` rows) and the engine's `StateData` (used everywhere inside).
 *
 * Only fields whose place differs are moved. Every other field, on the session, in `internal`
 * and on each token entry, passes through untouched in both directions, so custom fields and
 * fields the engine adds later survive. A custom field named like a field of the other shape is
 * dropped, so it is never taken for the real value.
 */
export function createSessionMapper({
  audience
}: SessionMapperOptions): SessionMapper {
  // The key the engine files and looks up the login token under.
  const defaultAudienceKey = audience ?? ENGINE_DEFAULT_AUDIENCE;

  function toStateData(session: SessionData): StateData {
    const {
      user,
      tokenSet,
      accessTokens,
      connectionTokenSets,
      internal,
      // Engine field names: dropped when used as custom fields.
      idToken: _idToken,
      refreshToken: _refreshToken,
      tokenSets: _tokenSets,
      domain: _domain,
      sessionExpiresAt: _sessionExpiresAt,
      ...rest
    } = session;
    // A session can be saved without `tokenSet`; it becomes no entries.
    const { idToken, refreshToken, ...primary } = (tokenSet ?? {}) as TokenSet;
    // `internal.poppy` is derived from `user` on read and never stored.
    const { mcd, sessionExpiresAt, poppy: _poppy, ...internalRest } = internal;

    // A primary token without an audience is filed under the engine's key so the engine finds it
    // (`||`). Entries keep fields the engine does not read; the engine type has no index
    // signature.
    const tokenSets = [
      ...(tokenSet
        ? [{ ...primary, audience: primary.audience || defaultAudienceKey }]
        : []),
      ...(accessTokens ?? [])
    ].map((entry) =>
      toEngineEntry(entry as unknown as TokenEntry)
    ) as unknown as EngineTokenSet[];

    return {
      ...rest,
      user,
      idToken,
      refreshToken,
      tokenSets,
      ...(connectionTokenSets && {
        // Same fields; the public `scope` is optional, the engine's is `string | undefined`.
        connectionTokenSets:
          connectionTokenSets as StateData["connectionTokenSets"]
      }),
      ...(mcd?.domain && { domain: fromMcd(mcd) }),
      ...(sessionExpiresAt !== undefined && { sessionExpiresAt }),
      internal: internalRest
    };
  }

  function toSessionData(stateData: StateData): SessionData {
    const {
      user,
      idToken,
      refreshToken,
      tokenSets,
      connectionTokenSets,
      domain,
      sessionExpiresAt,
      internal,
      // The public field names: dropped when used as custom fields.
      tokenSet: _tokenSet,
      accessTokens: _accessTokens,
      ...rest
    } = stateData;
    const {
      mcd: _mcd,
      sessionExpiresAt: _internalSessionExpiresAt,
      // Derived from `user` below; a stored value is never trusted.
      poppy: _internalPoppy,
      ...internalRest
    } = internal as SessionData["internal"];

    const entries = (tokenSets ?? []).map(
      (entry) =>
        toSessionEntry(
          entry as unknown as TokenEntry
        ) as unknown as EngineTokenSet
    );
    // The login token stays the primary one: it is the first entry, and a token
    // requested later is appended.
    const [primary, ...others] = entries;

    let tokenSet: TokenSet | undefined;
    if (primary) {
      // Only the engine's own placeholder goes back to "no audience"; a configured or per-login
      // audience is kept, as the login writes it.
      const { audience: primaryAudience, ...primaryRest } = primary;
      tokenSet = {
        ...primaryRest,
        ...(primaryAudience !== ENGINE_DEFAULT_AUDIENCE && {
          audience: primaryAudience
        })
      } as TokenSet;
    }
    // An ID token or refresh token with no token entry (not reached by normal logins) is kept on
    // an empty token set.
    if (idToken !== undefined || refreshToken !== undefined) {
      tokenSet ??= { accessToken: "", expiresAt: 0 };
      if (idToken !== undefined) tokenSet.idToken = idToken;
      if (refreshToken !== undefined) tokenSet.refreshToken = refreshToken;
    }

    const session = {
      ...rest,
      ...(user !== undefined && { user: user as User }),
      ...(tokenSet && { tokenSet }),
      ...(others.length > 0 && { accessTokens: others as AccessTokenSet[] }),
      ...(connectionTokenSets && {
        connectionTokenSets:
          connectionTokenSets as SessionData["connectionTokenSets"]
      }),
      internal: {
        ...internalRest,
        ...(sessionExpiresAt !== undefined && { sessionExpiresAt }),
        ...poppyStateOf(user, sessionExpiresAt),
        // The engine stores the host, with the path of an issuer that is not at the root of its
        // host. On Auth0 the issuer is `https://{domain}/`.
        ...(domain && { mcd: toMcd(domain) })
      }
    };
    // A session can be saved without `user` or `tokenSet` and is read back the same way, so an
    // app's `if (!session.tokenSet)` keeps working. The type requires both.
    return session as SessionData;
  }

  return { toStateData, toSessionData, defaultAudienceKey };
}

/**
 * The `internal.poppy` of a signed-in agent's session, read from its user the way the engine reads
 * the agent: the user has a `sub` and an `act` that holds `sub`, `poppy_sid` and `poppy_user_id`.
 * Nothing for a person's session, or when the session has no expiry.
 */
function poppyStateOf(
  user: unknown,
  sessionExpiresAt: number | undefined
): { poppy: PoppyAgentState } | undefined {
  const { sub, sub_profile, act } = (user ?? {}) as {
    sub?: unknown;
    sub_profile?: unknown;
    act?: Partial<PoppyActClaim> | null;
  };
  if (
    typeof sub !== "string" ||
    typeof act !== "object" ||
    act === null ||
    typeof act.sub !== "string" ||
    typeof act.poppy_sid !== "string" ||
    typeof act.poppy_user_id !== "string" ||
    sessionExpiresAt === undefined
  ) {
    return undefined;
  }
  return {
    poppy: {
      sub,
      ...(typeof sub_profile === "string" && { sub_profile }),
      act: act as PoppyActClaim,
      sessionExpiresAt
    }
  };
}

/**
 * The public `token_type` on a token entry is the engine's `tokenType`.
 */
function toEngineEntry(entry: TokenEntry): TokenEntry {
  const { token_type, tokenType: _tokenType, ...rest } = entry;
  return {
    ...rest,
    ...(token_type !== undefined && { tokenType: token_type })
  };
}

function toSessionEntry(entry: TokenEntry): TokenEntry {
  const { tokenType, token_type: _tokenType, ...rest } = entry;
  return {
    ...rest,
    ...(tokenType !== undefined && { token_type: tokenType })
  };
}

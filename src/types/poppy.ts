/**
 * Poppy (Personal Agent Protocol) types for @auth0/nextjs-auth0.
 * Beta and subject to change.
 */

import type { AnonymousSession } from "./anonymous-session.js";
import type { User } from "./index.js";

/**
 * The Poppy discovery document, the `poppy.json` written by
 * `auth0 poppy config`. Import the file and pass the object as `poppy.config`,
 * so it works on the Edge runtime as well as Node.
 *
 * The SDK serves it unchanged at `/.well-known/poppy.json`, and reads only
 * `organization.domain` and `auth.issuer`. Use `auth0 poppy doctor` to check
 * the rest of the file.
 *
 * Beta and subject to change.
 *
 * @category Configuration
 */
export interface PoppyConfig {
  [key: string]: unknown;
  organization: {
    [key: string]: unknown;
    /**
     * The host that serves the discovery files, without scheme or path, and
     * with a port only when it isn't 443. For example `fernway.com`.
     *
     * For local testing outside production, a loopback host (`localhost`,
     * `*.localhost`, `127.0.0.1`, `[::1]`) may include a port, for example
     * `localhost:3000`, and the protected resource uses http. A loopback host
     * throws in production.
     */
    domain: string;
  };
  auth: {
    [key: string]: unknown;
    /**
     * The Auth0 issuer, exactly as Auth0 publishes it, including the trailing
     * slash. For example `https://auth.fernway.com/`.
     */
    issuer: string;
  };
}

/**
 * Configuration for Poppy (Personal Agent Protocol) support.
 *
 * Beta and subject to change.
 * When set, the SDK serves `/.well-known/poppy.json` and
 * `/.well-known/oauth-protected-resource`, accepts Auth0's browser-join
 * handoff at the login route, and tells agent logins apart from people. The
 * middleware matcher must include `/.well-known/:path*`.
 *
 * @category Configuration
 */
export interface PoppyOptions {
  /** The contents of the `poppy.json` written by `auth0 poppy config`. */
  config: PoppyConfig;
  /**
   * The subject prefix Auth0 uses for an agent's signed-out (guest) login.
   * Always `"anon_poppy@"`: the SDK recognizes no other, so any other value is
   * refused when the client is created.
   *
   * @deprecated Leave it out. It only accepts the value it always had.
   */
  guestSubjectPrefix?: string;
  /**
   * The longest an agent's session on the website lasts, in seconds. It is
   * also the longest a guest lasts. A shorter token expiry ends the session
   * sooner. It must be a whole number above 30.
   *
   * Default: `7200` (two hours).
   */
  agentSessionMaxAge?: number;
  /**
   * Your own values for `/.well-known/oauth-protected-resource`. A value you
   * give is served as it is, and a value you leave out is inferred from
   * `config`. Check what agents will accept with
   * `auth0.poppy.verifyConfig()`.
   */
  protectedResource?: PoppyProtectedResource;
}

/**
 * Your own members for `/.well-known/oauth-protected-resource`
 * ({@link https://www.rfc-editor.org/rfc/rfc9728 RFC 9728}).
 *
 * Beta and subject to change.
 *
 * @category Configuration
 */
export interface PoppyProtectedResource {
  /** The resource identifier: `https://` and `config.organization.domain`. */
  resource?: string;
  /** The issuers of the authorization servers that can be used with the resource. */
  authorization_servers?: string[];
  /** Other RFC 9728 members, such as `scopes_supported`. They are served as they are. */
  [member: string]: unknown;
}

/**
 * The `act` claim of a Personal Agent's ID token, as Auth0 sent it. The SDK
 * requires `sub`, `poppy_sid` and `poppy_user_id`; Auth0 may send more claims
 * than are listed here, and they are kept too.
 *
 * Beta and subject to change.
 *
 * @category Session
 */
export interface PoppyActClaim {
  [claim: string]: unknown;
  /**
   * The agent acting: its Auth0 agent ID, or its client metadata URL when no
   * Auth0 agent is linked. Not the customer: their Auth0 user ID is
   * `session.user.sub`.
   */
  sub: string;
  /**
   * The Poppy Session ID. Key a cart by it together with `poppy_user_id`, never
   * by it alone: the agent chooses it, and the key stays the same from guest to
   * signed in only when both are the same in the two joins.
   */
  poppy_sid: string;
  /**
   * The agent's pairwise User ID for this person. Not the customer's Auth0
   * user ID: that is `session.user.sub`.
   */
  poppy_user_id: string;
  /** Which of the agent's own agents is acting, when the agent sent one. */
  poppy_agent_id?: string;
  /** The agent's Auth0 client ID. */
  client_id?: string;
  /** The actor's profile, for example `"ai_agent"`. */
  sub_profile?: string;
  /** The issuer that recorded the actor. */
  iss?: string;
}

/**
 * The agent state that earlier betas of the SDK kept in `session.internal.poppy`.
 * The SDK no longer writes it: a signed-in agent is read from the `act` claim of
 * the session's user, and a guest from its own cookie. Use
 * `auth0.poppy.getContext()`.
 *
 * Beta and subject to change.
 *
 * @deprecated Not set any more.
 * @category Session
 */
export interface PoppyAgentState {
  /**
   * The ID token's own `sub`: the customer's Auth0 user ID for a signed-in
   * agent, or the anonymous `anon_poppy@…` subject for a guest.
   */
  sub: string;
  /**
   * The ID token's own `sub_profile`, when Auth0 sends it: on a guest,
   * `"user urn:auth0:anonymous_user"`. A signed-in join has none.
   */
  sub_profile?: string;
  /** The ID token's `act` claim, as Auth0 sent it. */
  act: PoppyActClaim;
  /**
   * When the website's session for the agent ends (Unix seconds): the ID
   * token's `exp`. Auth0 caps join tokens at 2 hours, and the SDK's session for
   * the agent never outlives them.
   */
  sessionExpiresAt: number;
}

/**
 * Who is driving the current request, as returned by
 * `auth0.poppy.getContext()` on the server and `poppy.getContext()` in the
 * browser.
 *
 * Beta and subject to change.
 *
 * @category Session
 */
export type PoppyContext = { kind: "human" } | PoppyAgentContext;

/**
 * A request driven by a Personal Agent. It mirrors the ID token Auth0 issued
 * for the join: the token's own `sub` and `sub_profile`, and its whole `act`
 * claim, which names the agent. `state` and `scopes` are the SDK's.
 *
 * @category Session
 */
export interface PoppyAgentContext {
  kind: "agent";
  /**
   * `"guest"` before the customer approves the agent; `"signed_in"` once the
   * agent acts in the customer's account. A guest join ends any session the
   * browser had, so `getSession()` is `null` for a guest.
   */
  state: "guest" | "signed_in";
  /**
   * The ID token's own `sub`, not the agent's: the customer's Auth0 user ID
   * once signed in (the same as `session.user.sub`), or the anonymous
   * `anon_poppy@…` subject for a guest. The agent is `act.sub`.
   */
  sub: string;
  /**
   * The ID token's own `sub_profile`, when Auth0 sends it: on a guest,
   * `"user urn:auth0:anonymous_user"`. A signed-in join has none.
   */
  sub_profile?: string;
  /**
   * The ID token's `act` claim, as Auth0 sent it: the agent acting. Its `sub`
   * is the Auth0 agent ID, or the agent's client metadata URL when no Auth0
   * agent is linked.
   */
  act: PoppyActClaim;
  /**
   * The scopes granted to the website's access token. Always empty for a guest.
   *
   * Auth0 grants the website no more than the customer approved for the
   * agent, plus OpenID scopes such as `openid` and `profile`, so these can be
   * fewer than the agent's scopes but never more.
   */
  scopes: string[];
  /**
   * An opaque key for this Session and this User, made from
   * `act.poppy_sid` and `act.poppy_user_id`, the pair that stays the same
   * from guest to signed in. Use it to key a cart or any state that should
   * follow the agent. It is made with the same formula as the key that
   * `@auth0/auth0-api-js` gives for the Session, so state kept by your
   * website and by your API can share it.
   *
   * The agent is not part of the key: two agents that send the same Session
   * ID and User ID get the same key. Treat it as the name of a Session, not as
   * a secret and not as proof of the agent. A later beta may add the agent to
   * the key, which would change every key. Don't compute it yourself.
   */
  key: string;
}

/**
 * Who is behind a request, for a website that uses anonymous sessions and
 * Poppy. It is what `auth0.poppy.getVisitor()` gives. Handle every `kind` in
 * one `switch`:
 * - `"none"`: nobody. No guest, no user session and no anonymous session.
 * - `"anonymous"`: a regular anonymous session.
 * - `"user"`: a user session. When an agent joined the session, `poppy` is
 *   there too and its `state` is `"signed_in"`.
 * - `"guest"`: a Poppy guest, an agent's browser that joined without signing
 *   in. A guest is never a user: `getSession()` does not return it.
 *
 * Beta and subject to change.
 *
 * @category Session
 */
export type PoppyVisitor =
  | { kind: "none" }
  | { kind: "anonymous"; anonymous: AnonymousSession }
  | { kind: "user"; user: User; poppy?: PoppyAgentContext }
  | { kind: "guest"; poppy: PoppyAgentContext };

/**
 * What a document that the website serves holds: the status, the headers and
 * the JSON text of the body.
 *
 * Beta and subject to change.
 *
 * @category Configuration
 */
export interface PoppyDiscoveryDocument {
  /** The HTTP status to send. It is always `200`. */
  status: number;
  /** The HTTP headers to send. */
  headers: Record<string, string>;
  /** The text to send as the body. It is JSON. */
  body: string;
}

/**
 * What a problem that `auth0.poppy.verifyConfig()` finds is about:
 * - `"metadata_unavailable"`: Auth0's metadata could not be read, so only the
 *   checks that need no request were made.
 * - `"protected_resource_missing"`: the `protected_resources` of the metadata
 *   does not list the resource of your website.
 * - `"scopes_not_supported"`: the `scopes_supported` of the metadata does not
 *   list some scopes that agents request.
 * - `"protected_resource_override_mismatch"`: a value of the
 *   `protectedResource` option is not one that agents accept.
 *
 * @category Configuration
 */
export type PoppyConfigIssueCode =
  | "metadata_unavailable"
  | "protected_resource_missing"
  | "scopes_not_supported"
  | "protected_resource_override_mismatch";

/**
 * A problem that `auth0.poppy.verifyConfig()` found between the config and
 * Auth0.
 *
 * @category Configuration
 */
export interface PoppyConfigIssue {
  code: PoppyConfigIssueCode;
  /**
   * A fixed text for a log. It never holds a value from a request, a token,
   * Auth0's metadata or the `protectedResource` option.
   */
  message: string;
}

/**
 * Options for `auth0.poppy.parseLoginInitiation()`.
 *
 * @category Configuration
 */
export interface ParseLoginInitiationOptions {
  /** The origin of the website. A `target_link_uri` is only used on this origin. */
  appOrigin: string;
}

/**
 * What a login request that Auth0's browser join sent holds, once checked.
 *
 * @category Configuration
 */
export interface PoppyLoginInitiation {
  /** The page to land on, when `target_link_uri` named one on the website's origin. */
  returnTo?: string;
  /** The query parameters that are left for the authorization request. */
  authorizationParams: Record<string, string>;
}

/**
 * Browser-side Poppy interface, used by the `poppy` singleton exported from
 * `@auth0/nextjs-auth0`. Beta and subject to change.
 *
 * @category Session
 */
export interface PoppyBrowserClient {
  /**
   * Who is driving this browser, from the `/auth/poppy-context` route. The
   * same value as the server's `auth0.poppy.getContext()`.
   *
   * The result includes the token's `sub` and `sub_profile` and every `act`
   * claim, such as `poppy_sid`, `poppy_user_id`, `client_id` and `iss`, which
   * any script on the page can then read.
   *
   * @throws {PoppyError} `poppy_not_enabled` when the route answers 404 (the
   * `poppy` option is not set), `poppy_context_unavailable` on any other
   * failure.
   */
  getContext(): Promise<PoppyContext>;
}

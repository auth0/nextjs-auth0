# V4 on auth0-server-js

Guide to upgrading from `4.35.0` or `4.36.0-beta.0` to the release where the server side runs on `@auth0/auth0-server-js`.

The SDK no longer has its own OAuth and session code on the server. Login, callback, logout, token refresh, MFA, passkeys, passwordless, anonymous sessions and Poppy run on `@auth0/auth0-server-js` (with `@auth0/auth0-auth-js`). The SDK keeps the Next.js parts: the middleware and its routes, the cookie and session stores, the hooks and the `Auth0Client` API.

The public API, the routes and the entry points are unchanged. This guide lists what behaves differently, and what to check before you upgrade.

- [Before you upgrade](#before-you-upgrade)
- [Session cookies](#session-cookies)
- [Routes that read a JSON body](#routes-that-read-a-json-body)
- [Login](#login)
- [Access tokens and refresh](#access-tokens-and-refresh)
- [Session data](#session-data)
- [Other API changes](#other-api-changes)
- [Deprecated options](#deprecated-options)
- [Fixes](#fixes)
- [Security](#security)
- [Poppy](#poppy)
- [Known gaps](#known-gaps)
- [Testing](#testing)

## Before you upgrade

- **Switch every instance at once.** Earlier versions can't read the new session cookie. See [Session cookies](#session-cookies).
- **Look for `__session` in your code.** The session cookie is now always `__session__0`.
- **Look for custom session fields** named `domain`, `idToken`, `refreshToken`, `tokenSets` or `sessionExpiresAt`. They are no longer saved.
- **Check calls to the JSON routes** from your own code. They need `Content-Type: application/json`.
- **Check `httpTimeout`.** The default is now 30 seconds.
- **With a custom `sessionStore`, implement `update()`.** See [Access tokens and refresh](#access-tokens-and-refresh).

## Session cookies

**Session cookie.** The cookie has a new format.

- Cookies written by earlier versions are read and rewritten on the next save, so users stay signed in.
- Earlier versions read the new cookie as no session. After a rollback, users are signed out once. During a rolling deploy or behind a canary, a user can be signed in on one request and signed out on the next, until every instance runs the new version.
- A login in progress during an upgrade or a rollback fails at the callback with an invalid state error, and the user starts again.
- The cookie is always named `__session__0`, plus `__session__1`, ... for a large session. Code that checks for a cookie named `__session` must check `__session__0`.
- The value is encrypted with `A256CBC-HS512` (was `A256GCM`), and a chunk holds up to 3072 characters (was 3500). A large session can need one more chunk. Code that decrypts the cookie itself must change.
- `session.cookie.transient: true` now also applies with a custom `sessionStore`: the session ID cookie has no `Max-Age`. `4.35.0` ignored it there.

**Anonymous session cookie.** It also has a new format, always `auth0_anon__0` (plus `__1`, ...). Earlier anonymous cookies are not read, so each visitor starts a new anonymous session once.

**Connected account tokens.** With a stateless session, `session.connectionTokenSets` are saved inside the session cookie instead of separate `__FC_*` cookies. Existing `__FC_*` cookies are read on upgrade and then deleted.

**Two session cookies in one response.** A route handler behind the middleware that refreshes a token writes the session cookie twice in one response: once for the rolling session and once for the refreshed tokens. The browser keeps the last one, but the response headers are larger. If a reverse proxy limits the header size, raise its limit, or skip rolling for those routes with `session.beforeSessionRolled`.

## Routes that read a JSON body

These routes require `Content-Type: application/json`, and refuse a request that the browser marks as coming from another site (`Sec-Fetch-Site` other than `same-origin`):

- `/auth/mfa/challenge`, `/auth/mfa/associate` and `/auth/mfa/verify`
- the `/auth/passkey/*` and `/auth/passwordless/*` POST routes
- `/auth/federated-domain`

Any other request gets 400. This closes a cross-site login through a `text/plain` form post. A server that calls a route sends no `Sec-Fetch-Site`, so it is judged by its content type alone.

## Login

**`state` and `nonce`.** The login no longer sends a `nonce`, and with `enableParallelTransactions: false` it no longer sends `state`. PKCE, which is always used, ties the login together.

**Organization.**

- `authorizationParameters.organization: null` in `startInteractiveLogin()` no longer removes the configured organization.
- A blank `organization` (`/auth/login?organization=`, or an empty string in `startInteractiveLogin()`) is left out, so the configured organization is used. `4.35.0` sent it to Auth0 as an empty `organization=`.
- When a login asks for an organization, the ID token must carry it: `org_id` for an ID (`org_...`), `org_name` for a name (case-insensitive). A missing or different claim fails the login and saves nothing; the default `onCallback` answers 500. `4.35.0` did not check the claim. Passkey login checks it too, and answers 403 `organization_validation_error`.
- `passkey.getToken()` refuses an empty or blank `organization` with `PasskeyGetTokenError` `organization_validation_error`.

**Logging in again over a live session.** A login as the same user, in the same organization and domain, keeps the access tokens of other audiences, and keeps the refresh token when the new login has no `offline_access`. Another user, organization or domain starts a new session.

**Popup login** (`challengeMode: "popup"`).

- It is merged into the session the browser holds only when it is the same user and organization (a value missing on either side counts as the same), and the same issuer when the stored user has one.
- A popup login of another user or organization saves a new session from that login alone, and `beforeSessionSaved` gets no `previousSession`. `4.35.0` merged it into the stored session whoever it belonged to.
- With the `poppy` option, a person's popup login over a signed-in agent's session also starts a new session, so it does not inherit `act` or the agent's tokens.

**Errors at the start of a login.** When the login can't start (discovery fails, or a pushed authorization request is refused), the user still gets a 500, and the cause is written to the server log.

## Access tokens and refresh

**`getAccessToken({ refresh: true })`** throws `AccessTokenError` `missing_refresh_token` when the session has no refresh token, instead of returning the stored token.

**`beforeSessionSaved` and `previousSession`.** The hook gets `previousSession`, the session as it was stored, as its third argument on a token refresh and on an MFA step-up of the same session. A login passes two arguments.

**`beforeSessionSaved` on every refresh.** The hook runs when `createFetcher`, the `/me/` and `/my-org/` proxy, connected accounts or passkey enrollment refresh a token and save it. A hook that throws fails that call. `createFetcher` did not run the hook in `4.35.0`, and the proxy ran it after the API call, so a throwing hook now stops the proxy before the API is called.

**Claims on a refresh.** The claims of the new ID token are merged into `session.user` instead of replacing it.

- A claim the new ID token carries gets the new value.
- A claim it no longer carries stays in `session.user`.
- The claims that describe the login (`sid`, `auth_time`, `amr`, `acr`, `nonce`, `session_expiry` and `act`) keep the values of the login.

A refresh only happens when the access token expires, so do not rely on it to remove a claim. To end a session when something changes at Auth0, use [Back-Channel Logout](./EXAMPLES.md#back-channel-logout).

**MFA step-up.** A step-up over an existing session (`/auth/mfa/verify` or `mfa.verify()`) saves the new ID token and runs `beforeSessionSaved` with the earlier session as `previousSession`, as a refresh does. Without a hook, fields added with `updateSession()` are removed by the default claim filter.

**A custom `sessionStore` is read more often on a refresh.** A refresh reads the store up to four times, three if the store implements `update()`. A call served from a stored token reads it once. The `/me/` and `/my-org/` proxy reads it once more than `getAccessToken()` does. Implement `SessionDataStore.update()`, so a refresh cannot bring back a session that a logout has just deleted.

**`httpTimeout`** defaults to 30000 ms (was 5000). It covers every request the SDK makes: discovery, the token endpoint, the Fetcher, the proxy, the My Account API, the WebFinger lookup and the logout token key fetch. Set `httpTimeout: 5000` to keep the earlier limit.

## Session data

**Reserved field names.** Custom top-level session fields named `domain`, `idToken`, `refreshToken`, `tokenSets` or `sessionExpiresAt` are not saved, because the SDK uses those names itself. This applies to `beforeSessionSaved` and `updateSession()`. Use another name, or keep the data in `session.user`.

**Session domain.** A session remembers the Auth0 domain it was created on. After a change of `domain`, existing sessions keep refreshing against their own domain until the next login. Their logout sends no `id_token_hint` or `logout_hint`, so Auth0 asks the user to confirm.

**Token type.** Every `token_type` is lowercase, so `requestSessionTransferToken()` returns `tokenType: "n_a"`. Compare token types case-insensitively.

## Other API changes

- **`customTokenExchange()`** refuses a `subjectToken` that starts with `Bearer ` or has leading or trailing whitespace. It no longer sends keys in `additionalParameters` that the SDK sets itself (`scope`, `resource`, `subject_token`, `grant_type`, `client_id`). `audience` and `organization` there are still sent, with a deprecation warning.
- **`passwordless.start()`** with an email `send` other than `code` or `link` is refused with `PasswordlessStartError` `bad.send`, instead of sending a code.
- **Passwordless `authParams`** are used for a magic link only, and `scope` and `audience` in them are ignored (the configured ones are used). A code or SMS start no longer sends them. `4.35.0` sent them to Auth0 on every start.
- **Logout** sends one hint: `id_token_hint`, or `logout_hint` (the session ID) with `includeIdTokenHintInOIDCLogoutUrl: false`. `4.35.0` sent both.
- **`POST /auth/anonymous-session/logout`** deletes the anonymous cookie and no longer calls Auth0's `/anonymous/logout`.
- **`transactionCookie.prefix: ""`** uses the default prefix `__txn_`. `4.35.0` wrote the cookie with no prefix.
- **Error messages** have new wording in places. Error classes, `code` values and HTTP statuses are unchanged, except for the passwordless verify case in [Known gaps](#known-gaps), so code that checks `error.code` keeps working. Code that compares `error.message` may need a change.

## Deprecated options

- `authorizationParameters.nonce`, `response_type` and `state` are ignored.
- `dpopOptions.retry` (and `AUTH0_RETRY_DELAY`, `AUTH0_RETRY_JITTER`) logs a deprecation warning. `dpopOptions.clockSkew` and `clockTolerance` now take effect.

## Fixes

**Sessions**

- The session cookie expires when the session reaches its `session_expiry` ceiling. The ceiling also applies to passkey, passwordless and database OTP logins and to an MFA verify that completes a login. A login whose ceiling has already passed is refused with `session_expired`.
- A token refreshed by `createFetcher`, the proxy, connected accounts, the connect flow or passkey enrollment is saved to the session, so the next call reuses it and a rotated refresh token is kept. See [`beforeSessionSaved` on every refresh](#access-tokens-and-refresh).

**Access tokens**

- `token_type` is set on the token from login, so `getAccessToken()` and `/auth/access-token` return it before the first refresh. `session.accessTokens` no longer holds a second copy of the login token.
- `getAccessToken()` on a session with no token set throws `AccessTokenError` `missing_refresh_token` instead of a `TypeError`.
- A plain `getAccessToken()` refresh stores the token under the audience it was issued for, and serves the stored token when no audience is configured.
- With a scope map, `getAccessToken({ audience, scope })` merges the call's scope with that audience's entry only.
- After an MFA step-up, the same `getAccessToken()` call is served from the session.
- The `/me/` and `/my-org/` proxies use a stored access token that has not expired when discovery is unreachable.

**Login**

- A scope passed at login always includes `openid`, an empty one uses the default scope, and `authorizationParameters.scope: null` sends the configured scope.
- An invalid `httpTimeout` is refused when `Auth0Client` is created. A misconfigured client (no client ID, no secret or assertion key, an invalid key) fails at `/auth/login`, not after the user signs in at Auth0.
- `startInteractiveLogin()` and `startEnterpriseLogin()` called from a Server Action set the transaction cookie.
- With `enterpriseConnect: true`, `startInteractiveLogin()` no longer throws `enterprise_connect_not_supported`.
- `getTokenByBackchannelAuth()` can run outside a request when `domain` is a fixed string.

**MFA, passkeys and passwordless**

- `mfa.verify()` with no session completes the login, as `POST /auth/mfa/verify` does.
- An MFA verify that completes a passkey or passwordless login gives the session the identity of that login.
- `passwordless.start()` with `send: "link"` puts the `authParams` you pass into the magic link, other than `scope` and `audience`.
- `passkey.getToken()` uses the `scope` and `audience` passed to it.
- Passkey login, the database OTP challenge and passwordless start work for apps that use a client assertion.

**Anonymous sessions**

- Passwordless, database OTP, passkey and MFA verify logins clear the anonymous session, and `/auth/logout` deletes the anonymous cookie. `anonymousSession.clearAnonymousSessionOnLogin: false` keeps it.
- Anonymous session errors without an Auth0 code use `server_error`, and a 5xx from Auth0 is answered with 500.

**Multiple custom domains (resolver mode)**

- `discoveryCache.ttl` and `maxEntries` take effect.
- An anonymous session is only returned for the domain it was created on.
- The resolver runs only when a request needs the domain, and a resolver that throws no longer breaks requests that don't need it.

## Security

- A cookie with a huge chunk index, such as `__session__9999999999`, no longer makes `/auth/logout` or a session save loop for as long as the number says.
- A `returnTo` that normalizes to a path starting with `//`, such as `/.//evil.example`, falls back to the default, so the redirect can't go to another host.
- A missing, empty or whitespace-only cookie encryption secret (`AUTH0_SECRET`) is refused on the first cookie read or write. `4.35.0` accepted a whitespace-only secret.

## Poppy

Poppy (Personal Agent Protocol) has the same public API as in `4.36.0-beta.0`. See the [Poppy guide](./guides/poppy.md).

- `auth0.poppy` has only `getContext()`, and the context has no `key`.
- `getAnonymousSession()` returns a guest, with `anonymousSession` on or off, and `null` once the guest's access token has expired. `createAnonymousSession()` refuses to replace a live guest (`poppy_guest_active`).
- `session.internal.poppy` is set for a signed-in agent. It is read from the `act` claim of the session user and is never stored.

What is different from `4.36.0-beta.0`:

- The guest has its own cookie, `__Host-a0_poppy.<n>` (`__a0_poppy.<n>` over plain `http`), not `auth0_anon`, and `anonymousSession.cookie.maxAge` does not shorten it.
- `onCallback` and `beforeSessionSaved` are not called for a signed-in agent, and its session keeps all ID token claims, `act` included. In `4.36.0-beta.0` both hooks ran, and the default claim filter applied. A signed-in agent session issued by `4.36.0-beta.0` reads as a person.
- `poppy.guestSubjectPrefix` accepts only `anon_poppy@`. Any other value throws `InvalidConfigurationError` when the client is created.
- `poppy.agentSessionMaxAge` and `poppy.protectedResource` are new options.

## Known gaps

- A failed refresh token revoke during logout no longer logs a warning. The logout still goes ahead.
- Passwordless verify (email or SMS code) with an ID token of another issuer or audience answers 403 `unknown_error`. `4.35.0` answered `invalid_issuer` or `invalid_audience`. Nothing is saved either way.
- With a scope map, `getAccessToken({ audience })` with no `scope`, for an audience other than the login audience, looks the token up with the login scope instead of that audience's entry. A token stored by an earlier call with a `scope` is then not reused, and the call refreshes once.
- A session cookie that `4.35.0` wrote after a passkey or passwordless login may hold a token whose granted scope is narrower than the configured scope. Its first `getAccessToken()` refreshes once; with no refresh token, it throws `missing_refresh_token`. The refreshed session then works.

## Testing

- A session built with `generateSessionCookie` needs a `scope` on `tokenSet` that covers the scope you request, the configured login scope by default. Without it, `getAccessToken()` refreshes (or throws `missing_refresh_token` with no refresh token) instead of returning the stored token.

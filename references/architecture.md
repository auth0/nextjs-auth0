# Architecture notes

Extended orientation carried over from the previous `AGENTS.md`. Read it when you need to follow a flow or locate where something is handled.

## Package exports

| Import path | Contents |
|-------------|----------|
| `@auth0/nextjs-auth0` (also `/client`) | `useUser`, `useAnonymousSession`, `getAccessToken`, `Auth0Provider`, `withPageAuthRequired`, `mfa`, `passwordless`, `passkey`, `serializeCredential` |
| `@auth0/nextjs-auth0/server` | `Auth0Client`, `AbstractSessionStore`, `TransactionStore`, `generateDpopKeyPair`, route-protection helpers |
| `@auth0/nextjs-auth0/errors` | `SdkError` and its subclasses (`AccessTokenError`, `AuthorizationError`, `OAuth2Error`, ...) |
| `@auth0/nextjs-auth0/types` | Types only (`SessionData`, `User`, `TokenSet`, ...) |
| `@auth0/nextjs-auth0/testing` | `generateSessionCookie` |

## Data flows

| Flow | Path |
|------|------|
| Login | Browser → `/auth/login` → Auth0 `/authorize` → `/auth/callback` → token set → session cookie → redirect |
| Logout | Browser → `/auth/logout` → clear session → Auth0 `/oidc/logout` (or `/v2/logout`, per `logoutStrategy`) → redirect |
| `getSession` | session cookie → decrypt → `SessionData` |
| `getAccessToken` | session → expired? → Auth0 `/oauth/token` (refresh) → session update → token |
| `getAccessToken` (client) | Browser → `/auth/access-token` → session → token |
| `useUser` | Browser → `/auth/profile` → session → `User` |
| Stateful session | cookie holding the encrypted session ID ↔ external store holding `SessionData` |

Route paths are defaults; they can be overridden with `NEXT_PUBLIC_*_ROUTE` env vars or the `routes` option (see `src/server/engine/resolve-config.ts`). Usage examples are in [EXAMPLES.md](../EXAMPLES.md).

## Session storage

| Mode | Implementation | When |
|------|----------------|------|
| Stateless (default) | Encrypted cookie (`NextStatelessStateStore`) | No external dependencies |
| Stateful | Custom `SessionDataStore` (`NextStatefulStateStore`) | Large sessions, server-side revocation |

## Token features

- **MRRT:** multiple access tokens are stored per audience in `session.accessTokens[]`, refreshed per audience.
- **DPoP:** optional; enabled with `useDPoP: true` plus an ES256 key pair (`dpopKeyPair`, or `AUTH0_DPOP_PRIVATE_KEY` / `AUTH0_DPOP_PUBLIC_KEY`); tuned with `dpopOptions` (`clockSkew`, `clockTolerance`; `retry` is deprecated).

## Hooks

| Hook | Trigger |
|------|---------|
| `beforeSessionSaved(session, idToken, previousSession?)` | Before the session is persisted (after a login, a token refresh or an MFA step-up); may modify session data. `previousSession` is the stored session when an existing one is updated |
| `onCallback(error, ctx, session)` | In the OAuth callback; gets the error (or `null`), a context and the session, and returns the `NextResponse`. On a login it runs before `beforeSessionSaved` |

## Error handling

Base class `SdkError` has a `code: string`. Common ones:

| Class | Code |
|-------|------|
| `AccessTokenError` | one of `AccessTokenErrorCode`: `missing_session`, `missing_refresh_token`, `failed_to_refresh_token`, `session_expired` |
| `AuthorizationError` | `authorization_error` |
| `InvalidConfigurationError` | `invalid_configuration` |
| `DiscoveryError` | `discovery_error` |
| `OAuth2Error` | varies — Auth0 callback error; may contain user input |

## Environment variables

Required: `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET` (or `AUTH0_CLIENT_ASSERTION_SIGNING_KEY`), `AUTH0_SECRET` (session encryption key: 32 bytes, hex-encoded; the SDK does not check the length), `APP_BASE_URL`.

Optional: `AUTH0_COOKIE_*` (cookie overrides), `AUTH0_DPOP_*`, `NEXT_PUBLIC_*_ROUTE` (custom route paths). Full list in [README.md](../README.md).

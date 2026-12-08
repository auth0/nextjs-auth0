# Architecture notes

Extended orientation carried over from the previous `AGENTS.md`. Read it when you need to follow a flow or locate where something is handled.

## Package exports

| Import path | Contents |
|-------------|----------|
| `@auth0/nextjs-auth0` (also `/client`) | `useUser`, `useAnonymousSession`, `getAccessToken`, `Auth0Provider`, `withPageAuthRequired`, `mfa`, `passwordless`, `passkey` |
| `@auth0/nextjs-auth0/server` | `Auth0Client`, `AbstractSessionStore`, `TransactionStore`, `generateDpopKeyPair`, route-protection helpers |
| `@auth0/nextjs-auth0/errors` | `SdkError` and its subclasses (`AccessTokenError`, `AuthorizationError`, `OAuth2Error`, ...) |
| `@auth0/nextjs-auth0/types` | Types only (`SessionData`, `User`, `TokenSet`, ...) |
| `@auth0/nextjs-auth0/testing` | `generateSessionCookie` |

## Data flows

| Flow | Path |
|------|------|
| Login | Browser → `/auth/login` → Auth0 `/authorize` → `/auth/callback` → token set → session cookie → redirect |
| Logout | Browser → `/auth/logout` → clear session → Auth0 `/oidc/logout` → redirect |
| `getSession` | session cookie → decrypt → `SessionData` |
| `getAccessToken` | session → expired? → Auth0 `/oauth/token` (refresh) → session update → token |
| `getAccessToken` (client) | Browser → `/auth/access-token` → session → token |
| `useUser` | Browser → `/auth/profile` → session → `User` |
| Stateful session | cookie `sid` ↔ external store holding `SessionData` |

Route paths are defaults; they can be overridden with `NEXT_PUBLIC_*_ROUTE` env vars (see `src/server/client.ts`). Usage examples are in [EXAMPLES.md](../EXAMPLES.md).

## Session storage

| Mode | Implementation | When |
|------|----------------|------|
| Stateless (default) | Encrypted cookie (`StatelessSessionStore`) | No external dependencies |
| Stateful | Custom `SessionDataStore` (`StatefulSessionStore`) | Large sessions, server-side revocation |

## Token features

- **MRRT:** multiple access tokens are stored per audience in `session.accessTokens[]`, refreshed per audience.
- **DPoP:** optional; enabled with `useDPoP: true` plus an ES256 key pair (`dpopKeyPair`, or `AUTH0_DPOP_PRIVATE_KEY` / `AUTH0_DPOP_PUBLIC_KEY`); tuned with `dpopOptions`.

## Hooks

| Hook | Trigger |
|------|---------|
| `beforeSessionSaved` | Before the session is persisted; may modify session data |
| `onCallback` | After the OAuth callback; may customize redirect/session |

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

Required: `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`, `AUTH0_SECRET` (session encryption key, min 32 chars), `APP_BASE_URL`.

Optional: `AUTH0_COOKIE_*` (cookie overrides), `AUTH0_DPOP_*`, `NEXT_PUBLIC_*_ROUTE` (custom route paths). Full list in [README.md](../README.md).

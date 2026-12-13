# AI Agent Guidelines for @auth0/nextjs-auth0

## Your Role

You are a TypeScript SDK engineer maintaining `@auth0/nextjs-auth0`, the Auth0 authentication SDK for Next.js (App Router and Pages Router). You write small, well-tested changes.

---

## Project Structure

```
src/
├── client/        # `.` / `./client` entry: useUser, useAnonymousSession, Auth0Provider, getAccessToken, mfa/passkey/passwordless clients
├── server/        # `./server` entry: Auth0Client (public API); see "How the server is built" below
│   ├── routes/    # `dispatch.ts` (the route table) and one handler per `/auth/*` route
│   ├── auth/      # operations behind the Auth0Client methods, `hooks.ts`, withPageAuthRequired, withApiAuthRequired
│   ├── engine/    # builds the engine client and adapts it to Next.js: create-engine.ts, resolve-config.ts, adapters/, stores/, legacy/
│   ├── session/   # AbstractSessionStore, stateless (encrypted cookie) + stateful (external store)
│   ├── types/     # Auth0ClientOptions (`options.ts`), route, hook and session types
│   └── mfa/ passkey/ passwordless/ anonymous/ poppy/ fetcher/ dpop/ utils/   # server-side clients for those flows, createFetcher, DPoP keys, helpers
├── errors/        # `./errors` entry: SdkError hierarchy (every error carries a `code`)
├── types/         # `./types` entry: type-only exports
├── utils/         # internal helpers (dpop, paths, scopes, redirects, fetch)
├── testing/       # `./testing` entry: generateSessionCookie
└── test/          # shared test helpers/fixtures (defaults, mocks, utils) — not published
e2e/               # Playwright specs + e2e/test-app (live tenant)
examples/          # runnable sample apps, one per feature (with-dpop, with-mfa, ...)
guides/            # feature guides linked from EXAMPLES.md and the README, one per optional feature (mfa, passkeys, dpop, mtls, ...)
skills/            # agent skills shipped in the npm package (hub: skills/SKILL.md)
docs/              # generated TypeDoc output (tracked)
dist/              # build output (gitignored)
```

Task-specific, version-pinned guidance for apps using the SDK lives in [skills/SKILL.md](skills/SKILL.md) and its sub-skills (e.g. [skills/mfa/SKILL.md](skills/mfa/SKILL.md)); they ship inside the package, so they are also under `node_modules/@auth0/nextjs-auth0/skills/` in a consuming app. For data flows, session modes, error codes, and env vars, see [references/architecture.md](references/architecture.md). Read it only when you need to understand how a flow works.

## How the server is built

The server side runs on an engine: `ServerClient` from `@auth0/auth0-server-js`, which uses `@auth0/auth0-auth-js` for the OAuth requests. The engine does login, callback, logout, token refresh, MFA, passkeys, passwordless and anonymous sessions. This repo adds the Next.js parts around it. The engine packages are imported only under `src/server/` and in `src/utils/webfingerCache.ts`, and are never re-exported.

A request travels like this:

1. `Auth0Client` (`src/server/client.ts`) is the public facade. Its `middleware()` calls `dispatch` in `src/server/routes/dispatch.ts`.
2. `dispatch` walks the `ROUTES` table (HTTP method, route key from `config.routes`, optional `enabled` check). The first match runs its handler in `src/server/routes/`. A request that matches no route has its session rolled (`routes/roll-session.ts`) and goes on to the app.
3. Handlers and the public methods call operations in `src/server/auth/`, `mfa/`, `passkey/`, `passwordless/` and `anonymous/`, which call the engine.
4. `createEngine` (`src/server/engine/create-engine.ts`) builds the engine and returns an `EngineSetup`: the resolved `config` (`resolve-config.ts` merges options, env vars and defaults, and validates them), `getEngine()`, the error mapper, the session mapper, the stores and the fetch. With no domain at construction, the engine is built on first use from `AUTH0_DOMAIN`.

The Next.js adapters, all in `src/server/engine/`:

- `adapters/context.ts` and `call-context.ts`: `CookieContext` gives the engine the request and response cookies for each call form (middleware, Route Handler, Server Action, Pages Router).
- `adapters/cookie-handler.ts`: applies the cookie `domain` and `transient` settings to session cookies.
- `adapters/session-mapper.ts`: converts the public `SessionData` to and from the engine's state.
- `adapters/errors.ts`: turns engine errors into the SDK's error classes and `code` values.
- `stores/`: the session, transaction and anonymous stores. Each `Next*` class extends or implements an engine class.
- `src/server/auth/hooks.ts` bridges `beforeSessionSaved` and `onCallback` to the engine.

Cookies: a stateless session is `<name>__0`, `<name>__1`, ... for a large one (`__session__0` by default). A stateful session is one `<name>` cookie that holds the encrypted session ID, with the data in the app's `SessionDataStore`. A transaction is `__txn_<state>`, and the anonymous session is `auth0_anon__0`, ... . Cookies written by earlier SDK versions are still read and are replaced on the next save (`engine/legacy/`); that code can go once they have expired.

Poppy (Personal Agent Protocol) is the engine's `poppy` option; the SDK only adds the Next.js parts. `createEngine` passes it with a `NextPoppyGuestStore` (`engine/stores/poppy-guest-store.ts`, the guest's own cookie `__Host-a0_poppy.<n>`). `routes/poppy.ts` serves `/.well-known/poppy.json`, `/.well-known/oauth-protected-resource` and `/auth/poppy-context`; `routes/callback.ts` answers an agent's login (`result.poppy`) with the default redirect and calls no hook for it; `routes/login.ts` checks `iss` and `target_link_uri`; `poppy/` holds `auth0.poppy` and the operations behind it; the engine's `PoppyError` becomes the SDK's in `adapters/errors.ts`, and a refused login on a JSON route is a 403 (`utils/route-responses.ts`). Nothing in the SDK decides what a guest or an agent is: that is the engine's `classifyLogin`.

To add a route: add the key and default path to `src/server/types/routes.ts` and `resolve-config.ts` (read `process.env.NEXT_PUBLIC_<NAME>_ROUTE` by its literal name, because Next.js only replaces it in that form), write the handler in `src/server/routes/`, add it to `ROUTES` in `dispatch.ts` (order matters), and add the client default if the browser calls it. To add an option: type and JSDoc in `src/server/types/options.ts`, then env var, default and validation in `resolve-config.ts`, `create-engine.ts` if the engine needs it, and a row in the README options table.

To work against a local checkout of the engine packages, link them with a pnpm `overrides` entry in `pnpm-workspace.yaml`. Do not commit it.

---

## Boundaries

### ✅ Always Do

- Run `pnpm test:unit` and `pnpm run lint` before committing (the lefthook pre-commit hook runs `pnpm run lint:fix`).
- Make surgical changes — touch only what the request requires; don't refactor or reformat adjacent code that isn't broken.
- End relative imports with `.js` (`NodeNext` resolution) and follow the Prettier/ESLint rules in Code Style below.
- Add unit tests for new functionality in a co-located `*.test.ts`; use a `*.flow.test.ts` for end-to-end route behaviour.
- Throw an `SdkError` subclass with a stable `code`, and export new errors from `src/errors/index.ts`.
- Export new public symbols from the matching entry point (`src/client/index.ts`, `src/server/index.ts`, `src/errors/index.ts`, `src/types/index.ts`).
- Update `README.md` and `EXAMPLES.md` in the same PR when changing the public API, configuration options, or supported integration patterns; also update affected `examples/` apps. See [references/docs-update.md](references/docs-update.md).
- When adding a new outbound request to Auth0, let the engine make it when it covers the call. If the SDK must make the request itself, build its options with `httpOptions()` from `src/server/fetcher/create-fetcher.ts` (it adds the `Auth0-Client` / `User-Agent` headers and honors the `enableTelemetry` opt-out) and wrap the fetch with `withHttpTimeout` (`src/server/engine/http-timeout.ts`) so it gets the `httpTimeout`. Don't hand-roll a separate client.

### ⚠️ Ask First

- **Any breaking change — always ask first.** Never make one on your own initiative; stop and ask the maintainer before writing it.
- Adding or bumping dependencies, or changing the `next` / `react` / `react-dom` peer ranges.
- Changing public API signatures or the `exports` map in `package.json`.
- Changes to CI/CD (`.github/workflows/`, `.github/actions/`).
- Changing the session or transaction cookie format, encryption, or the `SessionDataStore` contract (breaks sessions already issued).
- Modifying security-related code: cookie encryption, token handling, PKCE/DPoP/mTLS, redirect validation.
- Running `pnpm test:e2e` — it needs a live Auth0 tenant and `TEST_USER_PASSWORD`.

### 🚫 Never Do

- Commit secrets, API keys, or tokens (`AUTH0_SECRET`, client secrets, DPoP private keys, `.env*` files).
- Log tokens, session contents, or client secrets.
- Hand-edit generated or build output: `dist/`, `docs/` (regenerate with `pnpm run docs`), `pnpm-lock.yaml`, `coverage/`, `node_modules/`.
- Hand-bump `.version` or the `package.json` `version` — the release flow changes them and they must stay in sync.
- Remove or skip failing tests (including committing `.only`) instead of fixing them.
- Break backward compatibility without asking first (see Ask First) and getting explicit approval.

---

## Security Considerations

- **Sessions:** stateless mode stores an encrypted JWE cookie (`jose`, key derived from `AUTH0_SECRET`, a 32-byte hex secret whose length the SDK does not check); stateful mode keeps the data in the app's `SessionDataStore` behind an encrypted cookie that holds only the session ID. Cookie flags come from `session.cookie` / `AUTH0_COOKIE_*` — don't weaken the defaults.
- **Login:** authorization-code flow with PKCE (`S256`), run by the engine. The transaction cookie holds the PKCE verifier and, unless `enableParallelTransactions` is `false`, the `state`. Don't bypass these checks.
- **Token binding:** DPoP (`useDPoP`) and mTLS are opt-in; don't strip proof/binding from requests when they are enabled.
- **Redirects:** `returnTo` and other redirect targets go through `toSafeRedirect` (`src/utils/url-helpers.ts`); `src/test/fixtures/open-redirect-payloads.json` holds the attack payloads tests use.
- **Reflected input:** `OAuth2Error` message / `error_description` come from the callback query string — escape before rendering.
- **Outbound HTTP:** the engine's requests go through the size-limited fetch built in `createEngine` and get the `httpTimeout` (30 seconds by default); the SDK's own requests use `createSizeLimitedFetch` and `withHttpTimeout`. `allowInsecureRequests` is for local dev only (the SDK warns in production).
- **Scanning:** CodeQL, Snyk, ReversingLabs, and Scorecard workflows run in CI; report vulnerabilities per [SECURITY.md](SECURITY.md).

---

> The sections below are reference — each keeps a one-line anchor inline and the detail in `references/`.

## Commands

```bash
pnpm install --frozen-lockfile   # install (as CI does)
pnpm run build                   # tsc → dist/
pnpm test:unit                   # vitest --run
pnpm run lint                    # tsc --noEmit (src + tests) && eslint ./src
```

See [references/commands.md](references/commands.md) for coverage, docs, e2e, and the CI jobs. Read only when you need to run, build, or test something beyond the above.

## Testing

The default `pnpm test:unit` suite (Vitest, co-located `*.test.ts` in `src/`) mocks HTTP with MSW and needs no credentials; `pnpm test:e2e` (Playwright, `e2e/`) is the live-tenant tier — ask first. See [references/testing.md](references/testing.md) for conventions and mocking helpers. Read when writing or debugging tests.

## Code Style

CI-enforced (`pnpm run lint`): Prettier with double quotes, semicolons, no trailing commas, 2-space indent, LF, and `@ianvs/prettier-plugin-sort-imports` ordering; `no-console` warns except `error`/`info`/`warn`; unused variables must be prefixed `_`. Files are kebab-case, classes/types PascalCase, everything else camelCase. See [references/code-style.md](references/code-style.md) for examples and patterns. Read when adding new modules or errors.

## Git Workflow

Recent history uses Conventional Commits (`feat:`, `fix(scope):`, `chore(deps):`). PRs follow `.github/PULL_REQUEST_TEMPLATE.Md` (tests + docs checklist, Changes, References, Testing). See [references/git-workflow.md](references/git-workflow.md) for branches and PR details. Read when opening a PR.

## Common Pitfalls

See [references/pitfalls.md](references/pitfalls.md) for repo-specific gotchas (`.js` import suffixes, tracked `docs/` output, peer-version range, disabled e2e CI job, error-code handling). Read before your first change or when a build/lint run surprises you.

## Docs Update Rules

A PR that changes public API, configuration, or integration patterns is not complete until the relevant docs are updated in the same PR. See [references/docs-update.md](references/docs-update.md) for the tracked-docs inventory and the code-to-docs mapping. Read when your change touches anything user-visible.

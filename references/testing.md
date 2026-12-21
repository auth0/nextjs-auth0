# Testing

- **Framework:** Vitest (`vitest.config.mts`); `e2e/*` and `examples/**` are excluded from the Vitest run.
- **Location:** co-located `*.test.ts` next to the source in `src/`; a top-level `tests/organizations.test.ts` also runs.
- **Coverage:** `@vitest/coverage-v8` over `src/**/*` via `pnpm test:coverage`. No coverage threshold is configured in `vitest.config.mts`.
- **Safe default:** `pnpm test:unit` mocks HTTP and needs no credentials (CI runs the same suite with no Auth0 secrets).

```bash
pnpm test:unit                                  # everything
pnpm test:unit src/server/session               # a directory
pnpm test:unit src/server/client.test.ts        # one file
pnpm exec vitest                                # watch mode
```

## Live tier — ask first

`pnpm test:e2e` runs Playwright specs in `e2e/` (`app-router.spec.ts`, `pages-router.spec.ts`) against `e2e/test-app` and a real Auth0 tenant. The specs read `TEST_USER_PASSWORD` (see [CONTRIBUTING.md](../CONTRIBUTING.md)) to sign in; the test app also needs the usual `AUTH0_*` / `APP_BASE_URL` configuration for a tenant you control (`e2e/test-app/README.md` is the stock Next.js README and doesn't cover it). It is not run in CI.

## Conventions

- Explicit imports from `vitest` (`describe`, `it`, `expect`, `vi`, ...) — no globals.
- `describe` per unit, `it("should ...")` per behaviour.
- Test files import relative modules with the `.js` suffix like source files.
- File kinds: `*.test.ts` (unit), `*.flow.test.ts` (black-box flows — MSW mocks HTTP only, the SDK is called normally, no other mocks unless required), `*.msw.test.ts` (MSW-based).

## Mocking and helpers

- **HTTP:** MSW (`setupServer` from `msw/node`; `http` / `HttpResponse`) — see `src/server/anonymous-session.flow.test.ts`.
- **Shared helpers in `src/test/`:** `utils.ts` (`generateSecret`), `defaults.ts` (`getDefaultRoutes`), `mocks.ts`, `mcd-test-fixtures.ts`, `mfa-scenarios-shared.ts`, `proxy-handler-test-helpers.ts`, `fixtures/open-redirect-payloads.json`.
- **Session cookies in tests:** `generateSessionCookie` from `@auth0/nextjs-auth0/testing` (`src/testing/`).
- Next.js request objects are built with `NextRequest` / `NextResponse` from `next/server.js`.

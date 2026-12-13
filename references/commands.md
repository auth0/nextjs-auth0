# Commands

Sources: `package.json` scripts, `.github/workflows/test.yml`, `.github/actions/build/action.yml`, `lefthook.yml`.

```bash
# Install (CI uses --frozen-lockfile)
pnpm install --frozen-lockfile

# Build — tsc, emits dist/ (also run by `prepack`)
pnpm run build
pnpm run build:watch

# Unit + flow tests (no credentials)
pnpm test:unit
pnpm test:unit src/server/client.test.ts     # a single file
pnpm exec vitest                             # watch mode

# Coverage — what CI runs (v8 provider, src/**/*)
pnpm test:coverage

# Lint — typechecks src and tests, then ESLint on src only
pnpm run lint
# Auto-fix — same checks with eslint --fix (lefthook pre-commit runs this)
pnpm run lint:fix

# Generate API docs (TypeDoc → docs/)
pnpm run docs

# Install the example apps that need hoisting (with-next-intl, with-shadcn)
pnpm run install:examples
```

## E2E (live tenant — ask first)

```bash
# Requires: an Auth0 tenant you control, configured for e2e/test-app, and TEST_USER_PASSWORD set
pnpm test:e2e
```

Playwright starts `e2e/test-app` itself (`cd e2e/test-app && pnpm i && pnpm run dev`). The `playwright.yml` workflow is currently disabled (`if: false`), so e2e does not run in CI.

## CI jobs (`.github/workflows/test.yml`)

| Job | Command |
|-----|---------|
| Build Package | `pnpm install --frozen-lockfile` then `pnpm run build` (via `.github/actions/build`) |
| Run Coverage Tests | `pnpm test:coverage`, then upload to Codecov |
| Lint Code | `pnpm run lint` |

CI runs on Node 22 with pnpm 11, on PRs and pushes to `main`, `v4`, and `beta`.

# Code Style

Config: `eslint.config.mjs`, `prettier.config.mjs`, `tsconfig.base.json` (`strict`, `NodeNext`, target ES2021).

## Enforced by `pnpm run lint`

- Prettier: double quotes, semicolons, no trailing commas, 2-space indent, LF, imports ordered by `@ianvs/prettier-plugin-sort-imports` (react, next, third-party, then relative). A violation is an ESLint error (`prettier/prettier`).
- `comma-dangle: never`, `no-trailing-spaces`, `@stylistic/ts/semi`.
- `no-console` is a warning; `console.error`, `console.info`, and `console.warn` are allowed.
- Unused variables are errors unless prefixed `_` (caught-error bindings are exempt).
- `@typescript-eslint/no-explicit-any` is off, but prefer concrete types in public signatures.
- `tsc --noEmit` runs on both `src` and the test config (`tsconfig.test.json`).

## Naming

- Files: kebab-case (`create-engine.ts`, `stateless-state-store.ts`); some older utils are camelCase (`dpopUtils.ts`, `pathUtils.ts`).
- Classes, types, interfaces: PascalCase. Functions, variables, options: camelCase.
- Error `code` strings: snake_case (`"discovery_error"`, `"missing_state"`).
- Public error classes carry a TypeDoc `@category` tag and set `this.name`.

## Example — error class (`src/errors/oauth-errors.ts`)

✅ Good:

```ts
/** @category Configuration */
export class DiscoveryError extends SdkError {
  public code: string = "discovery_error";

  constructor(message?: string) {
    super(message ?? "Discovery failed for the OpenID Connect configuration.");
    this.name = "DiscoveryError";
  }
}
```

❌ Bad:

```ts
// plain Error: no `code`, not an SdkError, no name, not exported from errors/index.ts
throw new Error("discovery failed");
```

✅ Good import:

```ts
import { NextRequest } from "next/server.js";
import { AccessTokenError } from "../errors/index.js";
```

❌ Bad import (breaks under `NodeNext`):

```ts
import { AccessTokenError } from "../errors";
```

## Patterns

- `Auth0Client` (`src/server/client.ts`) is the public façade, instantiated once per app. Route handling is in `src/server/routes/` and the OAuth flows run in the engine (`src/server/engine/create-engine.ts`). Don't import from those internal paths in app code.
- Session persistence goes through `AbstractSessionStore` (`StatelessSessionStore`, `StatefulSessionStore`); transient login state through `TransactionStore`.
- Extension points are hooks on `Auth0Client` options (`beforeSessionSaved`, `onCallback`), not subclassing.
- Errors extend `SdkError` and expose `code`; where a family of codes exists it is an enum (e.g. `AccessTokenErrorCode`).
- Entry points (`src/*/index.ts`) are the public surface; keep internal helpers in `src/utils/` unexported from them.

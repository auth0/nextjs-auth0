# Docs Update Rules

Treat documentation as a first-class deliverable. A PR that adds or changes public API, configuration, or integration patterns is **not complete** until the relevant docs are updated in the same PR.

This repo is a library/SDK: the public surface is the exported symbols of the entry points in `package.json` `exports` (`.` / `./client`, `./server`, `./errors`, `./types`, `./testing`) and the options of `Auth0Client`.

## Tracked docs

| Doc | Covers | Present |
|-----|--------|---------|
| `README.md` | Install, environment variables, creating `Auth0Client`, middleware setup (Next.js 15 / 16), client customization, session cookie config, DPoP, proxy handler, base path, config validation, MCD, routes | yes |
| `EXAMPLES.md` | Runnable code samples: authorization params, `returnTo`, user/session access, protecting pages/APIs/server actions, access tokens, passwordless, passkeys, DPoP, mTLS, proxy handler, `Auth0Provider`, hooks, session/cookie/transaction config, database sessions | yes |
| `examples/` | Standalone sample apps, one per feature (`with-dpop`, `with-mrrt`, `with-mtls`, `with-passkeys`, `with-shadcn`, ...) | yes |
| `skills/<feature>/SKILL.md` | Agent guidance per feature (`mfa`, `organizations`, `passkeys`, `custom-token-exchange`, `token-vault`, `enterprise-connect`): minimum version, the working call sequence, gotchas | yes |

## When you change code, update these docs

| When this changes | Update these docs |
|-------------------|-------------------|
| Public API surface (entry points, exported symbols, public methods) | `README.md` (usage), `EXAMPLES.md` (all affected samples), `examples/` apps that use it |
| Configuration options (`Auth0Client` options, env vars, cookie/session config) | `README.md` (configuration sections) |
| Authentication / authorization flow (login, callback, token refresh, DPoP, mTLS) | `README.md` (setup), `EXAMPLES.md` (auth examples) |
| Install / package name / peer dependency requirements | `README.md` (installation) |
| New public method or exported function | `EXAMPLES.md` (add a usage sample) |
| Public method or exported function removed or renamed | `README.md` and `EXAMPLES.md` (remove/update references), affected `examples/` apps |
| New integration pattern supported (router, runtime, store) | `EXAMPLES.md` (add an integration example) |
| Behaviour, API, option, default, or error of a feature that has a skill | `skills/<feature>/SKILL.md`: code sample, Gotchas, and the **Minimum version** line (the release the change ships in) |
| API of a feature that has a skill removed, renamed, or deprecated | `skills/<feature>/SKILL.md`: remove or replace every mention; a skill must never describe an API that no longer exists |

Skills: edit only the affected `skills/<feature>/SKILL.md`. Skip it when the change doesn't alter how the feature is used (refactors, internal fixes, tests). Don't edit `metadata.library_version` by hand; it is set at release. A new skill must be listed in `.shiprc` `files` with the `library_version: {MAJOR}.{MINOR}.{PATCH}` pattern, or the release won't bump it; `tests/skills.test.ts` fails when it is missing.

When you touch code that maps to a doc above, update that doc in the same PR — do not defer.

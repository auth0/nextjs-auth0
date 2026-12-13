# Docs Update Rules

Treat documentation as a first-class deliverable. A PR that adds or changes public API, configuration, or integration patterns is **not complete** until the relevant docs are updated in the same PR.

This repo is a library/SDK: the public surface is the exported symbols of the entry points in `package.json` `exports` (`.` / `./client`, `./server`, `./errors`, `./types`, `./testing`) and the options of `Auth0Client`.

## Tracked docs

| Doc | Covers | Present |
|-----|--------|---------|
| `README.md` | Install, environment variables, creating `Auth0Client`, middleware setup (Next.js 16 / 15), a short summary and link for each guide (Guides, Features), client customization, session cookie config, base path, config validation, routes | yes |
| `EXAMPLES.md` | Runnable code samples: authorization params, `returnTo`, user/session access, protecting pages/APIs/server actions, access tokens, mTLS, proxy handler, `Auth0Provider`, hooks, session/cookie/transaction config, database sessions | yes |
| `guides/` | One guide per optional feature, linked from `EXAMPLES.md` and the README: MFA, passwordless, passkeys, DPoP, mTLS, Multiple Custom Domains, the proxy handler, My Account API, Connected Accounts, Custom Token Exchange, Session Transfer Token, Enterprise Connect, anonymous sessions, access tokens for connections, Experiment Center | yes |
| `examples/` | Standalone sample apps, one per feature (`with-dpop`, `with-mrrt`, `with-mtls`, `with-passkeys`, `with-shadcn`, ...) | yes |

## When you change code, update these docs

| When this changes | Update these docs |
|-------------------|-------------------|
| Public API surface (entry points, exported symbols, public methods) | `README.md` (usage), `EXAMPLES.md` (core flows) or the matching `guides/` file (features), `examples/` apps that use it |
| Configuration options (`Auth0Client` options, env vars, cookie/session config) | `README.md` (configuration sections) |
| Authentication / authorization flow (login, callback, token refresh, DPoP, mTLS) | `README.md` (setup), `EXAMPLES.md` (core flows) or the matching `guides/` file (features) |
| Install / package name / peer dependency requirements | `README.md` (installation) |
| New public method or exported function | `EXAMPLES.md` (add a usage sample) |
| Public method or exported function removed or renamed | `README.md` and `EXAMPLES.md` (remove/update references), affected `examples/` apps |
| New integration pattern supported (router, runtime, store) | `EXAMPLES.md` (add an integration example) |

When you touch code that maps to a doc above, update that doc in the same PR — do not defer.

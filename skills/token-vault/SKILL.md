---
name: token-vault
description: Use when adding Token Vault (Connected Accounts / calling third-party APIs with the user's connection token) to a Next.js app built with @auth0/nextjs-auth0 — connecting a provider account and getting its access token server-side.
metadata:
  library_version: 4.35.0
---

# @auth0/nextjs-auth0 — Token Vault

**Minimum version:** 4.13.0 (Connected Accounts with `scopes`; `getAccessTokenForConnection` itself is 4.4.0).

Everything here is server-only, on the `Auth0Client` from `@auth0/nextjs-auth0/server`.

## Connect an account and get its token

```ts
// lib/auth0.ts
import { Auth0Client } from '@auth0/nextjs-auth0/server';
export const auth0 = new Auth0Client({ enableConnectAccountEndpoint: true }); // mounts GET /auth/connect (off by default)

// Connect link (user must be signed in; scopes is repeatable, values URL-encoded):
// /auth/connect?connection=google-oauth2&returnTo=/dashboard&scopes=openid&scopes=profile&scopes=<calendar scope>

// app/api/calendar/route.ts (Route Handler; a Server Action works the same)
import { NextResponse } from 'next/server';
import { AccessTokenForConnectionError } from '@auth0/nextjs-auth0/errors';
import { auth0 } from '@/lib/auth0';

export async function GET() {
  try {
    const { token } = await auth0.getAccessTokenForConnection({ connection: 'google-oauth2' });
    // call Google server-side with `token`; return only the data
    return NextResponse.json({ ok: true });
  } catch (err) {
    if (err instanceof AccessTokenForConnectionError) {
      // failed_to_exchange_refresh_token: usually not connected (or disconnected) -> link the user to /auth/connect
      // missing_session / missing_refresh_token: send the user to /auth/login
      return NextResponse.json({ error: err.code }, { status: 401 });
    }
    throw err;
  }
}
```

## Gotchas

- Keep `offline_access` if you override the login scope. It is in the default scope and is required even with the access-token subject type.
- `getAccessTokenForConnection` returns `{ token, expiresAt }`, not a string. It takes snake_case options (`login_hint`, `subject_token_type`); `connectAccount` takes camelCase `authorizationParams` and `returnTo`.
- To start the connect flow from code instead of the link, `return await auth0.connectAccount({ connection, scopes, returnTo }, req)` from a Route Handler (`req` is required when `APP_BASE_URL` is not static). It returns the redirect `NextResponse` and throws `ConnectAccountError` (`missing_session`, `failed_to_initiate`).
- `/auth/callback` also completes the connect flow and calls `onCallback` with `ctx.responseType === 'connect_code'` (`ctx.connectedAccount` on success). The default hook answers a failed connect with a plain-text 500; a custom `onCallback` must handle this case and skip login-only logic for it.

Tenant setup (grant types, refresh-token rotation, Custom API Client, My Account API and MRRT policy, connection settings), the exchange protocol values, and Token Vault error codes are SDK-independent and not covered here.

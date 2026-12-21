---
name: custom-token-exchange
description: Use when adding Custom Token Exchange (exchanging an external or legacy token for Auth0 tokens) to an app built with @auth0/nextjs-auth0 — exchanging a partner token in a Route Handler or Server Action.
metadata:
  library_version: 4.35.0
---

# @auth0/nextjs-auth0 — Custom Token Exchange

**Minimum version:** 4.14.0. A `^4.0.0` range can resolve below it, so confirm the installed version is at least 4.14.0.

`auth0.customTokenExchange` is server-only; call it from a Route Handler or Server Action.

```ts
// app/api/partner-exchange/route.ts
import { NextRequest, NextResponse } from 'next/server';
import { CustomTokenExchangeError } from '@auth0/nextjs-auth0/errors';
import { auth0 } from '@/lib/auth0'; // the app's existing Auth0Client

export async function POST(req: NextRequest) {
  const subjectToken = req.headers.get('authorization')?.replace(/^Bearer\s+/i, '');
  if (!subjectToken) return NextResponse.json({ error: 'missing_token' }, { status: 400 });
  try {
    const result = await auth0.customTokenExchange({
      subjectToken,
      subjectTokenType: 'urn:acme:legacy-token', // must match the tenant profile
      audience: process.env.AUTH0_AUDIENCE,
    });
    // use result.accessToken for server-side calls here
    return NextResponse.json({ ok: true });
  } catch (err) {
    if (err instanceof CustomTokenExchangeError) {
      // Auth0 rejections all arrive as err.code 'exchange_failed'; the Auth0 error is err.cause?.code
      return NextResponse.json({ error: err.cause?.code ?? err.code }, { status: 400 });
    }
    throw err;
  }
}
```

`err.code` is a lowercase string; compare with the `CustomTokenExchangeErrorCode` enum from `@auth0/nextjs-auth0/errors`. Import both from `/errors`: `/server` only re-exports them from 4.26.0. Every error Auth0 returns (`invalid_request`, `too_many_attempts`, `mfa_required`) surfaces as `exchange_failed`; read the Auth0 error from `err.cause?.code`. The option and response types are exported from `@auth0/nextjs-auth0/types`.

## Gotchas

- `customTokenExchange` exists on the v4 `Auth0Client`. Use it; never `fetch` `/oauth/token` yourself.
- It doesn't touch the session: `getSession()` won't reflect the exchanged tokens.
- Keep the issued tokens and the subject token on the server. Never return them in the response or pass them as props to Client Components.
- The SDK rejects a `subjectTokenType` shorter than 10 characters, even though the tenant accepts 8.

Tenant setup (client enablement, the Custom Token Exchange Action and profile), `subject_token_type` rules, and CTE error codes are SDK-independent and not covered here.

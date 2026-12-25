---
name: enterprise-connect
description: Use when adding Enterprise Connect (customer-IdP SSO by email domain) to a Next.js app built with @auth0/nextjs-auth0 — work-email login, callback and federated logout.
metadata:
  library_version: 4.35.0
---

# @auth0/nextjs-auth0 — Enterprise Connect

**Minimum version:** 4.30.0

`new Auth0Client({ enterpriseConnect: true, onCallback })` makes the SDK write no session cookie. `startEnterpriseLogin` does the discovery and redirect, and the app sets its own session cookie in `onCallback`.

## Flow

```ts
// lib/auth0.ts
import { Auth0Client } from '@auth0/nextjs-auth0/server';
import { NextResponse } from 'next/server';

export const auth0 = new Auth0Client({
  enterpriseConnect: true,                                     // no SDK session cookie; getSession etc. reject
  authorizationParameters: { scope: 'openid profile email' }, // the default scope includes offline_access
  async onCallback(error, ctx, session) {
    const base = ctx.appBaseUrl ?? process.env.APP_BASE_URL; // ctx is {} on a missing/invalid state
    if (error || !session?.user) return NextResponse.redirect(new URL('/login?error=sso', base));
    const res = NextResponse.redirect(new URL(ctx.returnTo ?? '/dashboard', base));
    // set the app's own session on `res`: sign or encrypt it (or mint it with your existing session system); never store raw claims unsigned. session.user is the unfiltered ID-token claims; keep sub/email/org_id and check org_id against your known customers
    return res;
  },
});
```

```ts
// app/api/login/route.ts: a Route Handler, not a Server Action, so the transaction cookie reaches the browser
import { NextRequest, NextResponse } from 'next/server';
import { auth0 } from '@/lib/auth0';

export async function POST(req: NextRequest) {
  const email = String((await req.formData()).get('email') ?? '');
  const res = await auth0.startEnterpriseLogin({ email, returnTo: '/dashboard' });
  if (!res) return NextResponse.redirect(new URL('/login', req.url), 303); // not federated: existing login
  const location = res.headers.get('location');
  if (!location) return res; // SDK error response (500) carries no redirect: return it as is
  const redirect = NextResponse.redirect(location, 303);
  for (const c of res.cookies.getAll()) redirect.cookies.set(c);
  return redirect;
}

// app/api/logout/route.ts (same imports): enterprise sessions
export async function GET() {
  const returnTo = new URL('/login', process.env.APP_BASE_URL).toString();
  const res = NextResponse.redirect(new URL(`/auth/logout?federated=true&returnTo=${encodeURIComponent(returnTo)}`, process.env.APP_BASE_URL));
  // clear the app's own session cookie on `res`
  return res;
}
```

## Gotchas

- `onCallback` must return a `NextResponse` on every path, including errors; it is the only way a session cookie reaches the browser in this mode.
- `getSession`, `getAccessToken`, `withPageAuthRequired`, `withApiAuthRequired` and the other session members throw or reject with `EnterpriseConnectError` (`enterprise_connect_not_supported`), and `useUser()` / `/auth/profile` always report signed-out. Protect pages and APIs with the app's own session. Keep `auth0.middleware` mounted: it serves `/auth/callback` and `/auth/logout`.
- Server `auth0.startEnterpriseLogin` reads `next/headers`, so it is App Router only. In the Pages Router use the client `startEnterpriseLogin` from `@auth0/nextjs-auth0`; it returns `false` when the domain is not federated.
- Don't set a static `organization` in `authorizationParameters`: Auth0 resolves it per login from the email domain, and a static value sends every customer to one org (the SDK only warns).
- Enterprise sign-out must go through `/auth/logout` with an absolute `returnTo` listed in Allowed Logout URLs. Clearing only the app cookie leaves the IdP session alive.

Tenant setup (the B2B Integration, Local Resource Discovery, organizations and SSO tickets), the shared flow and logout rules, and the protocol values (`login_hint`, `org_id`, `federated`) are SDK-independent and not covered here.

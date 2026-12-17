# Enterprise Connect (B2B Integration)

> **Note:** Enterprise Connect is in Early Access. Please contact Auth0 Support to get it enabled for your tenant.

Enterprise Connect lets a B2B SaaS application layer enterprise SSO on top of its own auth server without replacing it. Auth0 acts as a pure SSO relay: it federates to the customer's enterprise IdP (Okta, Azure AD, SAML, etc.) and returns an ID token. The SaaS app's own auth server remains the session authority.

Set `enterpriseConnect: true` to put the SDK into this mode.

[← Back to EXAMPLES.md](../EXAMPLES.md)

- [How it works](#how-it-works)
- [Initialize the SDK](#initialize-the-sdk)
- [Login form](#login-form)
- [Protected pages](#protected-pages)
- [Logout](#logout)
- [Unavailable methods](#unavailable-methods)

## How it works

1. The user enters their email on your login page.
2. Your app calls `startEnterpriseLogin({ email })`. It runs domain discovery internally.
3. If the domain is federated, the SDK returns a redirect to Auth0 with the email as `login_hint`. Auth0's Home Realm Discovery resolves the connection and organization from the domain: no database lookup needed.
4. Auth0 federates to the enterprise IdP, validates the assertion, and redirects back to `/auth/callback`.
5. `onCallback` fires with the ID token claims: your app writes its own session and returns a `NextResponse`.
6. Auth0 never writes a session cookie. `getSession()` is unavailable in this mode.

## Initialize the SDK

```ts
// lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";
import { cookies } from "next/headers";
import { NextResponse } from "next/server";

const enc = new TextEncoder();
const key = () =>
  crypto.subtle.importKey(
    "raw",
    enc.encode(process.env.AUTH0_SECRET!),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );

export const auth0 = new Auth0Client({
  enterpriseConnect: true,
  authorizationParameters: {
    scope: "openid profile email", // no offline_access, no static organization
  },
  async onCallback(error, ctx, session) {
    if (error) throw error;
    if (!session?.user) {
      return NextResponse.redirect(
        new URL("/login?error=no-session", process.env.APP_BASE_URL)
      );
    }

    const user = session.user;
    const orgId = user["org_id"] as string;

    // Optional: validate orgId against your approved-org list.
    // if (!(await myDb.isKnownOrg(orgId))) throw new Error("Organization mismatch");

    // session.user holds the OIDC claims; keep only the fields you need.
    const appSession = { sub: user.sub, email: user.email, orgId };

    // Sign the payload so the cookie can't be forged: "<body>.<signature>".
    const body = Buffer.from(JSON.stringify(appSession)).toString("base64url");
    const signature = Buffer.from(
      await crypto.subtle.sign("HMAC", await key(), enc.encode(body))
    ).toString("base64url");

    const returnTo = ctx.returnTo ?? "/dashboard";
    const res = NextResponse.redirect(new URL(returnTo, process.env.APP_BASE_URL));
    res.cookies.set("app_session", `${body}.${signature}`, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
    });
    return res;
  },
});

export async function getAppSession() {
  const raw = (await cookies()).get("app_session")?.value;
  if (!raw) return null;
  const [body, signature] = raw.split(".");
  if (!body || !signature) return null;
  try {
    const valid = await crypto.subtle.verify(
      "HMAC",
      await key(),
      Buffer.from(signature, "base64url"),
      enc.encode(body)
    );
    return valid ? JSON.parse(Buffer.from(body, "base64url").toString()) : null;
  } catch {
    return null;
  }
}
```

`session.user` in `onCallback` contains all raw ID token claims unfiltered, including `org_id`, any UAP-mapped enterprise IdP claims (`department`, `employee_id`, etc.), and OIDC protocol claims (`iss`, `aud`, `exp`). Persist only the claims you need.

The access token issued in EC mode expires (Auth0 default: 24 hours) and cannot be renewed: there is no refresh token, and `getAccessToken()` throws in EC mode. Use the ID token claims from `session.user` for user identity. For downstream API calls, issue your own app tokens rather than forwarding the Auth0 access token.

## Login form

`startEnterpriseLogin` is the single login entry point. It runs domain discovery and, for a federated domain, redirects to Auth0 with the email as `login_hint`. For a non-federated domain it hands control back so you route to your own login.

Call `startEnterpriseLogin` from a **Route Handler** or a Server Action. The transaction (`__txn_*`) cookie must survive to `/auth/callback`. In a Route Handler it travels on the `NextResponse` that `startEnterpriseLogin` returns, so copy its cookies onto the response you send, as below. In a Server Action the SDK also sets it through `cookies()` from `next/headers`, so call `redirect(res.headers.get("location")!)` from `next/navigation`.

```ts
// app/api/login/route.ts
import { NextRequest, NextResponse } from "next/server";
import { auth0 } from "@/lib/auth0";

export async function POST(req: NextRequest) {
  const formData = await req.formData();
  const email = String(formData.get("email") ?? "");

  const res = await auth0.startEnterpriseLogin({ email, returnTo: "/dashboard" });

  if (res) {
    // startEnterpriseLogin returns a 307, which preserves the POST method, so
    // the browser would POST to Auth0's /authorize endpoint (GET only) and fail.
    // Re-emit as 303 See Other to force GET, carrying over the __txn_* cookie so
    // it survives to /auth/callback.
    const location = res.headers.get("location");
    if (!location) return res;

    const redirect = NextResponse.redirect(location, 303);
    for (const cookie of res.cookies.getAll()) {
      redirect.cookies.set(cookie);
    }
    return redirect;
  }

  // Not federated: route to your own login.
  return NextResponse.redirect(new URL("/existing-login", req.url));
}
```

```tsx
// app/login/page.tsx
export default function LoginPage() {
  return (
    <form method="POST" action="/api/login">
      <input name="email" type="email" required />
      <button type="submit">Continue</button>
    </form>
  );
}
```

To trigger login from a client component, use the client flavour, which asks the SDK's mounted `/auth/federated-domain` route whether the domain is federated before navigating:

```tsx
"use client";
import { startEnterpriseLogin } from "@auth0/nextjs-auth0";

async function onSubmit(email: string) {
  const redirected = await startEnterpriseLogin({ email, returnTo: "/dashboard" });
  if (!redirected) await yourExistingLogin(email);  // not a federated domain
}
```

In the **Pages Router**, use this client-side `startEnterpriseLogin` helper. It calls the SDK's mounted `/auth/federated-domain` and `/auth/login` routes over HTTP, so it is router-agnostic. The server `auth0.startEnterpriseLogin` relies on `next/headers`, which is App Router only.

Auth0 resolves the connection and organization from the email domain via Home Realm Discovery, so you do not pass `connection` or `organization`. Do not set a static `organization` in `authorizationParameters`: a static value routes every enterprise customer to the same organization. If a domain maps to multiple connections, enable **Display connection as button** on each so Auth0 can present a picker.

`isFederatedDomain` (the underlying discovery primitive used by `startEnterpriseLogin`) remains exported from `@auth0/nextjs-auth0/server` for advanced server-side use. Call it server-side only, never from the browser, which would let anyone enumerate your enterprise customer domains.

## Protected pages

```ts
// app/dashboard/page.tsx
import { redirect } from "next/navigation";
import { getAppSession } from "@/lib/session"; // your own store

export default async function Dashboard() {
  const session = await getAppSession(); // auth0.getSession() throws in EC mode
  if (!session) redirect("/login");
  return <p>Welcome, {session.email}</p>;
}
```

## Logout

```ts
// app/api/logout/route.ts
import { NextResponse } from "next/server";

export async function GET() {
  // In EC mode, federated logout is the default - no need to pass ?federated.
  // Pass ?federated explicitly to override on a non-EC client.
  const logoutUrl = new URL("/auth/logout", process.env.APP_BASE_URL);
  logoutUrl.searchParams.set("returnTo", new URL("/login", process.env.APP_BASE_URL).toString());

  const res = NextResponse.redirect(logoutUrl);
  res.cookies.set("app_session", "", { httpOnly: true, sameSite: "lax", path: "/", maxAge: 0 });
  return res;
}
```

Clear your own session cookie, then redirect to the SDK's shared `/auth/logout` route. It logs the user out of Auth0 through the OIDC `end_session_endpoint`, and the `federated` flag terminates the enterprise IdP session (via SAML SLO for SAML connections). There is no EC-specific logout path: EC simply has no Auth0 session cookie for the shared route to clear.

> **Note:** You can suppress the automatic federated logout by passing `?federated=false` to `/auth/logout`. This leaves the enterprise IdP session alive, so the next login will silently reuse the previous user's session. Only use this if you have a specific reason to skip IdP logout.

For SAML IdPs, ensure the IdP application has `logout.callback` configured in the SAML addon settings, otherwise the IdP session persists after logout and the next login reuses the previous user's session.

## Unavailable methods

The following throw `EnterpriseConnectError` (a subclass of `InvalidConfigurationError`, code `enterprise_connect_not_supported`) in EC mode because they require an Auth0-managed session or refresh token that EC does not create:

`getSession`, `getAnonymousSession`, `createAnonymousSession`, `getAccessToken`, `getAccessTokenForConnection`, `revokeRefreshToken`, `requestSessionTransferToken`, `updateSession`, `connectAccount`, `getConnectedAccounts`, `disconnectAccount`, `createFetcher`, `buildSessionTransferRedirect`, `getTokenByBackchannelAuth`, `withPageAuthRequired`, `withApiAuthRequired`, `passwordless`, `passkey`, `mfa`

Use your own session guard (e.g. `getAppSession()` from your app's session store) in place of `withPageAuthRequired` and `withApiAuthRequired`.

`challengeMode: "popup"` is not supported in EC mode. The popup callback must return a `postMessage` HTML page to the opener window, but EC mode's `onCallback` returns a `NextResponse` to the browser directly, so the popup never receives the signal to close. Passing `challengeMode: "popup"` to `startEnterpriseLogin` is a TypeScript compile error; sending `?challengeMode=popup` to `/auth/login` returns `400`.

See `examples/with-enterprise-connect` for a working end-to-end example.

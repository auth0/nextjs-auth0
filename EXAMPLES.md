# Examples

Examples use the App Router. On Next.js 16+, name the middleware file `proxy.ts` and export `proxy`; samples that show `middleware.ts` apply to Next.js 15 and earlier (see [Next.js 16 Compatibility](#nextjs-16-compatibility)). Pages Router versions are shown next to each example, under "On the server (Pages Router)".

- [Next.js 16 Compatibility](#nextjs-16-compatibility)
- [Passing authorization parameters](#passing-authorization-parameters)
  - [Social Login](#social-login)
  - [Passwordless (via Universal Login)](#passwordless-via-universal-login)
  - [Showing the signup screen](#showing-the-signup-screen)
  - [Pre-filling the login field](#pre-filling-the-login-field)
  - [Supported parameters](#supported-parameters)
  - [Parameters the SDK ignores](#parameters-the-sdk-ignores)
  - [Logout parameters](#logout-parameters)
- [Accessing the authenticated user](#accessing-the-authenticated-user)
  - [In the browser](#in-the-browser)
    - [Understanding `useUser()` Behavior](#understanding-useuser-behavior)
  - [On the server (App Router)](#on-the-server-app-router)
  - [On the server (Pages Router)](#on-the-server-pages-router)
  - [Middleware](#middleware)
- [Require authentication](#require-authentication)
  - [Server-side rendered (SSR) pages](#server-side-rendered-ssr-pages)
    - [Page Router](#page-router)
    - [App Router](#app-router)
  - [Client-side rendered (CSR) pages](#client-side-rendered-csr-pages)
  - [API routes](#api-routes)
    - [Page Router](#page-router-1)
    - [App Router](#app-router-1)
  - [Server Actions](#server-actions)
    - [Why `NextResponse.redirect()` in middleware does not work for Server Actions](#why-nextresponseredirect-in-middleware-does-not-work-for-server-actions)
    - [The correct pattern](#the-correct-pattern)
    - [Why this is not an SDK bug](#why-this-is-not-an-sdk-bug)
- [Updating the session](#updating-the-session)
  - [On the server (App Router)](#on-the-server-app-router-1)
  - [On the server (Pages Router)](#on-the-server-pages-router-1)
  - [Middleware](#middleware-1)
- [Getting an access token](#getting-an-access-token)
  - [In the browser](#in-the-browser-1)
  - [On the server (App Router)](#on-the-server-app-router-2)
  - [On the server (Pages Router)](#on-the-server-pages-router-2)
  - [Middleware](#middleware-2)
  - [Forcing Access Token Refresh](#forcing-access-token-refresh)
  - [Optimizing Token Refresh in Middleware](#optimizing-token-refresh-in-middleware)
    - [Why This Matters](#why-this-matters)
    - [Recommended Pattern](#recommended-pattern)
  - [Multi-Resource Refresh Tokens (MRRT)](#multi-resource-refresh-tokens-mrrt)
    - [Basic Configuration](#basic-configuration)
      - [Configuring Scopes Per Audience](#configuring-scopes-per-audience)
    - [Usage Example](#usage-example)
    - [Token Management Best Practices](#token-management-best-practices)
  - [Mitigating Token Expiration Race Conditions in Latency-Sensitive Operations](#mitigating-token-expiration-race-conditions-in-latency-sensitive-operations)
- [The `returnTo` parameter](#the-returnto-parameter)
  - [Redirecting the user after authentication](#redirecting-the-user-after-authentication)
  - [Redirecting the user after logging out](#redirecting-the-user-after-logging-out)
  - [Configuring logout strategy](#configuring-logout-strategy)
    - [When to use "v2" strategy](#when-to-use-v2-strategy)
  - [Federated logout](#federated-logout)
  - [OIDC logout privacy configuration](#oidc-logout-privacy-configuration)
    - [Default behavior (recommended)](#default-behavior-recommended)
    - [Privacy-focused configuration](#privacy-focused-configuration)
- [Programmatically starting interactive login](#programmatically-starting-interactive-login)
  - [Passing authorization parameters](#passing-authorization-parameters-1)
- [`returnTo` with `startInteractiveLogin`](#returnto-with-startinteractivelogin)
  - [Redirecting the user after authentication](#redirecting-the-user-after-authentication-1)
- [Silent authentication](#silent-authentication)
- [Accessing the idToken](#accessing-the-idtoken)
- [ID Token claims and the user object](#id-token-claims-and-the-user-object)
- [`<Auth0Provider />`](#auth0provider-)
  - [Passing an initial user from the server](#passing-an-initial-user-from-the-server)
- [Combining middleware](#combining-middleware)
- [Stateless and stateful sessions](#stateless-and-stateful-sessions)
  - [Stateless sessions (default)](#stateless-sessions-default)
  - [Stateful sessions](#stateful-sessions)
- [Session configuration](#session-configuration)
  - [Understanding Rolling Sessions](#understanding-rolling-sessions)
  - [Selectively rolling sessions](#selectively-rolling-sessions)
- [Cookie Configuration](#cookie-configuration)
- [Database sessions](#database-sessions)
- [Session Expiry from the Upstream IdP](#session-expiry-from-the-upstream-idp)
- [Back-Channel Logout](#back-channel-logout)
- [Hooks](#hooks)
  - [`beforeSessionSaved`](#beforesessionsaved)
    - [Keeping claims from the previous session](#keeping-claims-from-the-previous-session)
  - [`onCallback`](#oncallback)
  - [`beforeSessionRolled`](#beforesessionrolled)
- [Customizing Auth Handlers](#customizing-auth-handlers)
  - [Run custom code before Auth Handlers](#run-custom-code-before-auth-handlers)
  - [Run code after callback](#run-code-after-callback)
- [Routes](#routes)
  - [Custom routes](#custom-routes)
- [Dynamic Application Base URLs](#dynamic-application-base-urls)
- [Transaction Cookie Configuration](#transaction-cookie-configuration)
  - [Customizing Transaction Cookie Expiration](#customizing-transaction-cookie-expiration)
  - [Transaction Management Modes](#transaction-management-modes)
  - [Transaction Cookie Options](#transaction-cookie-options)
  - [Preventing "431 Request Header Fields Too Large" Errors](#preventing-431-request-header-fields-too-large-errors)
    - [Recommended practices to avoid transaction cookie accumulation](#recommended-practices-to-avoid-transaction-cookie-accumulation)
- [Getting access tokens for connections](guides/access-tokens-for-connections.md)
- [Custom Token Exchange](guides/custom-token-exchange.md)
- [Session Transfer Token](guides/session-transfer-token.md)
- [Experiment Center](guides/experiment-center.md)
- [Multi-Factor Authentication (MFA)](guides/mfa.md)
- [Passwordless Authentication](guides/passwordless.md)
- [Passwordless OTP on Database Connections](guides/passwordless-db-otp.md)
- [Passkey Authentication](guides/passkeys.md)
- [Poppy (Personal Agents)](guides/poppy.md)
- [DPoP (Demonstrating Proof-of-Possession)](guides/dpop.md)
- [mTLS (Mutual TLS Client Authentication)](guides/mtls.md)
- [Routing Auth0 Requests Through an HTTP Proxy](guides/http-proxy.md)
- [Connected Accounts](guides/connected-accounts.md)
- [Using Client-Initiated Backchannel Authentication](#using-client-initiated-backchannel-authentication)
- [Proxy Handler for My Account and My Organization APIs](guides/proxy-handler.md)
- [Multiple Custom Domains (MCD)](guides/multiple-custom-domains.md)
- [Enterprise Connect (B2B Integration)](guides/enterprise-connect.md)
- [Testing helpers](#testing-helpers)
  - [`generateSessionCookie`](#generatesessioncookie)

## Next.js 16 Compatibility
To support `Next.js 16`, rename your `middleware.ts` file to `proxy.ts`, and rename the exported function from `middleware` to `proxy`.
All existing examples and helpers (`getSession`, `updateSession`, `getAccessToken`, etc.) will continue to work without any other changes.

```diff

- // middleware.ts
- export async function middleware(request: NextRequest) {
-   return auth0.middleware(request);
- }

+ // proxy.ts
+ export async function proxy(request: Request) {
+   return auth0.middleware(request);
+ }

```
> [!NOTE]
> Next.js 16 still supports the traditional `middleware.ts` file for Edge runtime use-cases,
but it is now considered deprecated. Future versions of `Next.js` may remove Edge-only middleware,
so it’s recommended to migrate to `proxy.ts` for long-term compatibility.

The proxy layer runs slightly earlier in the routing pipeline than middleware, so make sure your matcher patterns do not conflict with other proxy or middleware routes. The Edge runtime also applies stricter header and cookie validation, so avoid setting non-string cookie values or invalid header formats.

For more details, see the official Next.js documentation:

➡️ [Upgrading to Next 16 Middleware](https://nextjs.org/docs/app/api-reference/file-conventions/proxy#upgrading-to-nextjs-16)  
➡️ [Proxy.ts Conventions](https://nextjs.org/docs/app/api-reference/file-conventions/proxy)

## Passing authorization parameters

There are 3 ways to customize the authorization parameters that will be passed to the `/authorize` endpoint. The first option is through static configuration when instantiating the client, like so:

```ts
export const auth0 = new Auth0Client({
  authorizationParameters: {
    scope: "openid profile email",
    audience: "urn:custom:api"
  }
});
```

The second option is through the query parameters to the `/auth/login` endpoint which allows you to specify the authorization parameters dynamically. For example, to specify an `audience`, the login URL would look like so:

```html
<a href="/auth/login?audience=urn:my-api">Login</a>
```

The third option is to pass `authorizationParameters` when you start the login yourself, in a Server Action or Route Handler. See [Programmatically starting interactive login](#programmatically-starting-interactive-login).

> [!NOTE]
> A default `<Link href="/auth/login">` is safe — the SDK returns `204 No Content` on AUTO prefetches without writing a transaction cookie. Avoid `<Link href="/auth/login" prefetch={true}>` (FULL prefetch), which is indistinguishable from a real navigation server-side. See [Preventing "431 Request Header Fields Too Large" Errors](#preventing-431-request-header-fields-too-large-errors).

### Social Login

To skip the Universal Login page and send users directly to a social provider, pass the `connection` parameter with the Auth0 connection name:

```html
<a href="/auth/login?connection=google-oauth2">Continue with Google</a>
<a href="/auth/login?connection=github">Continue with GitHub</a>
<a href="/auth/login?connection=facebook">Continue with Facebook</a>
```

Or configure it statically for all logins:

```ts
export const auth0 = new Auth0Client({
  authorizationParameters: {
    connection: "google-oauth2"
  }
});
```

### Passwordless (via Universal Login)

Passwordless login through Universal Login now lives in the Passwordless guide: [Universal Login (Recommended)](guides/passwordless.md#universal-login-recommended).

### Showing the signup screen

To send users directly to the registration form instead of the login form:

```html
<a href="/auth/login?screen_hint=signup">Create account</a>
```

Or statically:

```ts
export const auth0 = new Auth0Client({
  authorizationParameters: {
    screen_hint: "signup"
  }
});
```

### Pre-filling the login field

To pre-fill the email or phone number field on the Universal Login page:

```ts
// In a Server Action or Route Handler
const response = await auth0.startInteractiveLogin({
  authorizationParameters: {
    login_hint: "user@example.com"
  }
});
```

### Supported parameters

Every parameter below can be set in the static configuration, in the `/auth/login` query string, or in `startInteractiveLogin`.

| Parameter | What it does |
| --- | --- |
| `audience` | The unique identifier of the API you want to access. |
| `scope` | Space-delimited scopes. Defaults to `openid profile email offline_access`. It can also be an object that sets the scope per audience (see [Configuring Scopes Per Audience](#configuring-scopes-per-audience)). |
| `connection` | The Auth0 connection to use. Skips the Universal Login page and goes straight to that provider, for example `google-oauth2`, `github`, `email` or `sms`. |
| `organization` | The organization the user should log into. It is included in the session after login. |
| `screen_hint` | Which Universal Login screen to show: `login`, `signup`, `reset-password` (New Universal Login only), or a custom screen name. |
| `login_hint` | Pre-fills the email or phone field. |
| `prompt` | `none` (no UI, fails with `login_required` if interaction is needed), `login` (force reauthentication), `consent`, `select_account` or `create`. |
| `max_age` | The maximum time in seconds after which the user must reauthenticate. In the query string it must be a non-negative integer. |
| `acr_values` | Requested Authentication Context Class Reference values, space-separated, for example to require step-up MFA. |
| `ui_locales` | The preferred UI languages as space-separated BCP 47 tags, in order of preference, for example `fr-CA fr en`. |
| `display` | How the authorization server shows its UI: `page`, `popup`, `touch` or `wap`. |
| `redirect_uri` | The URL the authorization server redirects to after authorization. |
| `experiment_id`, `variation_id`, `segment_id` | Force an Experiment Center variant for one login. See the [Experiment Center guide](guides/experiment-center.md). |

Any other key is passed along to `/authorize` as well.

In the `/auth/login` query string, every parameter except `returnTo` and `challengeMode` is treated as an authorization parameter. For `returnTo`, see [The `returnTo` parameter](#the-returnto-parameter).

### Parameters the SDK ignores

`nonce`, `response_type`, `state` and the anonymous session parameters (`anon_transfer_token`, `session_token`) are ignored wherever they come from. The SDK always uses the authorization code flow with PKCE and manages `state` itself.

### Logout parameters

`/auth/logout` accepts these query parameters:

- `returnTo`: where to send the user after logout. Defaults to your application's base URL. See [Redirecting the user after logging out](#redirecting-the-user-after-logging-out).
- `federated`: add `?federated` to also log the user out of their identity provider. `?federated=false` turns it off. It is always on in Enterprise Connect mode. See [Federated logout](#federated-logout).
- `state`: a value passed to Auth0's logout request.


## Accessing the authenticated user

### In the browser

To access the currently authenticated user on the client, you can use the `useUser()` hook, like so:

```tsx
"use client";

import { useUser } from "@auth0/nextjs-auth0";

export default function Profile() {
  const { user, isLoading, error } = useUser();

  if (isLoading) return <div>Loading...</div>;

  return (
    <main>
      <h1>Profile</h1>
      <div>
        <pre>{JSON.stringify(user, null, 2)}</pre>
      </div>
    </main>
  );
}
```

#### Understanding `useUser()` Behavior

The `useUser()` hook uses SWR (Stale-While-Revalidate) under the hood, which provides smart caching and revalidation behavior. By default:

- **Event-driven revalidation**: Data automatically revalidates when you focus the browser tab, reconnect to the internet, or mount the component
- **No background polling**: The hook does **not** make continuous background requests unless explicitly configured
- **Cache-first approach**: Returns cached data immediately, then revalidates if needed

### On the server (App Router)

On the server, the `getSession()` helper can be used in Server Components, Server Routes, and Server Actions to get the session of the currently authenticated user and to protect resources, like so:

> [!NOTE]  
> The `getSession()` method returns a complete session object containing the user profile and all available tokens (access token, ID token, and refresh token when present). Use this method for applications that only need user identity information without calling external APIs, as it provides access to the user's profile data from the ID token without requiring additional API calls. This approach is suitable for session-only authentication patterns.
> For API access, use `getAccessToken()` to get an access token, this handles automatic token refresh.

```tsx
import { auth0 } from "@/lib/auth0";

export default async function Home() {
  const session = await auth0.getSession();

  if (!session) {
    return <div>Not authenticated</div>;
  }

  return (
    <main>
      <h1>Welcome, {session.user.name}!</h1>
    </main>
  );
}
```

### On the server (Pages Router)

On the server, the `getSession(req)` helper can be used in `getServerSideProps` and API routes to get the session of the currently authenticated user and to protect resources, like so:

```tsx
import type { GetServerSideProps, InferGetServerSidePropsType } from "next";

import { auth0 } from "@/lib/auth0";

export const getServerSideProps = (async (ctx) => {
  const session = await auth0.getSession(ctx.req);

  if (!session) return { props: { user: null } };

  return { props: { user: session.user ?? null } };
}) satisfies GetServerSideProps<{ user: any | null }>;

export default function Page({
  user
}: InferGetServerSidePropsType<typeof getServerSideProps>) {
  if (!user) {
    return (
      <main>
        <p>Not authenticated!</p>
      </main>
    );
  }

  return (
    <main>
      <p>Welcome, {user.name}!</p>
    </main>
  );
}
```

### Middleware

In middleware, the `getSession(req)` helper can be used to get the session of the currently authenticated user and to protect resources, like so:

```ts
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function middleware(request: NextRequest) {
  const authRes = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authRes;
  }

  const session = await auth0.getSession(request);

  if (!session) {
    // user is not authenticated, redirect to login page
    // preserve the URL the user was trying to reach so they land back there after login
    // returnTo must be a relative path — absolute external URLs are rejected to prevent open redirects
    const loginUrl = new URL("/auth/login", request.nextUrl.origin);
    loginUrl.searchParams.set(
      "returnTo",
      request.nextUrl.pathname + request.nextUrl.search
    );
    return NextResponse.redirect(loginUrl);
  }

  // the headers from the auth middleware should always be returned
  return authRes;
}
```

> [!IMPORTANT]  
> The `request` object must be passed as a parameter to the `getSession(request)` method when called from a middleware to ensure that any updates to the session can be read within the same request.

## Require authentication

Require a signed-in user for pages, API routes and Server Actions. Use the section that matches how your code runs.

<a id="protecting-a-server-side-rendered-ssr-page"></a>

### Server-side rendered (SSR) pages

> [!TIP]
> Prefer `withPageAuthRequired` (below) over redirecting to `/auth/login` from middleware for protected pages. When a prefetch follows the redirect to `/auth/login`, the SDK returns `204 No Content` (no transaction cookie written). A middleware redirect achieves the same result, but `withPageAuthRequired` keeps the auth logic co-located with the page. See [Preventing "431 Request Header Fields Too Large" Errors](#preventing-431-request-header-fields-too-large-errors).

#### Page Router

Requests to `/pages/profile` without a valid session cookie will be redirected to the login page.

```jsx
// pages/profile.js
import { auth0 } from "@/lib/auth0";

export default function Profile({ user }) {
  return <div>Hello {user.name}</div>;
}

// withPageAuthRequired automatically uses ctx.resolvedUrl as returnTo, so the user
// is redirected back to the exact page (including query string) they tried to visit.
// You can optionally pass your own `getServerSideProps` function into
// `withPageAuthRequired` and the props will be merged with the `user` prop
export const getServerSideProps = auth0.withPageAuthRequired();
```

#### App Router

Requests to `/profile` without a valid session cookie will be redirected to the login page.

```jsx
// app/profile/page.js
import { auth0 } from "@/lib/auth0";

export default auth0.withPageAuthRequired(
  async function Profile() {
    const { user } = await auth0.getSession();
    return <div>Hello {user.name}</div>;
  },
  { returnTo: "/profile" }
);
// returnTo is required for App Router — Server Components don't know their own URL.
// For dynamic routes, pass a function: async returnTo({ params }) { return `/profile/${(await params)?.id}`; }
```

<a id="protecting-a-client-side-rendered-csr-page"></a>

### Client-side rendered (CSR) pages

To protect a Client-Side Rendered (CSR) page, you can use the `withPageAuthRequired` higher-order function. Requests to `/profile` without a valid session cookie will be redirected to the login page.

> [!TIP]
> Using `withPageAuthRequired` (rather than a middleware redirect to `/auth/login`) keeps auth logic co-located with the page. Prefetches that follow the redirect to `/auth/login` are handled by the SDK's `204` guard, so no transaction cookie is written. See [Preventing "431 Request Header Fields Too Large" Errors](#preventing-431-request-header-fields-too-large-errors).

```tsx
// app/profile/page.tsx
"use client";

import { withPageAuthRequired } from "@auth0/nextjs-auth0";

export default withPageAuthRequired(function Page({ user }) {
  return <div>Hello, {user.name}!</div>;
});
```

<a id="protect-an-api-route"></a>

### API routes

#### Page Router

Requests to `/api/protected` without a valid session cookie will fail with `401`.

```js
// pages/api/protected.js
import { auth0 } from "@/lib/auth0";

export default auth0.withApiAuthRequired(async function myApiRoute(req, res) {
  const { user } = await auth0.getSession(req);
  res.json({ protected: "My Secret", id: user.sub });
});
```

Then you can access your API from the frontend with a valid session cookie.

```jsx
// pages/products
import { withPageAuthRequired } from "@auth0/nextjs-auth0";
import useSWR from "swr";

const fetcher = async (uri) => {
  const response = await fetch(uri);
  return response.json();
};

export default withPageAuthRequired(function Products() {
  const { data, error } = useSWR("/api/protected", fetcher);
  if (error) return <div>oops... {error.message}</div>;
  if (data === undefined) return <div>Loading...</div>;
  return <div>{data.protected}</div>;
});
```

#### App Router

Requests to `/api/protected` without a valid session cookie will fail with `401`.

```js
// app/api/protected/route.js
import { NextResponse } from "next/server";
import { auth0 } from "@/lib/auth0";

export const GET = auth0.withApiAuthRequired(async function myApiRoute(req) {
  const { user } = await auth0.getSession(req);
  return NextResponse.json({ protected: "My Secret", id: user.sub });
});
```

Then you can access your API from the frontend with a valid session cookie.

```jsx
// app/products/page.jsx
"use client";

import { withPageAuthRequired } from "@auth0/nextjs-auth0";
import useSWR from "swr";

const fetcher = async (uri) => {
  const response = await fetch(uri);
  return response.json();
};

export default withPageAuthRequired(function Products() {
  const { data, error } = useSWR("/api/protected", fetcher);
  if (error) return <div>oops... {error.message}</div>;
  if (data === undefined) return <div>Loading...</div>;
  return <div>{data.protected}</div>;
});
```

<a id="protecting-server-actions"></a>

### Server Actions

Next.js [Server Actions](https://nextjs.org/docs/app/building-your-application/data-fetching/server-actions-and-mutations) are invoked via an internal `POST` request with a `Next-Action` header. This means they pass through your middleware just like any other request — and this creates a subtle but important pitfall when protecting them against expired sessions.

#### Why `NextResponse.redirect()` in middleware does not work for Server Actions

When a regular page navigation hits an expired session, returning a `303` redirect from middleware works perfectly: the browser follows the redirect and navigates to the login page.

However, when a Server Action is invoked, React's internal fetch runner sends a `POST` with a `Next-Action` header. The browser's `fetch` API **automatically follows any `3xx` redirect at the network layer** — before React ever sees the response. The redirect is consumed silently: `fetch` sends a `GET` to `/auth/login`, receives back the login page HTML, and hands that HTML to the React runtime as the "result" of the server action. React discards it. The action appears to do nothing and the user stays on the same page with no feedback.

What you see in the browser network tab is:
- `POST /protected-page` → `303`
- `GET /auth/login` → `200`
- *(no navigation)*

#### The correct pattern

The fix requires two things working together.

**Step 1 — Let the Server Action request through middleware.**

Detect the `Next-Action` header and skip the redirect for server action requests. Return `authResponse` (the response from `auth0.middleware()`) so that session cookies and other headers set by the SDK are preserved, and the request proceeds to your server action.

```ts
// middleware.ts
import { NextRequest, NextResponse } from "next/server";
import { auth0 } from "@/lib/auth0";

export async function middleware(request: NextRequest) {
  const authResponse = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authResponse;
  }

  const session = await auth0.getSession(request);
  const isProtectedRoute = !request.nextUrl.pathname.startsWith("/public");

  if (!session && isProtectedRoute) {
    // Server Actions are POST requests with a Next-Action header.
    // Returning a 303 redirect here does NOT navigate the browser — React's
    // internal fetch runner follows the redirect silently and discards the
    // login page HTML as a server action result. Let the request through so
    // the redirect() call inside the server action can fire instead.
    if (request.headers.has("next-action")) {
      return authResponse;
    }

    return NextResponse.redirect(new URL("/auth/login", request.url), {
      status: 303,
    });
  }

  return authResponse;
}
```

**Step 2 — Call `redirect()` from `next/navigation` inside the Server Action.**

`redirect()` from `next/navigation` does **not** issue an HTTP redirect. It throws a special internal `NEXT_REDIRECT` error that Next.js encodes into the React Flight response. The client-side React runtime reads the redirect instruction and calls `router.push()` — this is the mechanism that actually navigates the browser.

```ts
// app/actions.ts
"use server";

import { redirect } from "next/navigation";
import { auth0 } from "@/lib/auth0";

export async function myProtectedAction(formData: FormData) {
  // Check session BEFORE any try/catch block (see warning below).
  const session = await auth0.getSession();
  if (!session) {
    redirect("/auth/login");
  }

  // ... rest of your action
}
```

> [!WARNING]
> **Do not call `redirect()` inside a `try/catch` block.**
>
> `redirect()` works by throwing a special `NEXT_REDIRECT` error internally. If it is called inside a `try/catch`, that error will be caught and swallowed — the redirect will silently fail and the user will not be navigated. Always check the session and call `redirect()` before entering any `try/catch` block.
>
> ```ts
> // ❌ Wrong — redirect() is called inside catch and will be swallowed
> export async function myAction() {
>   try {
>     const session = await auth0.getSession();
>     if (!session) throw new Error("No session");
>     // ...
>   } catch (error) {
>     redirect("/auth/login"); // never fires — caught then discarded
>   }
> }
>
> // ✅ Correct — session check is outside try/catch
> export async function myAction() {
>   const session = await auth0.getSession();
>   if (!session) {
>     redirect("/auth/login"); // fires correctly
>   }
>
>   try {
>     // ... rest of action
>   } catch (error) {
>     return { error: "Something went wrong" };
>   }
> }
> ```

#### Why this is not an SDK bug

The Auth0 SDK does not issue `303` redirects for server action requests — that logic lives entirely in user-written middleware code. The SDK's `auth0.middleware()` only handles `/auth/*` routes and rolling session cookie refresh; it never redirects based on session state. The redirect in the buggy pattern is always user code.

The SDK's `auth0.getSession()` works correctly inside server actions. The issue is purely about how the redirect is triggered and which mechanism is capable of navigating the browser from within a server action context.


## Updating the session

The `updateSession` method could be used to update the session of the currently authenticated user in the App Router, Pages Router, and middleware. If the user does not have a session, an error will be thrown.

> [!NOTE]
> Any updates to the session will be overwritten when the user re-authenticates and obtains a new session.

### On the server (App Router)

On the server, the `updateSession()` helper can be used in Server Routes and Server Actions to update the session of the currently authenticated user, like so:

```tsx
import { NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function GET() {
  const session = await auth0.getSession();

  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  await auth0.updateSession({
    ...session,
    updatedAt: Date.now()
  });

  return NextResponse.json(null, { status: 200 });
}
```

> [!NOTE]
> The `updateSession()` method is not usable in Server Components as it is not possible to write cookies.

### On the server (Pages Router)

On the server, the `updateSession(req, res, session)` helper can be used in `getServerSideProps` and API routes to update the session of the currently authenticated user, like so:

```tsx
import type { NextApiRequest, NextApiResponse } from "next";

import { auth0 } from "@/lib/auth0";

type ResponseData =
  | {}
  | {
      error: string;
    };

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse<ResponseData>
) {
  const session = await auth0.getSession(req);

  if (!session) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  await auth0.updateSession(req, res, {
    ...session,
    updatedAt: Date.now()
  });

  res.status(200).json({});
}
```

### Middleware

In middleware, the `updateSession(req, res, session)` helper can be used to update the session of the currently authenticated user, like so:

```ts
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function middleware(request: NextRequest) {
  const authRes = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authRes;
  }

  const session = await auth0.getSession(request);

  if (!session) {
    // user is not authenticated, redirect to login page
    return NextResponse.redirect(
      new URL("/auth/login", request.nextUrl.origin)
    );
  }

  await auth0.updateSession(request, authRes, {
    ...session,
    user: {
      ...session.user,
      // add custom user data
      updatedAt: Date.now()
    }
  });

  // the headers from the auth middleware should always be returned
  return authRes;
}
```

> [!IMPORTANT]  
> The `request` and `response` objects must be passed as a parameters to the `updateSession(request, response, session)` method when called from a middleware to ensure that any updates to the session can be read within the same request.

If you are using the Pages Router and need to read updates to the session made in the middleware within the same request, you will need to ensure that any updates to the session are propagated on the request object, like so:

```ts
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function middleware(request: NextRequest) {
  const authRes = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authRes;
  }

  const session = await auth0.getSession(request);

  if (!session) {
    // user is not authenticated, redirect to login page
    return NextResponse.redirect(
      new URL("/auth/login", request.nextUrl.origin)
    );
  }

  await auth0.updateSession(request, authRes, {
    ...session,
    user: {
      ...session.user,
      // add custom user data
      updatedAt: Date.now()
    }
  });

  // create a new response with the updated request headers
  const resWithCombinedHeaders = NextResponse.next({
    request: {
      headers: request.headers
    }
  });

  // set the response headers (except set-cookie) from the auth response
  authRes.headers.forEach((value, key) => {
    if (key.toLowerCase() !== 'set-cookie') {
      resWithCombinedHeaders.headers.set(key, value);
    }
  });

  // append the response headers (set-cookie) from the auth response
	authRes.headers.getSetCookie().forEach(setCookie => {
		resWithCombinedHeaders.headers.append('set-cookie', setCookie);
	});

  // the headers from the auth middleware should always be returned
  return resWithCombinedHeaders;
}
```

## Getting an access token

The `getAccessToken()` helper can be used both in the browser and on the server to obtain the access token to call external APIs. If the access token has expired and a refresh token is available, it will automatically be refreshed and persisted.

> [!IMPORTANT]  
> **Refresh Token Rotation**: If your Auth0 application uses Refresh Token Rotation, configure an overlap period to prevent race conditions when multiple requests attempt to refresh tokens simultaneously. This can be configured in your Auth0 Dashboard under Applications > Advanced Settings > OAuth, or disable rotation entirely for server-side applications that don't require it.

### In the browser

To obtain an access token to call an external API on the client, you can use the `getAccessToken()` helper, like so:

```tsx
"use client";

import { getAccessToken } from "@auth0/nextjs-auth0";

export default function Component() {
  async function fetchData() {
    try {
      const token = await getAccessToken();
      // call external API with token...
    } catch (err) {
      // err will be an instance of AccessTokenError if an access token could not be obtained
    }
  }

  return (
    <main>
      <button onClick={fetchData}>Fetch Data</button>
    </main>
  );
}
```

If you need the full response from `/auth/access-token` (for example, to access `expires_in` for client-side caching), pass `includeFullResponse: true`:

```tsx
"use client";

import { getAccessToken } from "@auth0/nextjs-auth0";

export default function Component() {
  async function fetchData() {
    try {
      const tokenSet = await getAccessToken({
        includeFullResponse: true
      });
      // tokenSet.token, tokenSet.expires_in, tokenSet.expires_at, ...
    } catch (err) {
      // err will be an instance of AccessTokenError if an access token could not be obtained
    }
  }

  return (
    <main>
      <button onClick={fetchData}>Fetch Data</button>
    </main>
  );
}
```

### On the server (App Router)

On the server, the `getAccessToken()` helper can be used in Server Routes, Server Actions and Server Components to get an access token to call external APIs.

> [!IMPORTANT]  
> Server Components cannot set cookies. Calling `getAccessToken()` in a Server Component will cause the access token to be refreshed, if it is expired, and the updated token set will not to be persisted.
>
> It is recommended to call `getAccessToken(req, res)` in the middleware if you need to use the refresh token in a Server Component as this will ensure the token is refreshed and correctly persisted.

For example:

```ts
import { NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function GET() {
  try {
    const token = await auth0.getAccessToken();
    // call external API with token...
  } catch (err) {
    // err will be an instance of AccessTokenError if an access token could not be obtained
  }

  return NextResponse.json({
    message: "Success!"
  });
}
```

### On the server (Pages Router)

On the server, the `getAccessToken(req, res)` helper can be used in `getServerSideProps` and API routes to get an access token to call external APIs, like so:

```ts
import type { NextApiRequest, NextApiResponse } from "next";

import { auth0 } from "@/lib/auth0";

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse<{ message: string }>
) {
  try {
    const token = await auth0.getAccessToken(req, res);
    // call external API with token...
  } catch (err) {
    // err will be an instance of AccessTokenError if an access token could not be obtained
  }

  res.status(200).json({ message: "Success!" });
}
```

### Middleware

In middleware, the `getAccessToken(req, res)` helper can be used to get an access token to call external APIs, like so:

```tsx
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export async function middleware(request: NextRequest) {
  const authRes = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authRes;
  }

  const session = await auth0.getSession(request);

  if (!session) {
    // user is not authenticated, redirect to login page
    return NextResponse.redirect(
      new URL("/auth/login", request.nextUrl.origin)
    );
  }

  const accessToken = await auth0.getAccessToken(request, authRes);

  // the headers from the auth middleware should always be returned
  return authRes;
}
```

> [!IMPORTANT]  
> The `request` and `response` objects must be passed as a parameters to the `getAccessToken(request, response)` method when called from a middleware to ensure that the refreshed access token can be accessed within the same request.

If you are using the Pages Router and are calling the `getAccessToken` method in both the middleware and an API Route or `getServerSideProps`, it's recommended to propagate the headers from the middleware, as shown below. This will ensure that calling `getAccessToken` in the API Route or `getServerSideProps` will not result in the access token being refreshed again.

```ts
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export async function middleware(request: NextRequest) {
  const authRes = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authRes;
  }

  const session = await auth0.getSession(request);

  if (!session) {
    // user is not authenticated, redirect to login page
    return NextResponse.redirect(
      new URL("/auth/login", request.nextUrl.origin)
    );
  }

  const accessToken = await auth0.getAccessToken(request, authRes);

  // create a new response with the updated request headers
  const resWithCombinedHeaders = NextResponse.next({
    request: {
      headers: request.headers
    }
  });

  // set the response headers (except set-cookie) from the auth response
  authRes.headers.forEach((value, key) => {
    if (key.toLowerCase() !== 'set-cookie') {
      resWithCombinedHeaders.headers.set(key, value);
    }
  });

  // append the response headers (set-cookie) from the auth response
	authRes.headers.getSetCookie().forEach(setCookie => {
		resWithCombinedHeaders.headers.append('set-cookie', setCookie);
	});

  // the headers from the auth middleware should always be returned
  return resWithCombinedHeaders;
}
```

### Forcing Access Token Refresh

In some scenarios, you might need to explicitly force the refresh of an access token, even if it hasn't expired yet. This can be useful if, for example, the user's permissions or scopes have changed and you need to ensure the application has the latest token reflecting these changes.

The `getAccessToken` method provides an option to force this refresh.

**App Router (Server Components, Route Handlers, Server Actions):**

When calling `getAccessToken` without request and response objects, you can pass an options object as the first argument. Set the `refresh` property to `true` to force a token refresh.

```typescript
// app/api/my-api/route.ts
import { auth0 } from "@/lib/auth0";

export async function GET() {
  try {
    // Force a refresh of the access token
    const { token, expiresAt, scope } = await auth0.getAccessToken({
      refresh: true
    });

    // Use the refreshed token
    // ...
  } catch (error) {
    console.error("Error getting access token:", error);
    return Response.json(
      { error: "Failed to get access token" },
      { status: 500 }
    );
  }
}
```

**App Router Route Handlers — Refresh + Custom Response Headers/Cookies:**

If your Route Handler needs to both refresh the session **and** return a `NextResponse` you fully control (e.g., to set additional cookies with a `Domain` or `SameSite` attribute), use the explicit `getAccessToken(req, res, options)` signature. This writes the refreshed session directly onto the `NextResponse` you pass, so all `Set-Cookie` headers — session and custom — are consolidated on the one response object you return.

```typescript
// app/api/refresh/route.ts
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function POST(req: NextRequest) {
  // 1. Create the response object you will return.
  const res = new NextResponse();

  // 2. Pass req + res explicitly so the SDK writes the refreshed session
  //    cookies directly onto `res` rather than into Next.js's internal
  //    AsyncLocalStorage store. This makes the Set-Cookie headers (including
  //    Domain, SameSite, Secure, etc. from your session.cookie config)
  //    available on the response object you control.
  const { token } = await auth0.getAccessToken(req, res, { refresh: true });

  // 3. Set any additional cookies on the same response object.
  res.cookies.set("my-cookie", "value", {
    domain: ".example.com",
    secure: true,
    sameSite: "lax"
  });

  // 4. Return the single response — it now carries both the refreshed
  //    session Set-Cookie headers and your custom cookie.
  return res;
}
```

> [!IMPORTANT]
> Calling `getAccessToken({ refresh: true })` (without `req`/`res`) in a Route Handler writes the refreshed session through Next.js's internal cookie store, **not** onto a `NextResponse` you construct. If you then build a `new NextResponse()` and add cookies to it, that response will be missing the refreshed session cookies. Always pass `req` and `res` explicitly when you need all cookies on the same response object.

**Pages Router (getServerSideProps, API Routes):**

When calling `getAccessToken` with request and response objects (from `getServerSideProps` context or an API route), the options object is passed as the third argument.

```typescript
// pages/api/my-pages-api.ts
import type { NextApiRequest, NextApiResponse } from "next";
import { auth0 } from "@/lib/auth0";

export default auth0.withApiAuthRequired(async function handler(
  req: NextApiRequest,
  res: NextApiResponse
) {
  try {
    // Force a refresh of the access token
    const { token, expiresAt, scope } = await auth0.getAccessToken(req, res, {
      refresh: true
    });

    // Use the refreshed token
    // ...
  } catch (error: any) {
    console.error("Error getting access token:", error);
    res.status(error.status || 500).json({ error: error.message });
  }
});
```

By setting `{ refresh: true }`, you instruct the SDK to bypass the standard expiration check and request a new access token from the identity provider using the refresh token. If the session has no refresh token, `getAccessToken()` throws `AccessTokenError` with code `missing_refresh_token`. The new token set (including the potentially updated access token, refresh token, and expiration time) will be saved back into the session automatically.
This will in turn, update the `accessToken`, `idToken` and `expiresAt` fields of `tokenSet` in the session.

> [!TIP]  
> To refresh access tokens slightly before they expire across all `getAccessToken()` calls, set `tokenRefreshBuffer` on the `Auth0Client`:
> ```typescript
> export const auth0 = new Auth0Client({
>   tokenRefreshBuffer: 60, // refresh tokens up to 60s before expiry
>   // ... other config
> });
> ```

### Optimizing Token Refresh in Middleware

When using `getAccessToken()` in middleware for Backend-for-Frontend (BFF) patterns or to ensure fresh tokens for Server Components, avoid calling it on every request. Instead, implement time-based refresh logic to only refresh when the token is nearing expiration.

> [!NOTE]
> This pattern is designed for **centralized token management** in middleware. For **per-request latency mitigation** (e.g., checking token expiry immediately before a critical API call), see [Mitigating Token Expiration Race Conditions](#mitigating-token-expiration-race-conditions-in-latency-sensitive-operations).

#### Why This Matters
Calling `getAccessToken()` on every request can:
- Increase latency by 50-200ms per request
- Generate unnecessary load on Auth0's token endpoint
- Risk hitting rate limits at scale
- Waste computational resources

#### Recommended Pattern
```typescript
import { NextRequest, NextResponse } from "next/server";

import { auth0 } from "./lib/auth0";

// Define your refresh threshold (in seconds before expiry)
const TOKEN_REFRESH_THRESHOLD = 5 * 60; // 5 minutes

export async function middleware(request: NextRequest) {
  const authRes = await auth0.middleware(request);

  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authRes;
  }

  const session = await auth0.getSession(request);

  if (!session) {
    return NextResponse.redirect(
      new URL("/auth/login", request.nextUrl.origin)
    );
  }

  // Only refresh if token is expiring soon
  if (session.tokenSet?.expiresAt) {
    const expiresInSeconds = session.tokenSet.expiresAt - Date.now() / 1000;
    
    if (expiresInSeconds < TOKEN_REFRESH_THRESHOLD) {
      try {
        await auth0.getAccessToken(request, authRes, { refresh: true });
        // Token refreshed and persisted via authRes
      } catch (error) {
        console.error("Token refresh failed:", error);
        return NextResponse.redirect(
          new URL("/auth/logout", request.nextUrl.origin)
        );
      }
    }
  }

  return authRes;
}

export const config = {
  matcher: [
    // The SDK's routes, and the protected routes
    "/auth/:path*",
    "/dashboard/:path*",
    "/api/:path*"
  ]
};
```

> [!WARNING]  
> Server Components cannot persist token updates. Always refresh tokens in middleware (where cookies can be set) rather than in Server Components to ensure refreshed tokens are saved to the session.

### Multi-Resource Refresh Tokens (MRRT)

Multi-Resource Refresh Tokens allow using a single refresh token to obtain access tokens for multiple audiences, simplifying token management in applications that interact with multiple backend services.

Read more about [Multi-Resource Refresh Tokens in the Auth0 documentation](https://auth0.com/docs/secure/tokens/refresh-tokens/multi-resource-refresh-token).

> [!WARNING]
> When using Multi-Resource Refresh Token Configuration (MRRT), **Refresh Token Policies** on your Application need to be configured with the audiences you want to support. See the [Auth0 MRRT documentation](https://auth0.com/docs/secure/tokens/refresh-tokens/multi-resource-refresh-token) for setup instructions.
>
> **Tokens requested for audiences outside your configured policies will be ignored by Auth0, which will return a token for the default audience instead!**

#### Basic Configuration

Configure a default audience in your Auth0 client initialization:

```typescript
// lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  authorizationParameters: {
    audience: "https://api.example.com", // Your default audience
    scope: "openid profile email offline_access read:products read:orders"
  }
});
```

##### Configuring Scopes Per Audience

When working with multiple APIs, you can define different default scopes for each audience by passing an object instead of a string. This is particularly useful when different APIs require different default scopes:

```typescript
// lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  authorizationParameters: {
    audience: "https://api.example.com", // Default audience
    scope: {
      "https://api.example.com":
        "openid profile email offline_access read:products read:orders",
      "https://analytics.example.com":
        "openid profile email offline_access read:analytics write:analytics",
      "https://admin.example.com":
        "openid profile email offline_access read:admin write:admin delete:admin"
    }
  }
});
```

**How it works:**

- Each key in the `scope` object is an `audience` identifier
- The corresponding value is the scope string for that audience
- When calling `getAccessToken({ audience: "..." })`, the SDK automatically uses the configured scopes for that audience. When scopes are also passed in the method call, they are merged with the default scopes for that audience.

> [!NOTE]
> When using scope as an object, and no entry for the default audience is provided, the SDK defaults to `openid profile email offline_access` (only for the default audience). This is the default audience used during authentication and determines which scope from the map is used for the initial login.

#### Usage Example

To retrieve access tokens for different audiences, use the `getAccessToken()` method with an `audience` (and optionally also the `scope`) parameter. Here's an example for an API Route:

```typescript
// app/api/data/route.ts
import { NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function GET() {
  try {
    // Get token for default audience
    const defaultToken = await auth0.getAccessToken();

    // Get token for different audience
    const dataToken = await auth0.getAccessToken({
      audience: "https://data-api.example.com"
    });

    // Get token with additional scopes
    const adminToken = await auth0.getAccessToken({
      audience: "https://admin.example.com",
      scope: "write:admin"
    });

    // Call external API with token
    const response = await fetch("https://data-api.example.com/data", {
      headers: { Authorization: `Bearer ${dataToken.token}` }
    });

    const data = await response.json();
    return NextResponse.json(data);
  } catch (error) {
    return NextResponse.json(
      { error: "Failed to fetch data" },
      { status: 500 }
    );
  }
}
```

> [!NOTE]
> The syntax for calling `getAccessToken()` may vary slightly depending on where it's being used. See the [Getting an access token](#getting-an-access-token) section for specific syntax examples for App Router (Server Components, API Routes, Server Actions), Pages Router (API Routes, `getServerSideProps`), Middleware, and client-side usage.

#### Token Management Best Practices

**Configure Broad Default Scopes**: Define comprehensive scopes in your `Auth0Client` constructor for common use cases. This minimizes the need to request additional scopes dynamically, reducing the amount of tokens that need to be stored.

```typescript
export const auth0 = new Auth0Client({
  authorizationParameters: {
    audience: "https://api.example.com",
    // Configure broad default scopes for most common operations
    scope:
      "openid profile email offline_access read:products read:orders read:users"
  }
});
```

**Minimize Dynamic Scope Requests**: Avoid passing `scope` when calling `getAccessToken()` unless absolutely necessary. Each `audience` + `scope` combination results in a token to store in the session, increasing session size.

```typescript
// Preferred: Use default scopes
const token = await auth0.getAccessToken({
  audience: "https://api.example.com"
});

// Avoid unless necessary: Dynamic scopes increase session size
const token = await auth0.getAccessToken({
  audience: "https://api.example.com",
  scope: "openid profile email read:products write:products admin:all"
});
```

**Consider Stateful Session Storage**: If your application requires strict least privilege with many dynamic scope requests, we recommend to use a [stateful session storage](#database-sessions) instead of cookie-based to avoid session size limitations.

### Mitigating Token Expiration Race Conditions in Latency-Sensitive Operations

For applications where an API call might be made very close to the token's expiration time, network latency can cause the token to expire before the API receives it. To prevent this race condition, you can implement a strategy to refresh the token proactively when it's within a certain buffer period of its expiration.

> [!NOTE]
> This pattern is designed for **per-request latency mitigation** immediately before critical API calls. For **centralized token management** in middleware that benefits all Server Components, see [Optimizing Token Refresh in Middleware](#optimizing-token-refresh-in-middleware).

The general approach is as follows:

1. Before making a sensitive API call, get the session and check the `expiresAt` timestamp from the `tokenSet`.
2. Determine if the token is within your desired buffer period of expiring.
3. If it is, force a token refresh by calling `auth0.getAccessToken({ refresh: true })`.
4. Use the newly acquired access token for your API call.

**Example Implementation:**

```typescript
// app/api/critical-operation/route.ts
import { auth0 } from "@/lib/auth0";
import { NextResponse } from "next/server";

// Define your latency buffer (in seconds before expiry)
const LATENCY_BUFFER = 30; // 30 seconds

export async function POST() {
  const session = await auth0.getSession();
  
  if (!session?.tokenSet?.expiresAt) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const expiresInSeconds = session.tokenSet.expiresAt - Date.now() / 1000;
  
  let token = session.tokenSet.accessToken;
  
  // Refresh if token expires within the latency buffer
  if (expiresInSeconds < LATENCY_BUFFER) {
    const refreshed = await auth0.getAccessToken({ refresh: true });
    token = refreshed.token;
  }

  // Make critical API call with fresh token
  const response = await fetch("https://api.example.com/critical", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ /* ... */ })
  });

  return NextResponse.json(await response.json());
}
```

**Buffer Configuration:**

Adjust the buffer based on your API's typical response time and network conditions:

```typescript
// Short API calls with fast network
const LATENCY_BUFFER = 15; // 15 seconds

// Standard configuration
const LATENCY_BUFFER = 30; // 30 seconds

// Slow APIs or unreliable network
const LATENCY_BUFFER = 90; // 90 seconds
```

This ensures that the token you send is guaranteed to be valid for at least the duration of the buffer, accounting for potential network delays.

> [!IMPORTANT]
> This strategy is **not** a solution for long-running operations that take longer than the token's total validity period (e.g., 10 minutes). In those cases, the token will still expire mid-operation. The correct approach for long-running tasks is to call `getAccessToken()` immediately before the operation that requires it, ensuring you have a fresh token. The buffer is only for mitigating latency-related failures in short-lived requests.

## The `returnTo` parameter

### Redirecting the user after authentication

The `returnTo` parameter can be appended to the login to specify where you would like to redirect the user after they have completed their authentication and have returned to your application.

For example: `/auth/login?returnTo=/dashboard` would redirect the user to the `/dashboard` route after they have authenticated.

> [!NOTE]  
> The `returnTo` value must be a path or a URL on your application's origin. Any other value is ignored and the user is redirected to `signInReturnToPath` (`/` by default).

> [!IMPORTANT]  
> `returnTo`, `scope`, and `audience` query parameters on `/auth/login` are stored inside the encrypted transaction cookie. Any single field longer than 2 KB is silently clamped back to its default value and a one-time warning is logged, to keep the transaction cookie under the browser and proxy header limits (~4 KB per cookie). Keep these values short. For `returnTo` specifically, the fallback is `signInReturnToPath` (the SDK-configured default post-login path).

### Redirecting the user after logging out

The `returnTo` parameter can be appended to the logout to specify where you would like to redirect the user after they have logged out.

For example: `/auth/logout?returnTo=https://example.com/some-page` would redirect the user to the `https://example.com/some-page` URL after they have logged out.

> [!NOTE]  
> The URL specified as `returnTo` parameters must be registered in your client's **Allowed Logout URLs**.

### Configuring logout strategy

By default, the SDK uses OpenID Connect's RP-Initiated Logout when available, falling back to Auth0's `/v2/logout` endpoint. You can control this behavior using the `logoutStrategy` configuration option:

```ts
export const auth0 = new Auth0Client({
  logoutStrategy: "auto" // default behavior
  // ... other config
});
```

Available strategies:

- **`"auto"`** (default): Uses OIDC logout when `end_session_endpoint` is available, falls back to `/v2/logout`
- **`"oidc"`**: Always uses OIDC RP-Initiated Logout. Returns an error if not supported by the authorization server
- **`"v2"`**: Always uses Auth0's `/v2/logout` endpoint, which supports wildcard URLs and legacy configurations

#### When to use `"v2"` strategy

The `"v2"` strategy is useful for applications that:

- Need wildcard URL support in logout redirects (e.g., `https://localhost:3000/*/about`)
- Support multiple languages or environments with dynamic URLs
- Were migrated from v3 and need to maintain existing logout URL patterns
- Have complex logout URL requirements that aren't compatible with OIDC logout

```ts
// Example: Using v2 logout for wildcard URL support
export const auth0 = new Auth0Client({
  logoutStrategy: "v2"
  // ... other config
});

// This allows logout URLs like:
// /auth/logout?returnTo=https://localhost:3000/en/dashboard
// /auth/logout?returnTo=https://localhost:3000/*/about
```

> [!NOTE]  
> When using `"v2"` strategy, make sure your logout URLs are registered in your Auth0 application's **Allowed Logout URLs** settings. The v2 endpoint supports wildcards in URLs.

### Federated logout

By default, the logout endpoint only logs the user out from Auth0's session. To also log the user out from their identity provider (such as Google, Facebook, or SAML IdP), you can use the `federated` parameter:

```html
<!-- Regular logout (Auth0 session only) -->
<a href="/auth/logout">Logout</a>

<!-- Federated logout (Auth0 + Identity Provider) -->
<a href="/auth/logout?federated">Logout from IdP</a>

<!-- Federated logout with custom returnTo -->
<a href="/auth/logout?federated&returnTo=https://example.com/goodbye"
  >Logout from IdP</a
>
```

The `federated` parameter works with all logout strategies (`auto`, `oidc`, and `v2`) and is passed through to the appropriate Auth0 logout endpoint:

- **OIDC logout**: `https://your-domain.auth0.com/oidc/logout?federated&...`
- **V2 logout**: `https://your-domain.auth0.com/v2/logout?federated&...`

### OIDC logout privacy configuration

The SDK provides control over whether to include the `id_token_hint` parameter in OIDC logout URLs through the `includeIdTokenHintInOIDCLogoutUrl` configuration option. This setting allows you to balance security and privacy based on your application's requirements.

#### Default behavior (recommended)

By default, the SDK includes `id_token_hint` in OIDC logout URLs for enhanced security:

```ts
export const auth0 = new Auth0Client({
  logoutStrategy: "auto", // or "oidc"
  includeIdTokenHintInOIDCLogoutUrl: true // default value
  // ... other config
});
```

#### Privacy-focused configuration

The default approach might include user information (PII) encoded in the ID token within logout URLs.
PII may appear in server logs, browser history, and referrer headers.
For applications where this is not acceptable, you can exclude `id_token_hint` from logout URLs:

```ts
export const auth0 = new Auth0Client({
  logoutStrategy: "auto", // or "oidc"
  includeIdTokenHintInOIDCLogoutUrl: false // exclude id_token_hint for privacy
  // ... other config
});
```

This will still send the `logout_hint` and `client_id` parameters.
This flag is only effective with the `oidc` or `auto` (uses `oidc` when possible) logout strategy.
This has no effect with v2 strategy (v2 doesn't use `id_token_hint`).

> [!WARNING]  
> When `includeIdTokenHintInOIDCLogoutUrl: false`, logout requests lose cryptographic verification. The [OpenID Connect specification](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#Security) warns that "logout requests without a valid `id_token_hint` value are a potential means of denial of service." Use this setting only when privacy requirements outweigh DoS protection concerns.

## Revoking tokens

`revokeRefreshToken()` revokes the refresh token stored in the current session at Auth0's `/oauth/revoke` endpoint ([RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009)). Auth0 will also invalidate all access tokens issued under the same authorization grant — any subsequent API calls using those tokens will fail. Client authentication (`clientSecret`, Private Key JWT, or mTLS) is applied automatically from your `Auth0Client` configuration.

> [!NOTE]
> Logging out revokes the session's refresh token automatically — `auth0.middleware` / the `/auth/logout` route revokes before clearing the session. `revokeRefreshToken()` is for explicit revocation outside the logout flow, for example revoking a user's access without redirecting them.

`revokeRefreshToken()` reads the refresh token from the current session and revokes it. The local session cookie is not cleared. Redirect the user to the `/auth/logout` route for a full logout that also clears the session.

**App Router (Server Actions, Route Handlers):**

```typescript
// app/api/revoke/route.ts
import { auth0 } from "@/lib/auth0";

export async function POST() {
  try {
    await auth0.revokeRefreshToken();
    return Response.json({ revoked: true });
  } catch (error) {
    console.error("Failed to revoke refresh token:", error);
    return Response.json({ error: "Failed to revoke" }, { status: 500 });
  }
}
```

**Pages Router:** pass the incoming request via `options.req`:

```typescript
// pages/api/revoke.ts
import type { NextApiRequest, NextApiResponse } from "next";
import { auth0 } from "@/lib/auth0";

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse
) {
  try {
    await auth0.revokeRefreshToken({ req });
    res.status(200).json({ revoked: true });
  } catch (error) {
    console.error("Failed to revoke refresh token:", error);
    res.status(500).json({ error: "Failed to revoke" });
  }
}
```

If there is no active session or the session has no refresh token, a `TokenRevocationError` is thrown.

## Programmatically starting interactive login

Additionally to the ability to initialize the interactive login process by redirecting the user to the built-in `auth/login` endpoint,
the `startInteractiveLogin` method can also be called programmatically.

```typescript
import { NextRequest } from "next/server";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export const GET = async (req: NextRequest) => {
  return auth0.startInteractiveLogin();
};
```

### Passing authorization parameters

There are 2 ways to customize the authorization parameters that will be passed to the `/authorize` endpoint when calling `startInteractiveLogin` programmatically. The first option is through static configuration when instantiating the client, like so:

```ts
export const auth0 = new Auth0Client({
  authorizationParameters: {
    scope: "openid profile email",
    audience: "urn:custom:api"
  }
});
```

The second option is by configuring `authorizationParams` when calling `startInteractiveLogin`:

```ts
import { NextRequest } from "next/server";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export const GET = async (req: NextRequest) => {
  // Call startInteractiveLogin with optional parameters
  return auth0.startInteractiveLogin({
    authorizationParameters: {
      scope: "openid profile email",
      audience: "urn:custom:api"
    }
  });
};
```

<a id="the-returnto-parameter-1"></a>

## `returnTo` with `startInteractiveLogin`

### Redirecting the user after authentication

When calling `startInteractiveLogin`, the `returnTo` parameter can be configured to specify where you would like to redirect the user to after they have completed their authentication and have returned to your application.

```ts
import { NextRequest } from "next/server";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export const GET = async (req: NextRequest) => {
  return auth0.startInteractiveLogin({
    returnTo: "/dashboard"
  });
};
```

> [!NOTE]  
> The `returnTo` value must be a path or a URL on your application's origin. Any other value is ignored and the user is redirected to `signInReturnToPath` (`/` by default).

## Poppy (Personal Agents)

Beta support for personal AI agents shopping and managing accounts on your site through the Poppy (Personal Agent Protocol): serving the discovery files, accepting an agent's browser login, and telling a person, an agent guest and a signed-in agent apart with `auth0.poppy.getContext()`.

➡️ **[Poppy (Personal Agents) examples](guides/poppy.md)**

## Silent authentication

Silent authentication checks for an existing Auth0 session without user interaction. Use `prompt: 'none'` as an authorization parameter.

**Custom route:**

```typescript
// app/api/auth/silent/route.ts
import { auth0 } from '@/lib/auth0';
import { NextRequest } from 'next/server';

export const GET = async (req: NextRequest) => {
  return auth0.startInteractiveLogin({
    authorizationParameters: { prompt: 'none' },
    returnTo: req.nextUrl.searchParams.get('returnTo') || '/'
  });
};
```

**Built-in route with query param:**

```html
<a href="/auth/login?prompt=none">Silent Auth</a>
```

**Error handling:**

Auth0 returns `login_required` when no active session exists. The error comes back to `/auth/callback`, not from `startInteractiveLogin()`, which only builds the redirect to Auth0. Handle it in the [`onCallback`](#oncallback) hook, where the error is an `AuthorizationError` whose `cause.code` is `login_required`:

```typescript
import { NextResponse } from "next/server";
import { Auth0Client } from "@auth0/nextjs-auth0/server";
import type { AuthorizationError } from "@auth0/nextjs-auth0/errors";

export const auth0 = new Auth0Client({
  async onCallback(error, ctx, session) {
    const appBaseUrl = ctx.appBaseUrl ?? process.env.APP_BASE_URL;

    if (
      error?.code === "authorization_error" &&
      (error as AuthorizationError).cause?.code === "login_required"
    ) {
      // No active Auth0 session: start an interactive login
      return NextResponse.redirect(new URL("/auth/login", appBaseUrl));
    }
    if (error) {
      return NextResponse.redirect(new URL("/error", appBaseUrl));
    }
    return NextResponse.redirect(new URL(ctx.returnTo || "/", appBaseUrl));
  }
});
```

## Accessing the idToken

`idToken` can be accessed from the session in the following way:

```js
const session = await auth0.getSession();
const idToken = session.tokenSet.idToken;
```

## ID Token claims and the user object

By default, the following properties claims from the ID token are added to the `user` object in the session automatically:

- `sub`
- `name`
- `nickname`
- `given_name`
- `family_name`
- `picture`
- `email`
- `email_verified`
- `org_id`
- `act`
- `urn:auth0:my_org_current_user_permissions` — effective `my_org:*` permissions for the authenticated user in their current organization. Present when Auth0's My Organization API is enabled. Useful for permission-based UI gating (see [Reading Organization Permissions](guides/proxy-handler.md#reading-organization-permissions)).

If you'd like to customize the `user` object to include additional custom claims from the ID token, you can use the `beforeSessionSaved` hook (see [beforeSessionSaved hook](#beforesessionsaved))

> [!NOTE]  
> It's best practice to limit what claims are stored on the `user` object in the session to avoid bloating the session cookie size and going over browser limits.

## `<Auth0Provider />`

### Passing an initial user from the server

You can wrap your components in an `<Auth0Provider />` and pass an initial user object to make it available to your components using the `useUser()` hook. For example:

```tsx
import { Auth0Provider } from "@auth0/nextjs-auth0";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export default async function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  const session = await auth0.getSession();

  return (
    <html lang="en">
      <body>
        <Auth0Provider user={session?.user}>{children}</Auth0Provider>
      </body>
    </html>
  );
}
```

The loaded user will then be used as a fallback in `useUser()` hook.

## Combining middleware

By default, the middleware does not protect any pages. It is used to mount the authentication routes and provide the necessary functionality for rolling sessions.

You can combine multiple middleware, like so:

> [!WARNING] > **Handling `x-middleware-next` Header**
> The `auth0.middleware` response (`authResponse`) might contain an `x-middleware-next` header. This header signals to Next.js that the request should be forwarded to the backend application, regardless of the status code of the response you construct.
>
> When combining middleware, **do not** copy the `x-middleware-next` header from `authResponse` to your final response if your custom middleware intends to block the request (e.g., by returning a `NextResponse.json` with a 401 status, or a `NextResponse.redirect`). Copying this header in such cases will cause Next.js to still execute the backend route handler despite your middleware attempting to block access. Only copy headers that are necessary, like `set-cookie`.

```ts
export async function middleware(request: NextRequest) {
  const authResponse = await auth0.middleware(request);

  // if path starts with /auth, let the auth middleware handle it
  if (request.nextUrl.pathname.startsWith("/auth")) {
    return authResponse;
  }

  // call any other middleware here
  const someOtherResponse = await someOtherMiddleware(request);
  const shouldProceed = someOtherResponse.headers.get("x-middleware-next");

  // add any headers from the auth middleware to the response
  for (const [key, value] of authResponse.headers) {
    // Only copy 'x-middleware-next' if the custom middleware response intends to proceed.
    if (key.toLowerCase() === "x-middleware-next" && !shouldProceed) {
      continue; // Skip copying this header if we are blocking/redirecting
    }
    someOtherResponse.headers.set(key, value);
  }

  return someOtherResponse;
}
```

For a complete example using `next-intl` middleware, please see the `examples/` directory of this repository.

## Stateless and stateful sessions

The SDK can keep the session in two ways.

### Stateless sessions (default)

The whole session is stored in an encrypted cookie (`__session__0` by default, with `__session__1` and so on when the session is large). There is nothing to set up and no database to run.

The limit is size. Every token in the session, and every custom claim you add, goes into the cookie, and a large cookie header can exceed your server's or proxy's header size limit (`431 Request Header Fields Too Large`).

### Stateful sessions

The cookie holds only an encrypted session ID. The session data is kept in your own database or cache, which you connect with the `sessionStore` option (see [Database sessions](#database-sessions) for the interface and an example).

**We recommend stateful sessions when:**

- you use Multi-Resource Refresh Tokens (MRRT), because every cached token for another API adds to the session size
- you add custom claims to the session (for example in `beforeSessionSaved`, or with `updateSession`) that can make the cookie large
- you use Back-Channel Logout, which needs a session store

## Session configuration

The session configuration can be managed by specifying a `session` object when configuring the Auth0 client, like so:

```ts
export const auth0 = new Auth0Client({
  session: {
    rolling: true,
    absoluteDuration: 60 * 60 * 24 * 30, // 30 days in seconds
    inactivityDuration: 60 * 60 * 24 * 7 // 7 days in seconds
  }
});
```

| Option             | Type      | Description                                                                                                                                                                                                                                   |
| ------------------ | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| rolling            | `boolean` | When enabled, the session will continue to be extended as long as it is used within the inactivity duration. Once the upper bound, set via the `absoluteDuration`, has been reached, the session will no longer be extended. Default: `true`. |
| absoluteDuration   | `number`  | The absolute duration after which the session will expire. The value must be specified in seconds. Default: `3 days`.                                                                                                                         |
| inactivityDuration | `number`  | The duration of inactivity after which the session will expire. The value must be specified in seconds. Default: `1 day`.                                                                                                                     |

### Understanding Rolling Sessions

Rolling sessions provide a seamless user experience by automatically extending session lifetime as users actively use your application. Here's how they work:

**How rolling sessions work:**

- Each request to your application extends the session by the `inactivityDuration`
- Sessions are only extended if used within the inactivity window
- Once the `absoluteDuration` is reached, sessions expire regardless of activity
- Session extension happens transparently without user intervention

**Middleware requirement:**
Rolling sessions **require** the authentication middleware to run on all requests. This is why the recommended middleware matcher is broad:

```ts
// ✅ CORRECT: Broad matcher enables rolling sessions
export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"]
};

// ❌ INCORRECT: Narrow matcher breaks rolling sessions
export const config = {
  matcher: ["/dashboard/:path*", "/profile/:path*"]
};
```

**Why broad middleware is necessary:**

- **Session extension**: Each page request extends the session lifetime
- **Consistent auth state**: Ensures authentication status is up-to-date across all pages
- **Security headers**: Applies no-cache headers to prevent caching of authenticated content

> [!WARNING]
> Disabling rolling sessions changes the user experience significantly. Users will be logged out after the absolute duration regardless of their activity level, requiring manual re-authentication.

### Selectively rolling sessions

By default every request that reaches the middleware extends the session. Use the `beforeSessionRolled` hook to skip rolling for requests that are not real user activity, such as health checks or polling, which also saves requests to your session store. The hook receives the incoming `NextRequest` and returns `true` to roll the session or `false` to skip it. It can be synchronous or asynchronous.

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  session: {
    rolling: true,
    beforeSessionRolled: (req) => !req.nextUrl.pathname.startsWith("/api/health")
  }
});
```

The hook is only consulted when `rolling` is enabled. If it throws or rejects, the SDK logs a warning and rolls the session as usual.

## Cookie Configuration

You can configure the session cookie attributes either through environment variables or directly in the SDK initialization.

**1. Using Environment Variables:**

Set the desired environment variables in your `.env.local` file or your deployment environment:

```
# .env.local
# ... other variables ...

# Cookie Options
AUTH0_COOKIE_DOMAIN='.example.com' # Set cookie for subdomains
AUTH0_COOKIE_PATH='/app'          # Limit cookie to /app path
AUTH0_COOKIE_TRANSIENT=true       # Make cookie transient (session-only)
AUTH0_COOKIE_SECURE=true          # Recommended for production; enforced when appBaseUrl is omitted
AUTH0_COOKIE_SAME_SITE='lax'
```

The SDK will automatically pick up these values. Note that `httpOnly` is always set to `true` for security reasons and cannot be configured.

**2. Using `Auth0ClientOptions`:**

Configure the options directly when initializing the client:

```typescript
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  session: {
    cookie: {
      domain: ".example.com",
      path: "/app",
      transient: true,
      // httpOnly is always true and cannot be configured
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax"
      // name: 'appSession', // Optional: custom cookie name, defaults to '__session'
    }
    // ... other session options like absoluteDuration ...
  }
  // ... other client options ...
});
```

**Session Cookie Options:**

- `domain` (String): Specifies the `Domain` attribute.
- `path` (String): Specifies the `Path` attribute. Defaults to `/`.
- `transient` (Boolean): If `true`, the `maxAge` attribute is omitted, making it a session cookie. Defaults to `false`.
- `secure` (Boolean): Specifies the `Secure` attribute. Defaults to `false` (or `true` if `AUTH0_COOKIE_SECURE=true` is set, or when `appBaseUrl` is omitted in production). Always `true` when every configured `appBaseUrl` uses `https:`.
- `sameSite` ('lax' | 'strict' | 'none'): Specifies the `SameSite` attribute. Defaults to `lax` (or the value of `AUTH0_COOKIE_SAME_SITE`).
- `name` (String): The name of the session cookie. Defaults to `__session`. A stateless session is written to the cookies `<name>__0`, `<name>__1`, ... for a large session, so `__session__0` by default (code that checks for the cookie by name must use that); a stateful session is one cookie named `<name>` that holds the session ID.

> [!INFO]
> Options provided directly in `Auth0ClientOptions` take precedence over environment variables. The `httpOnly` attribute is always `true` regardless of configuration.

> [!INFO]
> The `httpOnly` attribute for the session cookie is always set to `true` for security reasons and cannot be configured via options or environment variables.

## Database sessions

By default, the user's sessions are stored in encrypted cookies. You may choose to persist the sessions in your data store of choice.

To do this, you can provide a `SessionDataStore` implementation (the type is exported from `@auth0/nextjs-auth0/types`) as an option when configuring the Auth0 client, like so:

```ts
export const auth0 = new Auth0Client({
  sessionStore: {
    async get(id) {
      // query and return a session by its ID
    },
    async set(id, sessionData) {
      // upsert the session given its ID and sessionData
    },
    async delete(id) {
      // delete the session using its ID
    },

    async update(id, sessionData) {
      // Optional: update the session by its ID only if it already exists; return true if updated, false if not found.
      // Prevents a session deleted by logout from being re-created by a concurrent in-flight rolling write.
      //
      // MUST be a single atomic operation — do not use get() + set() here,
      // as that would recreate the TOCTOU race condition this method is designed to prevent.
      //
      // Example (PostgreSQL):
      //   const r = await db.query(
      //     "UPDATE sessions SET data=$2, expires_at=NOW()+interval'1 day' WHERE id=$1",
      //     [id, sessionData]
      //   );
      //   return r.rowCount > 0;
      //
      // Example (Redis — Lua script for atomicity):
      //   const lua = `if redis.call('exists',KEYS[1])==1 then
      //     redis.call('set',KEYS[1],ARGV[1],'EX',ARGV[2]) return 1
      //     else return 0 end`;
      //   return await redis.eval(lua, 1, id, JSON.stringify(sessionData), ttl) === 1;
    },

    async deleteByLogoutToken({ sid, sub }: { sid?: string; sub?: string }) {
      // optional method to be implemented when using Back-Channel Logout
    }
  }
});
```

## Session Expiry from the Upstream IdP

For enterprise connections, the upstream identity provider can cap how long a user's session lives. When the connection is configured to honor it, Auth0 includes a `session_expiry` claim in the ID token, and the SDK enforces this ceiling automatically. Once it is reached, `getSession()` returns `null` and `useUser()` reflects the logged-out state.

The error surfaced by `getAccessToken()` is the same on both call paths:

- **Browser client** (`getAccessToken()` from `@auth0/nextjs-auth0/client`): calls `/auth/access-token`, which finds no session once the ceiling is reached and answers `401`. Throws `AccessTokenError` with code `missing_session`.
- **Server / App Router** (`auth0.getAccessToken()`): reads the session first. Since the ceiling clears the session, it throws `AccessTokenError` with code `missing_session`, identical to a logged-out user.

To enable this, add a Post-Login Action on your Auth0 tenant that sets the `session_expiry` claim (see [Auth0 Actions documentation](https://auth0.com/docs/customize/actions)). The value must be a **Unix timestamp in seconds** — a common mistake is using `Date.now()` (milliseconds) instead of `Math.floor(Date.now() / 1000)`.

> [!NOTE]
> Once this feature is active, `getSession()` and `useUser()` can return `null` for a user who was previously logged in once the ceiling passes. If your app assumes a session always exists after login, add a null check and redirect back to login.
>
> The SDK enforces the ceiling 30 seconds early to absorb clock skew — a session is treated as expired slightly before the wall-clock ceiling, never after.
>
> The ceiling is stamped at login and survives access-token refreshes. Refreshing a token does not extend the upstream session; the original `session_expiry` value is preserved unchanged across all token grants.

On the **browser client path**, catch `missing_session` and redirect to re-authenticate:

```ts
import { getAccessToken } from "@auth0/nextjs-auth0/client";
import { AccessTokenErrorCode } from "@auth0/nextjs-auth0/errors";

try {
  const token = await getAccessToken();
  // use token...
} catch (err: any) {
  if (err?.code === AccessTokenErrorCode.MISSING_SESSION) {
    // No active session: logged out or IdP session ceiling reached
    window.location.href = "/auth/login";
  }
  throw err;
}
```

On the **server path**, handle `missing_session` (which covers both logged-out and ceiling-expired states):

```ts
import { auth0 } from "@/lib/auth0";
import { AccessTokenErrorCode } from "@auth0/nextjs-auth0/errors";

try {
  const { token } = await auth0.getAccessToken();
  // use token...
} catch (err: any) {
  if (err?.code === AccessTokenErrorCode.MISSING_SESSION) {
    // No active session — either logged out or ceiling reached
    redirect("/auth/login");
  }
  throw err;
}
```

## Back-Channel Logout

The SDK can be configured to listen to [Back-Channel Logout](https://auth0.com/docs/authenticate/login/logout/back-channel-logout) events. By default, a route will be mounted `/auth/backchannel-logout` which will verify the logout token and call the `deleteByLogoutToken` method of your session store implementation to allow you to remove the session.

To use Back-Channel Logout, you will need to provide a session store implementation as shown in the [Database sessions](#database-sessions) guide section with the `deleteByLogoutToken` implemented.

A `LogoutToken` object will be passed as the parameter to `deleteByLogoutToken` which will contain either a `sid` claim, a `sub` claim, or both.


## Hooks

The SDK exposes hooks to enable you to provide custom logic that would be run at certain lifecycle events.

### `beforeSessionSaved`

The `beforeSessionSaved` hook is run right before the session is persisted. It provides a mechanism to modify the session claims before persisting them.

The hook recieves a `SessionData` object, an ID token and, when an existing session is being updated, the previous session (see [Keeping claims from the previous session](#keeping-claims-from-the-previous-session)). The function must return a Promise that resolves to a `SessionData` object: `(session: SessionData, idToken: string | null, previousSession?: SessionData) => Promise<SessionData>`. For example:

```ts
import {
  Auth0Client,
  filterDefaultIdTokenClaims
} from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  async beforeSessionSaved(session, idToken) {
    return {
      ...session,
      user: {
        ...filterDefaultIdTokenClaims(session.user),
        foo: session.user.foo // keep the foo claim
      }
    };
  }
});
```

The `session.user` object passed to the `beforeSessionSaved` hook will contain every claim in the ID Token, including custom claims. You can use the `filterDefaultIdTokenClaims` utility to filter out the standard claims and only keep the custom claims you want to persist.

> [!INFO]  
> Incase you want to understand which claims are being considered the default Id Token Claims, you can refer to `DEFAULT_ID_TOKEN_CLAIMS`, which can be imported from the SDK from `@auth0/nextjs-auth0/server`:
>
> ```ts
> import { DEFAULT_ID_TOKEN_CLAIMS } from "@auth0/nextjs-auth0/server";
> ```

Alternatively, you can use the entire `session.user` object if you would like to include every claim in the ID Token by just returning the `session` like so:

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  async beforeSessionSaved(session, idToken) {
    return session;
  }
});
```

Do realize that this has an impact on the size of the cookie being issued, so it's best to limit the claims to only those that are necessary for your application.

Custom top-level session fields named `domain`, `idToken`, `refreshToken`, `tokenSets` or `sessionExpiresAt` are not saved, because the SDK uses those names for its own session fields. Use another name, or keep the data in `session.user`. The same applies to `updateSession()`.

#### Keeping claims from the previous session

When an existing session is updated (for example after `getAccessToken()` or the `/me/*` and `/my-org/*` proxies refresh the session for another audience, or after a popup flow or session transfer token request updates it), the hook receives a snapshot of the session as it was stored before the update as an optional third argument, `previousSession`. Its `tokenSet` is the old one; `session` carries the new tokens. It is `undefined` whenever a new session is created, such as on login.

Do not assume that `previousSession` means the ID token claims were replaced. On a refresh and on popup updates, the claims of the new ID token are merged into the existing user: a claim the new ID token carries gets the new value, and a claim it no longer carries stays in `session.user`. On a refresh, the claims that describe the login (`sid`, `auth_time`, `amr`, `acr`, `nonce`, `session_expiry` and `act`) keep the values of the login. A refresh that returns no ID token leaves `session.user` unchanged. Compare `session.user` with `previousSession.user` instead of relying on its presence.

A refresh only happens when the access token expires, so do not rely on it to remove a claim (for example an `is_admin` set by an Action). Revoking the user's refresh token makes the next refresh fail, but the session stays until it expires or the user logs out, and `getSession()` keeps returning the stored claims. To end the session when something changes at Auth0, use [Back-Channel Logout](#back-channel-logout), which needs a session store with `deleteByLogoutToken()`.

Use it to carry over claims that the new ID token does not include. (`urn:auth0:my_org_current_user_permissions` is already kept by the SDK, see [Reading Organization Permissions](guides/proxy-handler.md#reading-organization-permissions).)

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  async beforeSessionSaved(session, idToken, previousSession) {
    const claim = "https://example.com/plan";

    return {
      ...session,
      user: {
        ...session.user,
        // keep the previous value when the new ID token does not include it
        [claim]: session.user[claim] ?? previousSession?.user[claim]
      }
    };
  }
});
```

### `onCallback`

The `onCallback` hook is run once the user has been redirected back from Auth0 to your application with either an error or the authorization code which will be verified and exchanged.

The `onCallback` hook receives 3 parameters:

1. `error`: the error returned from Auth0 or when attempting to complete the transaction. This will be `null` if the transaction was completed successfully.
2. `context`: provides context on the transaction that initiated the transaction.
3. `session`: the `SessionData` that will be persisted once the transaction completes successfully. This will be `null` if there was an error.

The hook must return a Promise that resolves to a `NextResponse`.

For example, a custom `onCallback` hook may be specified like so:

```ts
export const auth0 = new Auth0Client({
  async onCallback(error, context, session) {
    const appBaseUrl = context.appBaseUrl ?? process.env.APP_BASE_URL;

    // redirect the user to a custom error page
    if (error) {
      return NextResponse.redirect(
        new URL(`/error?error=${error.message}`, appBaseUrl)
      );
    }

    // complete the redirect to the provided returnTo URL
    return NextResponse.redirect(
      new URL(context.returnTo || "/", appBaseUrl)
    );
  }
});
```

### `beforeSessionRolled`

The `beforeSessionRolled` hook is part of the `session` configuration. It decides, for each request, whether the session is rolled (extended). It receives the incoming `NextRequest` and returns `true` to roll the session or `false` to skip it. It is only consulted when rolling sessions are enabled.

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  session: {
    rolling: true,
    beforeSessionRolled: (req) => !req.nextUrl.pathname.startsWith("/api/health")
  }
});
```

For details, see [Selectively rolling sessions](#selectively-rolling-sessions).

## Customizing Auth Handlers

Authentication routes (`/auth/login`, `/auth/logout`, `/auth/callback`) are handled automatically by the middleware. You can intercept these routes in your middleware to run custom logic before the auth handlers execute.

This approach allows you to:

- Run custom code before authentication actions (logging, analytics, validation)
- Modify the response (set cookies, headers, etc.)
- Implement custom redirects or early returns when needed
- Add business logic around authentication flows
- Maintain compatibility with existing tracking and analytics systems

The middleware-based approach provides the same level of control as v3's custom handlers while working seamlessly with v4's automatic route handling.

### Run custom code before Auth Handlers

Following example shows how to run custom logic before the response of `logout` handler is returned:

```ts
export async function middleware(request) {
  // prepare NextResponse object from auth0 middleware
  const authRes = await auth0.middleware(request);

  // The following interceptUrls can be used:
  //    "/auth/login" : intercept login auth handler
  //    "/auth/logout" : intercept logout auth handler
  //    "/auth/callback" : intercept callback auth handler
  //    "/your/login/returnTo/url" : intercept redirect after login, this is the login returnTo url
  //    "/your/logout/returnTo/url" : intercept redirect after logout, this is the logout returnTo url

  const interceptUrl = "/auth/logout";

  // intercept auth handler
  if (request.nextUrl.pathname === interceptUrl) {
    // do custom stuff
    console.log("Pre-logout code");

    // Example: Set a cookie
    authRes.cookies.set("myCustomCookie", "cookieValue", { path: "/" });
    // Example: Set another cookie with options
    authRes.cookies.set({
      name: "anotherCookie",
      value: "anotherValue",
      httpOnly: true,
      path: "/"
    });

    // Example: Delete a cookie
    // authRes.cookies.delete('cookieNameToDelete');

    // you can also do an early return here with your own NextResponse object
    // return NextResponse.redirect(new URL('/custom-logout-page'));
  }

  // return the original auth0-handled NextResponse object
  return authRes;
}
```

### Run code after callback

Please refer to [onCallback](#oncallback) for details on how to run code after callback.

## Routes

The SDK mounts 6 routes:

1. `/auth/login`: the login route that the user will be redirected to to start a initiate an authentication transaction
2. `/auth/logout`: the logout route that must be added to your Auth0 application's Allowed Logout URLs
3. `/auth/callback`: the callback route that must be added to your Auth0 application's Allowed Callback URLs
4. `/auth/profile`: the route to check the user's session and return their attributes
5. `/auth/access-token`: the route to check the user's session and return an access token (which will be automatically refreshed if a refresh token is available)
6. `/auth/backchannel-logout`: the route that will receive a `logout_token` when a configured Back-Channel Logout initiator occurs

> [!NOTE]  
> The `/auth/access-token` response includes `token`, `expires_at` (seconds since epoch), `expires_in` (TTL seconds), optional `scope`, and optional `token_type`.

### Custom routes

The default paths can be set using the `routes` configuration option. For example, when instantiating the client:

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  routes: {
    login: "/login",
    logout: "/logout",
    callback: "/callback",
    backChannelLogout: "/backchannel-logout",
    profile: "/api/me",
    accessToken: "/api/auth/token"
  }
});
```

> [!NOTE]
> If you customize the login url you will need to set the environment variable `NEXT_PUBLIC_LOGIN_ROUTE` to this custom value for `withPageAuthRequired` to work correctly.

#### Configuring routes for client-side usage

When customizing the `profile` and `accessToken` routes, you need to ensure that client-side functions (`useUser`, `getAccessToken`) and the `Auth0Provider` use the correct routes. There are two approaches:

**Option 1: Using environment variables (recommended for most cases)**

Set the environment variables in your `.env.local` file:

```
# .env.local
# required environment variables...

NEXT_PUBLIC_PROFILE_ROUTE=/api/me
NEXT_PUBLIC_ACCESS_TOKEN_ROUTE=/api/auth/token
```

**Option 2: Passing routes programmatically (recommended for multi-tenant applications)**

For multi-tenant applications where routes may vary by tenant at runtime, you can pass the route directly to the client-side functions:

```tsx
import { useUser, getAccessToken, Auth0Provider } from "@auth0/nextjs-auth0/client";

// In your component
function MyComponent() {
  const { user } = useUser({ route: "/tenant-a/auth/profile" });

  const handleGetToken = async () => {
    const token = await getAccessToken({
      route: "/tenant-a/auth/access-token"
    });
  };

  return <div>{user?.name}</div>;
}

// In your layout
export default function RootLayout({ children }) {
  return (
    <Auth0Provider profileRoute="/tenant-a/auth/profile">
      {children}
    </Auth0Provider>
  );
}
```

> [!IMPORTANT]
> When using `useUser` with a custom route, ensure the `Auth0Provider` is configured with the same `profileRoute` to properly initialize the SWR cache.

> [!IMPORTANT]
> Updating the route paths will also require updating the **Allowed Callback URLs** and **Allowed Logout URLs** configured in the [Auth0 Dashboard](https://manage.auth0.com) for your client.

### Base Path

Your Next.js application may be configured to use a base path (e.g.: `/dashboard`) — this is usually done by setting the `basePath` option in the `next.config.js` file. To configure the SDK to use the base path, you will also need to set the `NEXT_PUBLIC_BASE_PATH` environment variable which will be used when mounting the authentication routes.

For example, if the `NEXT_PUBLIC_BASE_PATH` environment variable is set to `/dashboard`, the SDK will mount the authentication routes on `/dashboard/auth/login`, `/dashboard/auth/callback`, `/dashboard/auth/profile`, etc.

> [!NOTE]
> We do not recommend using the `NEXT_PUBLIC_BASE_PATH` environment variable in conjunction with a `APP_BASE_URL` that contains a path component. If your application is configured to use a base path, you should set the `APP_BASE_URL` to the root URL of your application (e.g.: `https://example.com`) and use the `NEXT_PUBLIC_BASE_PATH` environment variable to specify the base path (e.g.: `/dashboard`).

## Dynamic Application Base URLs

The SDK determines the application base URL in one of three ways, listed here from most to least specific:

1. **Static URL** — a single string, used as-is.
2. **Allow-list** — an array of allowed origins; the SDK matches the incoming request against the list.
3. **Unconstrained inference** — `APP_BASE_URL` omitted entirely; the base URL is inferred from the request host with no SDK-level origin check.

### Allow-list (recommended for multiple origins per environment)

Some platforms assign more than one URL to the same deployment. For example, a Vercel app is reachable via both its custom domain and the platform-assigned `*.vercel.app` URL. Similarly, an application behind a load balancer may be reachable by IP address and by hostname.

In these cases, set `APP_BASE_URL` to a comma-separated list of all valid origins for that environment. The SDK matches the incoming request origin against the list and rejects any host not in it.

```env
# .env.local
AUTH0_DOMAIN=
AUTH0_CLIENT_ID=
AUTH0_CLIENT_SECRET=
AUTH0_SECRET=
APP_BASE_URL=https://app.example.com,https://myapp.vercel.app
```

Or in code:

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  // Custom domain and platform-assigned URL for the same deployment
  appBaseUrl: ["https://app.example.com", "https://myapp.vercel.app"]
});
```

Each environment (development, staging, production) should have its own `APP_BASE_URL` configuration containing only the origins valid for that environment.

### Static base URL

Use a single string when your application always runs on one origin:

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  appBaseUrl: "https://app.example.com"
});
```

### Unconstrained host inference

Omitting `APP_BASE_URL` entirely causes the SDK to infer the base URL from the incoming request host with no SDK-level origin check.

```env
# .env.local
AUTH0_DOMAIN=
AUTH0_CLIENT_ID=
AUTH0_CLIENT_SECRET=
AUTH0_SECRET=
# APP_BASE_URL omitted — base URL inferred from the request host
```

Auth0 itself still enforces origin validation through the **Allowed Callback URLs** configured on your application in the Auth0 dashboard. When the SDK constructs the authorization request, the callback URL it sends is derived from the inferred host. Auth0 will reject any authorize request whose `redirect_uri` is not on the Allowed Callback URLs list, so every origin your application can be reached from must be registered there.

Prefer the allow-list approach unless the full set of valid origins cannot be known in advance.

> [!NOTE]
> When `APP_BASE_URL` is omitted in production, the SDK enforces secure cookies: if you explicitly set `AUTH0_COOKIE_SECURE=false`, `session.cookie.secure=false`, `transactionCookie.secure=false` or `anonymousSession.cookie.secure=false`, the SDK throws `InvalidConfigurationError`. With an allow-list in which every URL uses `https:`, the cookies are always marked secure.

## Transaction Cookie Configuration

### Customizing Transaction Cookie Expiration

You can configure transaction cookies expiration by providing a `maxAge` property for `transactionCookie`.

```ts
export const auth0 = new Auth0Client({
  transactionCookie: {
    maxAge: 1800, // 30 minutes (in seconds)
    // ... other options
  },
});
```

Transaction cookies are used to maintain state during authentication flows. The SDK provides several configuration options to manage transaction cookie behavior and prevent cookie accumulation issues.

### Transaction Management Modes

**Parallel Transactions (Default)**

```ts
const authClient = new Auth0Client({
  enableParallelTransactions: true // Default: allows multiple concurrent logins
  // ... other options
});
```

**Single Transaction Mode**

```ts
const authClient = new Auth0Client({
  enableParallelTransactions: false // Only one active transaction at a time
  // ... other options
});
```

**Use Parallel Transactions (Default) When:**

- Users might open multiple tabs and attempt to log in simultaneously
- You want maximum compatibility with typical user behavior
- Your application supports multiple concurrent authentication flows

**Use Single Transaction Mode When:**

- You want the simplest possible transaction management
- Users typically don't need multiple concurrent login flows

> [!NOTE]
> In single transaction mode, starting a new login while one is already in progress overwrites the existing `__txn_` cookie rather than rejecting the new attempt. If a user has two tabs open and starts a login in both, only the most recently started login can complete; the other tab's callback will fail because its transaction state was overwritten. This is expected in single transaction mode — use the default parallel mode if concurrent logins across tabs need to succeed.

### Transaction Cookie Options

| Option                                    | Type                          | Description                                                                                                                                                                                                                                         |
| ----------------------------------------- | ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `transactionCookie.maxAge`                | `number`                      | Expiration time for transaction cookies in seconds. Defaults to `3600` (1 hour). After this time, abandoned cookies expire automatically.                                                                                                           |
| `transactionCookie.prefix`                | `string`                      | Prefix for transaction cookie names. Defaults to `__txn_`. In parallel mode, cookies are named `__txn_{state}`; in single mode, just `__txn_`.                                                                                                     |
| `transactionCookie.sameSite`              | `"strict" \| "lax" \| "none"` | Controls when the cookie is sent with cross-site requests. Defaults to `"lax"`.                                                                                                                                                                     |
| `transactionCookie.secure`                | `boolean`                     | When `true`, the cookie is only sent over HTTPS. Derived from `appBaseUrl` when available; enforced in production when `appBaseUrl` is omitted.                                                                                                     |
| `transactionCookie.path`                  | `string`                      | URL path for which the cookie is valid. Defaults to `"/"`.                                                                                                                                                                                          |

### Preventing "431 Request Header Fields Too Large" Errors

If your app shows `431 Request Header Fields Too Large` errors, `__txn_*` cookies have grown beyond your server's header size limit.

**This is fixed in the current SDK version.** The SDK now:

1. Returns `204 No Content` on Next.js prefetch requests to `/auth/login` (detected via prefetch headers such as `next-router-prefetch`, `purpose`, `sec-purpose`, and `x-middleware-prefetch`), so no `__txn_*` cookie is written for a flow that will never complete.
2. Automatically evicts accumulated `__txn_*` cookies once their combined size reaches a fixed internal limit (3500 bytes, roughly six concurrent in-flight logins) — oldest-first (FIFO) by creation timestamp — before writing the new cookie. Only transaction cookies are measured and evicted; the session and other cookies are never touched. This limit is not configurable.

#### Recommended practices to avoid transaction cookie accumulation

Even with the automatic protections above, follow these two practices so login flows are only started by real user navigation:

**1. Avoid `<Link href="/auth/login" prefetch={true}>`.**

A default `<Link href="/auth/login">` (AUTO prefetch) is safe — the SDK detects the prefetch header and returns `204 No Content` without writing a transaction cookie. However, `<Link prefetch={true}>` triggers a FULL prefetch which sends no detectable prefetch header, so the SDK cannot distinguish it from a real navigation and will start a login flow. Use a plain `<a>` tag or `<Link prefetch={false}>` if you need to be explicit:

```tsx
// ✅ Safe — default Link, AUTO prefetch is caught by the 204 guard
<Link href="/auth/login">Sign In</Link>

// ✅ Safe — plain anchor never prefetches
<a href="/auth/login">Sign In</a>

// ✅ Safe — prefetch explicitly disabled
<Link href="/auth/login" prefetch={false}>
  Sign In
</Link>

// ❌ Avoid — FULL prefetch is indistinguishable from a real navigation server-side
<Link href="/auth/login" prefetch={true}>
  Sign In
</Link>
```

**2. Prefer `withPageAuthRequired` over middleware redirects to protect pages.**

`withPageAuthRequired` redirects to the login route from inside the React Server Component render. When a prefetch follows that redirect to `/auth/login`, the SDK returns `204 No Content` — so `handleLogin` is never called and no `__txn_*` cookie is written. A middleware redirect to `/auth/login` behaves the same way: prefetches that follow it are also caught by the `204` guard. The preference for `withPageAuthRequired` is about keeping auth logic co-located with the page, not a difference in prefetch behaviour.

```tsx
// ✅ Preferred — auth logic co-located with the page; prefetches caught by the 204 guard
export default auth0.withPageAuthRequired(async function Page() {
  return <div>Protected content</div>;
}, { returnTo: "/protected" });
```

```ts
// ✅ Also safe — prefetches following this redirect are caught by the 204 guard
export async function middleware(request: NextRequest) {
  const session = await auth0.getSession(request);
  if (!session) {
    return NextResponse.redirect(new URL("/auth/login", request.nextUrl.origin));
  }
  return NextResponse.next();
}
```

If you are running an older SDK version without the automatic protections above, adding `prefetch={false}` to `<Link>` components pointing to your login route is the key fallback.

If accumulation persists after upgrading, shorten the transaction cookie lifetime so abandoned logins expire sooner:

```ts
export const auth0 = new Auth0Client({
  transactionCookie: {
    maxAge: 600, // shorten TTL to 10 minutes (default 3600)
  },
});
```

## Getting access tokens for connections

Examples for getting access tokens for connections (on the server with the App Router and Pages Router, and in middleware) now live in a dedicated guide:

➡️ **[Getting access tokens for connections examples](guides/access-tokens-for-connections.md)**

<a id="on-the-server-app-router-5"></a><a id="on-the-server-pages-router-3"></a><a id="middleware-3"></a>


## Custom Token Exchange

Custom Token Exchange examples (when to use it, basic usage, organization, actor tokens for delegation, error handling, token type requirements, limitations and DPoP support) now live in a dedicated guide:

➡️ **[Custom Token Exchange examples](guides/custom-token-exchange.md)**

<a id="when-to-use"></a><a id="basic-usage"></a><a id="with-organization"></a><a id="with-actor-token-delegation"></a><a id="error-handling-3"></a><a id="token-type-requirements"></a><a id="limitations"></a><a id="dpop-support"></a>


## Session Transfer Token

Session Transfer Token examples (basic usage, actor override, organization, error handling, reading the `act` claim on the established session, and limitations) now live in a dedicated guide:

➡️ **[Session Transfer Token examples](guides/session-transfer-token.md)**

<a id="basic-usage-1"></a><a id="actor-override"></a><a id="with-organization-1"></a><a id="error-handling-4"></a><a id="reading-the-act-claim-on-the-established-session"></a><a id="limitations-1"></a>


## Multi-Factor Authentication (MFA)

MFA examples — step-up authentication, the MFA management API (enrollment, challenge, and verification), and reactive MFA step-up via a browser popup — now live in a dedicated guide:

➡️ **[Multi-Factor Authentication examples](guides/mfa.md)**

## Passwordless Authentication

Passwordless examples (Universal Login and the headless email and SMS one-time password and magic link API) now live in a dedicated guide:

➡️ **[Passwordless examples](guides/passwordless.md)**

<a id="universal-login-recommended"></a><a id="auth0-setup"></a><a id="route-handler-setup"></a><a id="client-side-usage"></a><a id="server-side-headless-usage"></a><a id="error-handling"></a><a id="route-configuration"></a><a id="error-types"></a>


## Passwordless OTP on Database Connections

Passwordless OTP login on database connections (setup, routes, client and server usage, route configuration and error types) now lives in a dedicated guide:

➡️ **[Passwordless OTP on Database Connections examples](guides/passwordless-db-otp.md)**

<a id="how-it-differs-from-passwordless-authentication"></a><a id="auth0-setup-1"></a><a id="1-enable-the-passwordless-otp-feature"></a><a id="2-enable-otp-on-your-database-connection"></a><a id="3-application-setup"></a><a id="route-handler-setup-1"></a><a id="client-side-usage-1"></a><a id="server-side-headless-usage-1"></a><a id="route-configuration-1"></a><a id="error-types-1"></a>


## Passkey Authentication

Passkey examples, covering Universal Login, the headless passkey API (signup, login, and identifier verification), and passkey enrollment for signed-in users, now live in a dedicated guide:

➡️ **[Passkey Authentication examples](guides/passkeys.md)**

## DPoP (Demonstrating Proof-of-Possession)

DPoP examples (key setup, DPoP-protected requests with the Fetcher, configuration, error handling, advanced usage, token audience validation, security practices and troubleshooting) now live in a dedicated guide:

➡️ **[DPoP examples](guides/dpop.md)**

<a id="what-is-dpop"></a><a id="basic-dpop-setup"></a><a id="1-enable-dpop-with-generated-keys"></a><a id="2-enable-dpop-with-environment-variables"></a><a id="3-generate-dpop-keys-using-the-sdk"></a><a id="making-dpop-protected-requests"></a><a id="dpop-inheritance-behavior"></a><a id="using-the-fetcher-recommended"></a><a id="dpop-configuration-options"></a><a id="clock-tolerance-and-skew"></a><a id="environment-variable-configuration"></a><a id="error-handling-1"></a><a id="handling-dpop-errors"></a><a id="automatic-nonce-error-retry"></a><a id="advanced-usage"></a><a id="custom-access-token-factory"></a><a id="custom-access-token-scopes-with-dpop"></a><a id="conditional-dpop-usage"></a><a id="custom-fetch-with-dpop"></a><a id="token-audience-validation-with-multiple-apis"></a><a id="how-this-can-happen"></a><a id="mitigation-strategies"></a><a id="example-proper-token-routing"></a><a id="security-best-practices"></a><a id="troubleshooting"></a><a id="common-issues"></a><a id="debug-logging"></a>


## mTLS (Mutual TLS Client Authentication)

mTLS examples (prerequisites, generating and configuring the client certificate, SDK setup, how it works, testing and important notes) now live in a dedicated guide:

➡️ **[mTLS examples](guides/mtls.md)**

<a id="what-is-mtls"></a><a id="prerequisites"></a><a id="basic-mtls-setup"></a><a id="1-generate-client-certificate"></a><a id="2-configure-auth0"></a><a id="3-configure-the-sdk"></a><a id="how-it-works"></a><a id="example-application"></a><a id="testing"></a><a id="important-notes"></a>


## Connected Accounts

Connected Accounts examples (the `onCallback` hook and the `connectAccount`, `getConnectedAccounts` and `disconnectAccount` methods) now live in a dedicated guide:

➡️ **[Connected Accounts examples](guides/connected-accounts.md)**

<a id="oncallback-hook"></a><a id="connectaccount-method"></a><a id="connecting-a-specific-account-with-login_hint"></a><a id="middleware-and-dynamic-base-urls"></a><a id="getconnectedaccounts-method"></a><a id="on-the-server-app-router-3"></a><a id="on-the-server-pages-router-and-middleware"></a><a id="disconnectaccount-method"></a><a id="on-the-server-app-router-4"></a><a id="on-the-server-pages-router-and-middleware-1"></a>


## Using Client-Initiated Backchannel Authentication

Using Client-Initiated Backchannel Authentication can be done by calling `getTokenByBackchannelAuth()`:

```ts
import { auth0 } from "@/lib/auth0";

const tokenResponse = await auth0.getTokenByBackchannelAuth({
  bindingMessage: "",
  loginHint: {
    sub: "auth0|123456789"
  }
});
```

- `bindingMessage`: A human-readable message to be displayed at the consumption device and authentication device. This allows the user to ensure the transaction initiated by the consumption device is the same that triggers the action on the authentication device.
- `loginHint.sub`: The `sub` claim of the user that is trying to login using Client-Initiated Backchannel Authentication, and to which a push notification to authorize the login will be sent.

> [!IMPORTANT]  
> Using Client-Initiated Backchannel Authentication requires the feature to be enabled in the Auth0 dashboard.
> Read [the Auth0 docs](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow) to learn more about Client-Initiated Backchannel Authentication.

## Proxy Handler for My Account and My Organization APIs

Proxy handler examples for the My Account and My Organization APIs (overview, how it works, the My Account and My Organization proxies, organization permissions, HTTP methods, CORS and error handling) now live in a dedicated guide:

➡️ **[Proxy Handler for My Account and My Organization APIs examples](guides/proxy-handler.md)**

<a id="overview"></a><a id="how-it-works-1"></a><a id="my-account-api-proxy"></a><a id="my-organization-api-proxy"></a><a id="configuration"></a><a id="client-side-usage-2"></a><a id="reading-organization-permissions"></a><a id="server-component"></a><a id="client-component"></a><a id="http-methods"></a><a id="cors-handling"></a><a id="error-handling-2"></a><a id="token-management"></a><a id="security-considerations"></a><a id="debugging"></a>


## Multiple Custom Domains (MCD)

Multiple Custom Domains examples (static and resolver modes, use cases, the discovery cache, dynamic `appBaseUrl`, session domain isolation, error handling and debugging) now live in a dedicated guide:

➡️ **[Multiple Custom Domains examples](guides/multiple-custom-domains.md)**

<a id="static-mode-default"></a><a id="resolver-mode"></a><a id="basic-setup"></a><a id="domainresolver-signature"></a><a id="use-cases"></a><a id="b2c-multi-brand"></a><a id="b2b-saas-with-database-lookup"></a><a id="url-based-routing"></a><a id="discovery-cache-configuration"></a><a id="mcd-with-dynamic-appbaseurl"></a><a id="session-domain-isolation"></a><a id="error-handling-5"></a><a id="security-considerations-1"></a><a id="known-limitations"></a><a id="security-considerations-2"></a><a id="domainresolver-patterns"></a><a id="x-forwarded-headers-trust-model"></a><a id="resolver-input-validation"></a><a id="domain-validation"></a><a id="issuer-validation"></a><a id="backward-compatibility"></a><a id="debugging-mcd-issues"></a>


## Enterprise Connect (B2B Integration)

Enterprise Connect examples (how it works, initializing the SDK, the login form, protected pages, logout and unavailable methods) now live in a dedicated guide:

➡️ **[Enterprise Connect examples](guides/enterprise-connect.md)**

<a id="how-it-works-2"></a><a id="initialize-the-sdk"></a><a id="login-form"></a><a id="protected-pages"></a><a id="logout"></a><a id="unavailable-methods"></a>

## Testing helpers

### `generateSessionCookie`

The `generateSessionCookie` helper can be used to generate a session cookie value for use during tests:

```ts
import { generateSessionCookie } from "@auth0/nextjs-auth0/testing";

const sessionCookieValue = await generateSessionCookie(
  {
    user: {
      sub: "user_123"
    },
    tokenSet: {
      accessToken: "at_123",
      refreshToken: "rt_123",
      expiresAt: 123456789
    }
  },
  {
    secret: process.env.AUTH0_SECRET!
  }
);
```

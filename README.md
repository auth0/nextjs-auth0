![Auth0 Next.js SDK Banner](https://cdn.auth0.com/website/sdks/banners/nextjs-auth0-banner.png)

The Auth0 Next.js SDK is a library for implementing user authentication in Next.js applications.

[![Auth0 Next.js SDK Release](https://img.shields.io/npm/v/@auth0/nextjs-auth0)](https://www.npmjs.com/package/@auth0/nextjs-auth0)
[![Ask DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-blue)](https://deepwiki.com/auth0/nextjs-auth0)
![Auth0 Next.js SDK Downloads](https://img.shields.io/npm/dw/@auth0/nextjs-auth0)
[![Auth0 Next.js SDK License](https://img.shields.io/:license-mit-blue.svg?style=flat)](https://opensource.org/licenses/MIT)

📚 [Documentation](#documentation) - 🚀 [Getting Started](#getting-started) - ⚙️ [Configuration](#customizing-the-client) - 🛣️ [Routes](#routes) - 🧩 [Guides](#guides) - ✨ [Features](#features) - 💬 [Feedback](#feedback)

## Documentation

- [QuickStart](https://auth0.com/docs/quickstart/webapp/nextjs) - our guide for adding Auth0 to your Next.js app.
- [Examples](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md) - lots of examples for your different use cases.
- [API Reference](https://auth0.github.io/nextjs-auth0/) - the reference for every class, function and type in the SDK.
- [Auth0 Docs](https://auth0.com/docs) - explore the Auth0 docs and learn more about Auth0.
- [Security](https://github.com/auth0/nextjs-auth0/blob/main/SECURITY.md) - Some important security notices that you should check.
- [Changelog](https://github.com/auth0/nextjs-auth0/blob/main/CHANGELOG.md) - what changed in each release.
- [Pull request template](https://github.com/auth0/nextjs-auth0/blob/main/.github/PULL_REQUEST_TEMPLATE.Md) - the checklist and sections to fill in when you open a pull request.

## Getting Started

### 1. Install the SDK

```shell
npm i @auth0/nextjs-auth0
```

This library requires Node.js 20 LTS and newer LTS versions.

The supported Next.js and React versions are listed under `peerDependencies` in the package's `package.json`.

### 2. Add the environment variables

Add the following environment variables to your `.env.local` file:

```env
AUTH0_DOMAIN=
AUTH0_CLIENT_ID=
AUTH0_CLIENT_SECRET=
AUTH0_SECRET=
APP_BASE_URL= # optional for dynamic preview environments
```

<a id="configuration-validation"></a>The `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, and `AUTH0_CLIENT_SECRET` can be obtained from the [Auth0 Dashboard](https://manage.auth0.com) once you've created an application. **This application must be a `Regular Web Application`**. Instead of a client secret you can use a client assertion signing key (`AUTH0_CLIENT_ASSERTION_SIGNING_KEY`). If a required option is missing, the SDK logs an error that names it.

The `AUTH0_SECRET` is the key used to encrypt the session and transaction cookies. You can generate a secret using `openssl`:

```shell
openssl rand -hex 32
```

<a id="dynamic-base-urls-preview-deployments"></a>The `APP_BASE_URL` is the URL that your application is running on. When developing locally, this is most commonly `http://localhost:3000`.
If you omit it, the SDK will infer the base URL from the incoming request host at runtime. For preview deployments, or when one deployment has several URLs, you can also list several origins separated by commas. See [Dynamic Application Base URLs](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#dynamic-application-base-urls).

> [!IMPORTANT]  
> You will need to register the following URLs in your Auth0 Application via the [Auth0 Dashboard](https://manage.auth0.com):
>
> - Add `http://localhost:3000/auth/callback` to the list of **Allowed Callback URLs**
> - Add `http://localhost:3000` to the list of **Allowed Logout URLs**
>
> When using dynamic hosts (preview environments), ensure the resulting callback and logout URLs are registered in your Auth0 application.

### 3. Create the Auth0 SDK client

Create an instance of the Auth0 client. This instance will be imported and used in anywhere you need access to the authentication methods on the server.

Add the following contents to a file named `lib/auth0.ts`:

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client();
```

> [!NOTE]
> The Auth0Client automatically uses safe defaults to manage authentication cookies. For advanced use cases, you can customize transaction cookie behavior by providing your own configuration. See [Transaction Cookie Configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#transaction-cookie-configuration) for details.

### 4. Add the authentication middleware

Authentication requests in Next.js are intercepted at the network boundary using a middleware or proxy file.  
Follow the setup below depending on your Next.js version.

> [!IMPORTANT]
> This broad middleware matcher is essential for rolling sessions and security features. For scenarios when rolling sessions are disabled, see [Session Configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#session-configuration) for alternative approaches.

> [!NOTE]
> The setup is the same for the App Router and the Pages Router. Pages Router examples are in [EXAMPLES.md](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md), under "On the server (Pages Router)" in each section.

#### 🟨 On Next.js 16

Next.js 16 introduces a new convention called proxy.ts, replacing middleware.ts.
This change better represents the network interception boundary and unifies request handling
for both the Edge and Node runtimes.

Create a proxy.ts file in the root of your project (Or rename your existing middleware.ts to proxy.ts):

```ts
import { auth0 } from "./lib/auth0";

export async function proxy(request: Request) { // Note that proxy uses the standard Request type
  return await auth0.middleware(request);
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)"
  ]
};
```

> [!NOTE]
> `proxy.ts` is the recommended file on Next.js 16. `middleware.ts` still works there, but it is deprecated. See [Next.js 16 Compatibility](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#nextjs-16-compatibility) for details.

#### 🟦 On Next.js 15

Create a `middleware.ts` file in the root of your project:

```ts
import type { NextRequest } from "next/server";

import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export async function middleware(request: NextRequest) {
  return await auth0.middleware(request);
}

export const config = {
  matcher: [
    /*
     * Match all request paths except for:
     * - _next/static (static files)
     * - _next/image (image optimization files)
     * - favicon.ico, sitemap.xml, robots.txt (metadata files)
     */
    "/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)"
  ]
};
```

> [!NOTE]  
> If you're using a `src/` directory, the `middleware.ts` file must be created inside the `src/` directory.

### 5. Choose how sessions are stored

By default sessions are **stateless**: the whole session is kept in an encrypted cookie, and there is nothing to set up. See [Stateless sessions](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#stateless-sessions-default).

We recommend **stateful** sessions if you use Multi-Resource Refresh Tokens (MRRT), or if you add custom claims to the session that can make the cookie large. With stateful sessions the cookie holds only a session ID, and the session data lives in your own database or cache. See [Stateful sessions](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#stateful-sessions).

### 6. Log in

You can now begin to authenticate your users by redirecting them to your application's `/auth/login` route:

```tsx
import { auth0 } from "./lib/auth0"; // Adjust path if your auth0 client is elsewhere

export default async function Home() {
  const session = await auth0.getSession();

  if (!session) {
    return (
      <main>
        <a href="/auth/login?screen_hint=signup">Sign up</a>
        <a href="/auth/login">Log in</a>
      </main>
    );
  }

  return (
    <main>
      <h1>Welcome, {session.user.name}!</h1>
    </main>
  );
}
```

> [!IMPORTANT]  
> A default `<Link href="/auth/login">` is safe — the SDK detects the AUTO prefetch header and returns `204 No Content` without writing a transaction cookie. Avoid `<Link href="/auth/login" prefetch={true}>` (FULL prefetch): it sends no detectable prefetch header, so the SDK cannot distinguish it from a real navigation and will start a login flow. Use a plain `<a>` tag or `<Link prefetch={false}>` if you need to be safe across all prefetch modes. See [Preventing "431 Request Header Fields Too Large" Errors](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#preventing-431-request-header-fields-too-large-errors) for details.

## Customizing the client

You can customize the client by using the options below:

| Option                      | Type                      | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| allowInsecureRequests       | `boolean`                 | Allow insecure requests to be made to the authorization server. This can be useful when testing with a mock OIDC provider that does not support TLS, locally. This option can only be used when `NODE_ENV` is not set to `production`.                                                                                                                                                                                                                                                                                                                                              |
| anonymousSession | `AnonymousSessionConfig` | Configuration for anonymous sessions (Early Access): a pre-login identity backed by an access token, with optional metadata. Disabled by default; when disabled, the routes are not mounted. See [Anonymous Sessions](https://github.com/auth0/nextjs-auth0/blob/main/guides/anonymous-sessions.md) for details. |
| appBaseUrl                  | `string`                  | The URL of your application (e.g.: `http://localhost:3000`). If it's not specified, it will be loaded from the `APP_BASE_URL` environment variable or inferred from the request host at runtime. |
| authorizationParameters     | `AuthorizationParameters` | The authorization parameters to pass to the `/authorize` endpoint. See [Passing authorization parameters](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#passing-authorization-parameters) for more details.                                                                                                                                                                                                                                                                                                                                                           |
| beforeSessionSaved          | `BeforeSessionSavedHook`  | A method to manipulate the session before persisting it. See [beforeSessionSaved](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#beforesessionsaved) for additional details.                                                                                                                                                                                                                                                                                                                                                                                           |
| clientAssertionSigningAlg   | `string`                  | The algorithm used to sign the client assertion JWT. This can also be provided via the `AUTH0_CLIENT_ASSERTION_SIGNING_ALG` environment variable.                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| clientAssertionSigningKey   | `string` or `CryptoKey`   | Private key for use with `private_key_jwt` clients. This can also be specified via the `AUTH0_CLIENT_ASSERTION_SIGNING_KEY` environment variable.                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| clientId                    | `string`                  | The Auth0 client ID. If it's not specified, it will be loaded from the `AUTH0_CLIENT_ID` environment variable.                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| clientSecret                | `string`                  | The Auth0 client secret. If it's not specified, it will be loaded from the `AUTH0_CLIENT_SECRET` environment variable.                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| cspNonce                    | `string`                 | CSP nonce for inline scripts in popup callback HTML responses. When provided, `<script>` tags in the MFA popup callback include a `nonce="..."` attribute for strict Content Security Policy compliance. Only required when using `mfa.challengeWithPopup()` with a CSP that blocks inline scripts. |
| customFetch | `typeof fetch` | A custom `fetch` implementation used for all outbound requests to Auth0. Required when `useMtls` is `true`. It can also be used to proxy requests, add headers, or inject test doubles. |
| discoveryCache              | `DiscoveryCacheOptions`   | Configure the OIDC discovery metadata cache for [Multiple Custom Domains](https://github.com/auth0/nextjs-auth0/blob/main/guides/multiple-custom-domains.md#discovery-cache-configuration). Controls TTL and maximum cached issuers. |
| domain                      | `string \| DomainResolver`  | The Auth0 domain for the tenant (e.g.: `example.us.auth0.com`). Accepts a static string or a `DomainResolver` function for [Multiple Custom Domains](https://github.com/auth0/nextjs-auth0/blob/main/guides/multiple-custom-domains.md). Falls back to `AUTH0_DOMAIN` environment variable.                                                                                                                                                                                                                                                                                            |
| dpopKeyPair                 | `DpopKeyPair`            | ES256 key pair for DPoP proof generation. If not provided, the SDK will attempt to load keys from `AUTH0_DPOP_PUBLIC_KEY` and `AUTH0_DPOP_PRIVATE_KEY` environment variables. Keys must be in PEM format.                                                                                                                                                                                                                                                                                                                                                                           |
| dpopOptions                 | `DpopOptions`            | Configure DPoP timing validation. Supports `clockSkew` (adjust assumed current time) and `clockTolerance` (validation tolerance). Can also be configured via `AUTH0_DPOP_CLOCK_SKEW` and `AUTH0_DPOP_CLOCK_TOLERANCE` environment variables. See [DPoP Clock Validation](https://github.com/auth0/nextjs-auth0/blob/main/guides/dpop.md#clock-tolerance-and-skew) for details.           |
| enableAccessTokenEndpoint | `boolean` | Enable the `/auth/access-token` endpoint for use in the client app. Defaults to `true`. Set it to `false` if your client does not need to call resource servers directly, so access tokens are not exposed to the client app. |
| enableConnectAccountEndpoint | `boolean` | Mount the `/auth/connect` endpoint so users can connect additional accounts. Defaults to `false`. See [Connected Accounts](https://github.com/auth0/nextjs-auth0/blob/main/guides/connected-accounts.md) for details. |
| enableParallelTransactions  | `boolean`                 | Enable support for multiple concurrent authentication flows by using unique transaction cookies per flow. When `true` (default), each authentication attempt gets its own transaction cookie with a unique state suffix. When `false`, uses a single shared transaction cookie, which may cause conflicts with concurrent auth attempts. See [Transaction Cookie Configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#transaction-cookie-configuration) for details.                                                                                      |
| enableTelemetry             | `boolean`                 | Boolean value to opt-out of sending the library name and version to your authorization server via the `Auth0-Client` header. Defaults to `true`.                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| enterpriseConnect | `boolean` | Enable Enterprise Connect mode: Auth0 acts as a pure SSO relay and your application owns the session. `onCallback` must persist the identity and return a `NextResponse` with your session cookie, and session-backed methods such as `getSession` and `getAccessToken` throw instead of returning `null`. See [Enterprise Connect](https://github.com/auth0/nextjs-auth0/blob/main/guides/enterprise-connect.md) for details. |
| httpTimeout                 | `number`                  | Time limit in milliseconds for each HTTP request the SDK makes to Auth0 and to the APIs reached through the Fetcher and the proxy, the logout token key fetch and the My Account API included. Defaults to 30000 (30 seconds). Must be a positive integer; a value above 2147483647 is capped to it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| includeIdTokenHintInOIDCLogoutUrl | `boolean`            | Configure whether to include `id_token_hint` in OIDC logout URLs for privacy. Defaults to `true` (recommended). When `false`, excludes PII from logout URLs but reduces DoS protection. See [OIDC logout privacy configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#oidc-logout-privacy-configuration) for details. |
| logoutStrategy              | `"auto" \| "oidc" \| "v2"` | Strategy for logout endpoint selection. `"auto"` (default) uses OIDC logout when available, falls back to `/v2/logout`. `"oidc"` always uses OIDC logout. `"v2"` always uses `/v2/logout` endpoint which supports wildcard URLs. See [Configuring logout strategy](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#configuring-logout-strategy) for details. |
| mfaTokenTtl | `number` | How long the encrypted `mfa_token` stays valid, in seconds. Defaults to `300` (5 minutes, matching Auth0's `mfa_token` expiration). This can also be set via the `AUTH0_MFA_TOKEN_TTL` environment variable. |
| noContentProfileResponseWhenUnauthenticated | `boolean` | If `true`, the profile endpoint returns `204 No Content` when the user is not authenticated, instead of `401 Unauthorized`. Defaults to `false`. |
| onCallback                  | `OnCallbackHook`          | A method to handle errors or manage redirects after attempting to authenticate. See [onCallback](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#oncallback) for additional details.                                                                                                                                                                                                                                                                                                                                                                                    |
| pushedAuthorizationRequests | `boolean`                 | Configure the SDK to use the Pushed Authorization Requests (PAR) protocol when communicating with the authorization server.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| routes                      | `Routes`                  | Configure the paths for the authentication routes. See [Custom routes](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#custom-routes) for additional details.                                                                                                                                                                                                                                                                                                                                                                                                           |
| secret                      | `string`                  | A 32-byte, hex-encoded secret used for encrypting cookies. If it's not specified, it will be loaded from the `AUTH0_SECRET` environment variable.                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| session                     | `SessionConfiguration`    | Configure the session timeouts and whether to use rolling sessions or not, including a `beforeSessionRolled` predicate to selectively roll the session per request. See [Session configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#session-configuration) and [Selectively rolling sessions](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#selectively-rolling-sessions) for additional details. Also allows configuration of cookie attributes like `domain`, `path`, `secure`, `sameSite`, and `transient`. If not specified, these can be configured using `AUTH0_COOKIE_*` environment variables. Note: `httpOnly` is always `true`. See [Cookie Configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#cookie-configuration) for details. |
| sessionStore                | `SessionStore`            | A custom session store implementation used to persist sessions to a data store. See [Database sessions](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#database-sessions) for additional details.                                                                                                                                                                                                                                                                                                                                                                      |
| signInReturnToPath          | `string`                  | The path to redirect the user to after successfully authenticating. Defaults to `/`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| tokenRefreshBuffer | `number` | Number of seconds to refresh access tokens early when calling `getAccessToken`. For example, with `60`, a token that expires within the next minute is refreshed when a refresh token is available. Defaults to `0` (no early refresh). |
| transactionCookie           | `TransactionCookieOptions` | Configure transaction cookie management for authentication flows. You can control cookie expiration and other cookie options. See [Transaction Cookie Configuration](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#transaction-cookie-configuration) for details.                                                                                                                                                                                                                                                                                                 |
| useDPoP                     | `boolean`                 | Enable DPoP (Demonstration of Proof-of-Possession) for enhanced security. When enabled, the client will generate DPoP proofs for token requests and protected resource requests. Defaults to `false`.                                                                                                                                                                                                                                                                                                                                                                               |
| useMtls | `boolean` | Enable mTLS (RFC 8705) client authentication: the SDK authenticates with a client TLS certificate instead of a client secret, and Auth0 issues certificate-bound access tokens. Requires `customFetch`. Defaults to `false`; can also be enabled with `AUTH0_MTLS=true`. See [mTLS](https://github.com/auth0/nextjs-auth0/blob/main/guides/mtls.md) for details. |

## Customizing Auth Handlers

While the authentication routes are handled automatically by the middleware, you can still customize the authentication flow through two main approaches:

- **Run custom code before auth handlers**: Intercept auth routes in your middleware to add custom logic before authentication actions
- **Run code after authentication**: Use the `onCallback` hook to add custom logic after authentication completes

Additional customization options include:
- Login parameters via query parameters or static configuration
- Session data modification using the `beforeSessionSaved` hook  
- Choosing which requests extend the session using the `beforeSessionRolled` hook
- Logout redirects using query parameters

> [!IMPORTANT]
> When customizing auth handlers, always validate user inputs (especially redirect URLs) to prevent security vulnerabilities like open redirects. Use relative URLs when possible and implement proper input sanitization.

**Quick Start**: For examples of running custom code before the auth handlers, see [Customizing Auth Handlers](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#customizing-auth-handlers).

## Routes

<a id="base-path"></a>The SDK mounts following routes. You can change the `/auth/*` paths with the `routes` option. If your app uses a Next.js `basePath`, set `NEXT_PUBLIC_BASE_PATH` so the routes are mounted under it. See [Base Path](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#base-path).

1. `/auth/login`: the login route that the user will be redirected to to initiate an authentication transaction
2. `/auth/logout`: the logout route that must be added to your Auth0 application's Allowed Logout URLs
3. `/auth/callback`: the callback route that must be added to your Auth0 application's Allowed Callback URLs
4. `/auth/profile`: the route to check the user's session and return their attributes
5. `/auth/access-token`: the route to check the user's session and return an access token (which will be automatically refreshed if a refresh token is available). The response includes `token`, `expires_at` (seconds since epoch), `expires_in` (TTL in seconds), and optional `scope` and `token_type`. The client helper `getAccessToken()` returns only the token string unless you pass `{ includeFullResponse: true }`. This route is enabled by default and is only needed when the client side needs the access token; set `enableAccessTokenEndpoint` to `false` to turn it off.
6. `/auth/backchannel-logout`: the route that will receive a `logout_token` when a configured Back-Channel Logout initiator occurs
7. `/auth/connect`: the route to connect an additional account to the current user's session. Requires `enableConnectAccountEndpoint`.
8. `/auth/mfa/authenticators`: the route to list the MFA authenticators enrolled for the current user
9. `/auth/mfa/challenge`: the route to initiate an MFA challenge for a specific authenticator
10. `/auth/mfa/verify`: the route to verify an MFA challenge response and step up the session
11. `/auth/mfa/associate`: the route to enroll a new MFA authenticator for the current user
12. `/auth/passwordless/start`: send an OTP code or magic link to a user's email or phone number
13. `/auth/passwordless/verify`: verify an OTP code and create a session
14. `/auth/passwordless/otp/challenge`: request an OTP for a database connection user (email or phone)
15. `/auth/passwordless/otp/token`: exchange an `auth_session` + OTP for tokens and create a session
16. `/auth/passkey/register`: get a WebAuthn credential creation challenge for a new user signup
17. `/auth/passkey/challenge`: get a WebAuthn credential assertion challenge for an existing user login
18. `/auth/passkey/get-token`: verify the WebAuthn credential and create a session
19. `/auth/passkey/enrollment-challenge`: get a WebAuthn credential creation challenge to enroll a passkey for the signed-in user
20. `/auth/passkey/enrollment-verify`: verify the credential and finish enrolling the passkey for the signed-in user
21. `/auth/federated-domain`: check whether an email domain uses enterprise SSO. Only available when `enterpriseConnect` is enabled
22. `/auth/anonymous-session`: return the current anonymous session, renewing its access token if needed. Only available when `anonymousSession.enabled` is `true`
23. `/auth/anonymous-session/logout`: clear the anonymous session cookie. Only available when `anonymousSession.enabled` is `true`
24. `/me/*` and `/my-org/*`: proxy requests to the Auth0 My Account and My Organization APIs, with tokens kept on the server
25. `/.well-known/poppy.json` and `/.well-known/oauth-protected-resource`: the Poppy discovery files for personal agents. Only served when the `poppy` option is set (see [Poppy (Personal Agents)](#poppy-personal-agents))
26. `/auth/poppy-context`: returns who is driving the browser, a person or a personal agent, for the client-side `poppy.getContext()`. Answers 404 unless the `poppy` option is set

For setup and usage of the MFA, passwordless, passkey, anonymous session and proxy routes, see the guides under [Features](#features).

## Guides

Examples for working with sessions and cookies, hooks, and access tokens. Pages Router versions of the examples are in the same sections, under "On the server (Pages Router)".

- <a id="session-cookie-configuration"></a><a id="session-expiry-from-the-upstream-idp"></a>[Sessions and cookies](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#session-configuration): Session configuration and rolling sessions, the session cookie, database sessions for keeping sessions in your own store, and session expiry set by an upstream identity provider.
- [Transaction cookies](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#transaction-cookie-configuration): The short-lived cookies used during login: their expiration, transaction management modes, cookie options, and how to avoid "431 Request Header Fields Too Large" errors.
- [Hooks](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#hooks): Run your own code at lifecycle events: `beforeSessionSaved` changes the session before it is saved, `onCallback` handles errors or redirects after login, and `beforeSessionRolled` decides whether a request extends the session.
- [Advanced access tokens](https://github.com/auth0/nextjs-auth0/blob/main/EXAMPLES.md#forcing-access-token-refresh): Force a token refresh, use Multi-Resource Refresh Tokens (MRRT) for several APIs, and avoid token expiration race conditions in latency-sensitive calls.

### Features

Guides for the SDK's optional features. Each guide has setup steps and examples.

- [Multi-Factor Authentication (MFA)](https://github.com/auth0/nextjs-auth0/blob/main/guides/mfa.md): Step-up authentication, the MFA management API (enrollment, challenge and verification), and reactive MFA step-up through a browser popup.
- [Passwordless](https://github.com/auth0/nextjs-auth0/blob/main/guides/passwordless.md): One-time passwords or magic links sent by email or SMS, through Universal Login or your own login UI.
- [Passwordless OTP on database connections](https://github.com/auth0/nextjs-auth0/blob/main/guides/passwordless-db-otp.md): One-time password login against standard database connections configured with `email_otp` or `phone_otp`, using the user accounts you already have.
- [Passkeys](https://github.com/auth0/nextjs-auth0/blob/main/guides/passkeys.md): Sign in with device biometrics or a PIN using WebAuthn, including enrolling passkeys for signed-in users.
- <a id="dpop-configuration"></a><a id="quick-start"></a><a id="making-dpop-protected-requests"></a><a id="advanced-clock-validation-configuration"></a>[DPoP](https://github.com/auth0/nextjs-auth0/blob/main/guides/dpop.md): Binds access tokens to your app's private key so a stolen token cannot be replayed. Turn it on with `useDPoP: true`.
- [mTLS](https://github.com/auth0/nextjs-auth0/blob/main/guides/mtls.md): Authenticate to Auth0 with a client TLS certificate instead of a client secret, and receive certificate-bound access tokens.
- [Routing Auth0 requests through an HTTP proxy](https://github.com/auth0/nextjs-auth0/blob/main/guides/http-proxy.md): Send the SDK's outbound requests to Auth0 through a corporate HTTP(S) proxy with `customFetch` or a global dispatcher.
- [Custom Token Exchange](https://github.com/auth0/nextjs-auth0/blob/main/guides/custom-token-exchange.md): Exchange tokens from external systems for Auth0 access tokens, as defined in RFC 8693.
- [Session Transfer Token](https://github.com/auth0/nextjs-auth0/blob/main/guides/session-transfer-token.md): Lets an authenticated agent, such as a support engineer, open a web session as a customer in another app without the customer's password.
- [Access tokens for connections](https://github.com/auth0/nextjs-auth0/blob/main/guides/access-tokens-for-connections.md): Get an access token for a connection with `getAccessTokenForConnection()`.
- [Connected Accounts](https://github.com/auth0/nextjs-auth0/blob/main/guides/connected-accounts.md): An endpoint for the connected accounts flow (`enableConnectAccountEndpoint`), plus the `connectAccount`, `getConnectedAccounts` and `disconnectAccount` methods.
- <a id="proxy-handler-for-my-account-and-my-organization-apis"></a><a id="how-it-works"></a><a id="configuration"></a><a id="client-side-usage"></a>[My Account and My Organization proxy](https://github.com/auth0/nextjs-auth0/blob/main/guides/proxy-handler.md): Requests to `/me/*` and `/my-org/*` are forwarded to the Auth0 My Account and My Organization APIs, with tokens kept on the server. See also the [My Account API guide](https://github.com/auth0/nextjs-auth0/blob/main/guides/my-account.md) and the [Auth0 My Account API docs](https://auth0.com/docs/manage-users/my-account-api).
- <a id="multiple-custom-domains-mcd"></a>[Multiple Custom Domains (MCD)](https://github.com/auth0/nextjs-auth0/blob/main/guides/multiple-custom-domains.md): One SDK instance can authenticate users against several Auth0 custom domains on the same tenant, chosen per request by a `domain` resolver function.
- [Enterprise Connect](https://github.com/auth0/nextjs-auth0/blob/main/guides/enterprise-connect.md): Layer enterprise SSO on a B2B app that has its own auth server: Auth0 acts as an SSO relay to the customer's identity provider, and your app keeps its own session. Early Access.
- [Anonymous Sessions](https://github.com/auth0/nextjs-auth0/blob/main/guides/anonymous-sessions.md): A pre-login identity backed by an access token, with optional metadata, that is linked to the user's account when they log in. Early Access.
- <a id="experiment-center"></a>[Experiment Center](https://github.com/auth0/nextjs-auth0/blob/main/guides/experiment-center.md): A/B test your login flow and override the assigned variant per login with `experiment_id` and `variation_id`. Early Access. See the [Auth0 docs](https://auth0.com/docs/customize/experiment-center/overview).

## Poppy (Personal Agents)

> [!NOTE]
> Poppy support is in beta and may change without a major release. Without the `poppy` option nothing changes.

Lets personal AI agents, such as Meta Muse, shop and manage accounts on your site. The SDK serves the Poppy discovery files (`/.well-known/poppy.json` and `/.well-known/oauth-protected-resource`), accepts an agent's browser login at `/auth/login`, and tells you who is driving with `auth0.poppy.getContext()`: a person, an agent guest, or a signed-in agent. Client-side, `poppy.getContext()` returns the same.

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";
import poppyConfig from "./poppy.json"; // written by `auth0 poppy config`, served as is

export const auth0 = new Auth0Client({ poppy: { config: poppyConfig } });

const poppy = await auth0.poppy.getContext(); // { kind: "human" } or { kind: "agent", state: "guest" | "signed_in", ... }
```

Your middleware matcher must let `/.well-known/*` through to the SDK. For setup, the file format, guest vs signed-in behaviour, errors and testing, see [Poppy in guides/poppy.md](./guides/poppy.md).

## Feedback

### Contributing

We appreciate feedback and contribution to this repo! Before you get started, please read the following:

- [Auth0's general contribution guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md)
- [Auth0's code of conduct guidelines](https://github.com/auth0/nextjs-auth0/blob/main/CODE-OF-CONDUCT.md)
- [This repo's contribution guide](./CONTRIBUTING.md)

### Raise an issue

To provide feedback or report a bug, please [raise an issue on our issue tracker](https://github.com/auth0/nextjs-auth0/issues).

## Vulnerability Reporting

Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://auth0.com/responsible-disclosure-policy) details the procedure for disclosing security issues.

## What is Auth0?

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.auth0.com/website/sdks/logos/auth0_dark_mode.png" width="150">
    <source media="(prefers-color-scheme: light)" srcset="https://cdn.auth0.com/website/sdks/logos/auth0_light_mode.png" width="150">
    <img alt="Auth0 Logo" src="https://cdn.auth0.com/website/sdks/logos/auth0_light_mode.png" width="150">
  </picture>
</p>
<p align="center">
  Auth0 is an easy to implement, adaptable authentication and authorization platform. To learn more checkout <a href="https://auth0.com/why-auth0">Why Auth0?</a>
</p>
<p align="center">
  This project is licensed under the MIT license. See the <a href="https://github.com/auth0/nextjs-auth0/blob/main/LICENSE"> LICENSE</a> file for more info.
</p>

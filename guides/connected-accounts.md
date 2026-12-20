# Connected Accounts

The SDK can be configured to mount an endpoint to facilitate the connected accounts flow. To mount this route, set the `enableConnectAccountEndpoint` option to `true` when instantiating the Auth0 client, like so:

```ts
// ./lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  enableConnectAccountEndpoint: true
});
```

By default, the route will be mounted at `/auth/connect`. You can customize this path by specifying a `routes.connectAccount` option, like so:

```ts
// ./lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  enableConnectAccountEndpoint: true,
  routes: {
    connectAccount: "/auth/connect"
  }
});
```

The connect endpoint (`/auth/connect` or your custom path) accepts the following query parameters:

- `connection`: (required) the name of the connection to use for linking the account
- `returnTo`: (optional) the URL to redirect the user to after they have completed the connection flow.
- `scopes`: (optional) defines the permissions that the client requests from the Identity Provider. Can be specified as multiple values (e.g., `?scopes=openid&scopes=profile&scopes=email`).
- Any additional parameters will be passed as the `authorizationParams` in the call to `/me/v1/connected-accounts/connect`.

> [!IMPORTANT]  
> You must enable `Offline Access` from the Connection Permissions settings to be able to use the connection with Connected Accounts.

[← Back to EXAMPLES.md](../EXAMPLES.md)

- [`onCallback` hook](#oncallback-hook)
- [`connectAccount` method](#connectaccount-method)
  - [Connecting a specific account with `login_hint`](#connecting-a-specific-account-with-login_hint)
  - [Middleware and dynamic base URLs](#middleware-and-dynamic-base-urls)
- [`getConnectedAccounts` method](#getconnectedaccounts-method)
  - [On the server (App Router)](#on-the-server-app-router)
  - [On the server (Pages Router) and middleware](#on-the-server-pages-router-and-middleware)
- [`disconnectAccount` method](#disconnectaccount-method)
  - [On the server (App Router)](#on-the-server-app-router-1)
  - [On the server (Pages Router) and middleware](#on-the-server-pages-router-and-middleware-1)

## `onCallback` hook

When a user is redirected back to your application after completing the connected accounts flow, the `onCallback` hook will be called. You can use this hook to run custom logic after the user has connected their account, like so:

```ts
import { NextResponse } from "next/server";
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  async onCallback(err, ctx, session) {
    const appBaseUrl = ctx.appBaseUrl ?? process.env.APP_BASE_URL;

    // `ctx` will contain the following properties when handling a connected account callback:
    // - `connectedAccount`: the connected account object (`CompleteConnectAccountResponse`) if the connection was successful
    // - `responseType`: will be set to `connect_code` when handling a connected accounts callback (`RESPONSE_TYPES.CONNECT_CODE`)
    // - `returnTo`: the returnTo URL specified when calling the connect endpoint (if any)

    return NextResponse.redirect(
      new URL(ctx.returnTo ?? "/", appBaseUrl)
    );
  },
  enableConnectAccountEndpoint: true
});
```

## `connectAccount` method

In case you'd like to have more control over the connected accounts flow, a `connectAccount` method is also available on the Auth0 client instance. It accepts an object with the following properties:

- `connection`: (required) the name of the connection to link the account with (e.g., `google-oauth2`, `facebook`).
- `scopes`: (optional) the scopes to request from the Identity Provider during the connect flow.
- `authorizationParams`: (optional) additional parameters passed to the authorization server. This is where a `login_hint` is supplied to pre-select which upstream account to connect (see below).
- `returnTo`: (optional) the URL to redirect to after the account is connected.

The method returns a `NextResponse` that carries the redirect and transaction cookies. For example, you could mount a custom route to start the connected accounts flow, like so:

```ts
import { auth0 } from "@/lib/auth0";

export async function GET() {
  const res = await auth0.connectAccount({
    connection: "my-connection",
    scopes: ["openid", "profile", "offline_access", "read:something"],
    authorizationParams: {
      prompt: "consent",
      audience: "https://myapi.com"
    },
    returnTo: "/connected"
  });

  return res;
}
```

### Connecting a specific account with `login_hint`

To connect a specific upstream account (for example, when a user wants to link more than one account on the same connection), pass a `login_hint` through `authorizationParams`. It is forwarded to the authorization server so the correct account is pre-selected during the connect flow:

```ts
import { auth0 } from "@/lib/auth0";

export async function GET() {
  const res = await auth0.connectAccount({
    connection: "google-oauth2",
    scopes: ["openid", "profile", "offline_access"],
    authorizationParams: {
      login_hint: "alice@example.com"
    },
    returnTo: "/connected"
  });

  return res;
}
```

> [!NOTE]
> The `login_hint` on `connectAccount` (an authorization-request parameter passed via `authorizationParams`) is distinct from the top-level `login_hint` on [`getAccessTokenForConnection`](access-tokens-for-connections.md) (a token-exchange parameter). Connecting an account and later retrieving a token for it are separate operations, so the hint is supplied in the place appropriate to each.

### Middleware and dynamic base URLs

When calling from middleware, or when `APP_BASE_URL` is configured dynamically (as an array of allowed origins), pass the `req` object so the redirect and session are resolved from the request context:

```ts
import { NextRequest } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function middleware(request: NextRequest) {
  const res = await auth0.connectAccount(
    { connection: "google-oauth2", returnTo: "/connected" },
    request
  );

  return res;
}
```

> [!IMPORTANT]  
> You must enable `Offline Access` from the Connection Permissions settings to be able to use the connection with Connected Accounts.

## `getConnectedAccounts` method

The `getConnectedAccounts` method lists the current user's connected accounts from the [My Account API](https://auth0.com/docs/manage-users/my-account-api). It returns an array of `ConnectedAccount` objects, each with the following shape:

- `id`: the unique identifier of the connected account (e.g., `cac_...`).
- `connection`: the name of the connection the account is linked through.
- `accessType` (optional): the access type. Currently returned as `"offline"` by the My Account API when present.
- `scopes`: the scopes granted for the connected account.
- `createdAt`: ISO date string of when the account was connected.
- `expiresAt`: (optional) ISO date string of when the connected account expires.
- `orgId`: (optional) the organization ID the connected account is scoped to. Only present for accounts bound to an organization.

Because the My Account API is the source of truth, this method also reconciles the session: any locally cached connection tokens whose connection is no longer present server-side are pruned, so stale tokens are not re-assembled on subsequent reads. As this may write cookies, call it from a context that can set them.

### On the server (App Router)

```ts
import { NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function GET() {
  const accounts = await auth0.getConnectedAccounts();

  return NextResponse.json({ accounts });
}
```

> [!IMPORTANT]  
> Do not call `getConnectedAccounts()` from a React Server Component. Minting the My Account access token can rotate the refresh token, and Server Components cannot write cookies: the rotated token is silently dropped. On the next request the browser still sends the old refresh token, which the authorization server rejects as replay and logs the user out. Call from a Route Handler, Server Action, API route, or middleware.

### On the server (Pages Router) and middleware

Pass the `req` and `res` objects so the reconciled session can be persisted to the response cookies:

```ts
import type { NextApiRequest, NextApiResponse } from "next";

import { auth0 } from "@/lib/auth0";

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse
) {
  const accounts = await auth0.getConnectedAccounts(req, res);

  res.status(200).json({ accounts });
}
```

## `disconnectAccount` method

The `disconnectAccount` method disconnects (unlinks) connected accounts for a given connection via the [My Account API](https://auth0.com/docs/manage-users/my-account-api). It revokes the connection server-side and removes the corresponding cached connection tokens from the session so they are not re-assembled on subsequent reads. It accepts an object with the following property:

- `connection`: (required) the name of the connection to disconnect (e.g., `google-oauth2`, `facebook`).

> [!NOTE]
> Disconnect is connection-scoped: **all** accounts connected through the given connection are disconnected. Per-account disconnect is not currently supported because the My Account API keys connected accounts by `id` and does not expose the login hint used to disambiguate multiple accounts on the same connection.

### On the server (App Router)

```ts
import { NextResponse } from "next/server";

import { auth0 } from "@/lib/auth0";

export async function POST() {
  await auth0.disconnectAccount({ connection: "google-oauth2" });

  return NextResponse.json({ message: "Disconnected!" });
}
```

### On the server (Pages Router) and middleware

Pass the `req` and `res` objects so the pruned session can be persisted to the response cookies:

```ts
import type { NextApiRequest, NextApiResponse } from "next";

import { auth0 } from "@/lib/auth0";

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse
) {
  await auth0.disconnectAccount({ connection: "google-oauth2" }, req, res);

  res.status(200).json({ message: "Disconnected!" });
}
```

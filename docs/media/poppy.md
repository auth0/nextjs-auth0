# Poppy (Personal Agents)

Examples for letting personal AI agents, such as Meta Muse, shop and manage accounts on your Next.js site through the Auth0 Next.js SDK, using the Poppy (Personal Agent Protocol).

> **Beta.** Poppy support may change without a major release. Poppy is in beta on Auth0, so your tenant needs it enabled. The SDK isn't tied to one protocol version: it serves your `poppy.json` as written.

[← Back to EXAMPLES.md](../EXAMPLES.md)

- [How it works](#how-it-works)
- [Setup](#setup)
  - [1. Configure Auth0](#1-configure-auth0)
  - [2. Add `poppy.json`](#2-add-poppyjson)
  - [3. Turn it on](#3-turn-it-on)
- [The discovery files](#the-discovery-files)
- [Knowing who is driving](#knowing-who-is-driving)
  - [Client-side usage](#client-side-usage)
- [Guests and signed-in agents](#guests-and-signed-in-agents)
- [Logging out](#logging-out)
- [Error handling](#error-handling)
- [Testing locally](#testing-locally)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)

## How it works

An agent reaches your site in two ways. It can call your APIs with a signed `Poppy-Session` header, which `@auth0/auth0-api-js` handles. Or it can drive a browser on your website, which is what the SDK handles and this guide covers.

1. The agent reads `/.well-known/poppy.json` and `/.well-known/oauth-protected-resource` on your domain. **The SDK serves both.**
2. The agent's browser opens an Auth0-hosted *join* page, and the agent's backend proves who it is to Auth0. **Auth0 verifies the agent. The SDK never sees that proof.**
3. Auth0 sends the browser to your `/auth/login`, then back to `/auth/callback`, and the SDK exchanges the code as for any login. **The SDK reads the agent from the ID token Auth0 signed.**
4. Your code asks `auth0.poppy.getContext()` who is driving.

Auth0's join currently sends no query parameters, so after a join the browser lands on your default page. A join that sends `iss` and `target_link_uri` (OIDC third-party-initiated login) is also handled: the browser lands on `target_link_uri` when `iss` matches your issuer and the target is on your origin, and a different `iss` is refused with `400`.

An agent is either a **guest** (the customer hasn't approved it yet) or **signed in** (it acts in the customer's account).

## Setup

### 1. Configure Auth0

Poppy is in beta on Auth0, so ask Auth0 to enable it for your tenant. Then run:

```sh
auth0 poppy setup --company-domain <your-domain>
```

It turns on the browser join for your web app, asks for the page where a join starts a sign-in (`https://<your-site>/auth/login`, which must be HTTPS) if the app has none, and writes `poppy.json`. Register the agents you allow with `auth0 agents register`. These `auth0 poppy` and `auth0 agents` commands are in beta, so your Auth0 CLI may not have them yet.

Setup also offers to add an Action that issues refresh tokens to agents. It covers only the agent's own sign-in to your API: a browser join never gives your website a refresh token.

### 2. Add `poppy.json`

`auth0 poppy setup` writes the file. To create it again from the tenant, run `auth0 poppy config`, and check it:

```sh
auth0 poppy config --company-domain fernway.com --out ./poppy.json
auth0 poppy doctor fernway.com --config ./poppy.json
```

`poppy.json` is your discovery document, and it holds no secrets, so it's safe to commit. The SDK serves it as written at `/.well-known/poppy.json`, so the whole file is public: don't add anything private to it. It reads only two values from it:

| Field | Used for |
| --- | --- |
| `organization.domain` | The protected resource, `https://<domain>`. A bare host, with a port only when it isn't 443 |
| `auth.issuer` | The authorization server, and checking a browser join's `iss`. **Exactly as Auth0 publishes it, including the trailing slash** |

The SDK checks only these two at startup. `auth0 poppy doctor` checks the rest of the file.

**Set `web.unscoped` to `true` unless your app limits the agent to its scopes.** A signed-in agent gets a normal `getSession()`, so by default your website gives it everything the account can do, and the protocol requires `web.unscoped: true` in that case. If your app instead checks the agent's `scopes` from `getContext()` before each action, leave it out. To get those scopes, add your API's scopes to `authorizationParameters.scope`: Auth0 grants only the ones the customer approved for the agent.

### 3. Turn it on

```ts
// lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";
import poppyConfig from "../poppy.json"; // needs "resolveJsonModule": true

export const auth0 = new Auth0Client({
  poppy: { config: poppyConfig }
});
```

The config is passed as an object, not a path, so it also works in Edge middleware. An invalid `organization.domain` or `auth.issuer` throws `InvalidConfigurationError` when the client is created, with the fix in the message. For example: `config.auth.issuer must match Auth0's issuer for the ServerClient domain exactly, trailing slash included. Expected: https://auth.fernway.com/`.

Two more options are optional:

| Option | Default | What it does |
| --- | --- | --- |
| `poppy.agentSessionMaxAge` | `7200` (2 hours) | The longest an agent's session lasts, a guest's and a signed-in agent's, in seconds. A shorter token expiry ends it sooner. A whole number above 30 |
| `poppy.protectedResource` | Inferred from `config` | Your own members for `/.well-known/oauth-protected-resource`. A value you give is served as it is. Check what agents accept with [`auth0.poppy.verifyConfig()`](#more-on-auth0poppy) |

`poppy.guestSubjectPrefix` is deprecated. Poppy guests always have an `anon_poppy@` subject, so leave the option out: any other value throws `InvalidConfigurationError` when the client is created. A guest must also carry the anonymous `sub_profile`.

Agents fetch the files at the host root, so if your app has a `basePath`, serve them at the root another way; the SDK warns at startup. Your middleware matcher has to let `/.well-known/*` through to the SDK:

```ts
// middleware.ts (on Next.js 16, proxy.ts, with the function named proxy)
import type { NextRequest } from "next/server";
import { auth0 } from "./lib/auth0";

export async function middleware(request: NextRequest) {
  return await auth0.middleware(request);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)"]
};
```

Poppy can't be used with a domain resolver (`domain` as a function): it has one issuer, and the discovery files name it. It can't be used with `enterpriseConnect` either. The client throws `InvalidConfigurationError` at startup in both cases.

The join's login goes through your login route with your default `authorizationParameters`, so don't set `prompt` or `max_age` there: Auth0 answers a join with `prompt=login` with `access_denied`, and any other prompt, or an exceeded `max_age`, with `interaction_required`. The web application's Initiate Login URI must be your login route, so if you change `routes.login`, set it to the new path.

That's all that's required. Without the `poppy` option, nothing changes.

## The discovery files

The SDK serves both on `GET`, built once at startup from `poppy.json` and never from the request's `Host` header. `poppy.json` is served as written; `oauth-protected-resource` comes from `organization.domain` and `auth.issuer`:

```jsonc
// GET /.well-known/poppy.json
{
  "protocol_version": "<major.minor>",
  "organization": { "name": "Fernway", "domain": "fernway.com" },
  "auth": { "issuer": "https://auth.fernway.com/", "scopes": { "orders:write": "Place orders" } },
  "web": { "browser_session_endpoint": "https://auth.fernway.com/poppy/<web-app-client-id>/browser-session" }
}

// GET /.well-known/oauth-protected-resource
{ "resource": "https://fernway.com", "authorization_servers": ["https://auth.fernway.com/"] }
```

Agents compare these with Auth0's own metadata character for character, and skip your site without saying why if anything differs.

## Knowing who is driving

`auth0.poppy.getContext()` mirrors `getSession()`: no argument in the App Router, and `req` in middleware and the Pages Router.

```ts
type PoppyContext =
  | { kind: "human" }
  | {
      kind: "agent";
      state: "guest" | "signed_in";
      // The ID token's own claims:
      sub: string;                   // the customer's Auth0 user ID once signed in, or anon_poppy@… for a guest
      sub_profile?: string;          // only on a guest: "user urn:auth0:anonymous_user"; a signed-in join has none
      act: {                         // the ID token's act, as Auth0 sent it: the agent acting
        sub: string;                 // the agent: its Auth0 agent ID, or its client metadata URL
        poppy_sid: string;           // Poppy Session ID, from this join
        poppy_user_id: string;       // the agent's pairwise ID for this person
        poppy_agent_id?: string;     // which of the agent's agents, when it sent one
        client_id?: string;          // the agent's Auth0 client ID
        sub_profile?: string;        // for example "ai_agent"
        iss?: string;
        [claim: string]: unknown;    // any other act claim
      };
      scopes: string[];              // the website token's scopes; [] for a guest
      key: string;                   // an opaque key for this Poppy Session and User; see below
    };
```

It mirrors the ID token Auth0 issued for the join, so there are two `sub` values: the token's own `sub` (outside `act`) and the agent's `act.sub`.

For a signed-in agent, Auth0 grants the website no more than the customer approved for the agent, plus OpenID scopes such as `openid` and `profile`. `scopes` can be fewer than the agent's, never more.

`act` keeps its token names. `act.sub` is the agent, and `act.poppy_user_id` is the agent's pairwise ID for the person. The customer's Auth0 user ID is the context's own `sub`, which is the same as `session.user.sub` once signed in.

**Server Component: show a banner to agents**

```tsx
const poppy = await auth0.poppy.getContext();
if (poppy.kind === "agent") {
  return <Banner>Browsing via {poppy.act.sub} ({poppy.state})</Banner>;
}
```

**Cart keyed by the Poppy Session**

```ts
const poppy = await auth0.poppy.getContext();
const cartKey =
  poppy.kind === "agent"
    ? `agent:${poppy.key}`
    : (await auth0.getSession())?.user.sub;
```

`poppy.key` is an opaque name for the Poppy Session and the User together, made from `act.poppy_sid` and `act.poppy_user_id`. The `agent:` prefix keeps an agent's key apart from a customer's `sub`. This key stays the same from guest to signed in when the signed-in join has the same `poppy_sid` and `poppy_user_id` as the guest's join, whether or not the agent is linked to an Auth0 agent: Auth0 takes both from each join. If either differs, the signed-in agent gets another key, so move the guest's cart when the agent signs in if you need to keep it. The guest cookie is deleted when the agent signs in, so save the guest's key in your own storage (for example a cookie of your own) while the guest is present.

**Server Action: set your own rules for agents**

```ts
"use server";
export async function placeOrder(cart: Cart) {
  const poppy = await auth0.poppy.getContext();
  if (poppy.kind === "agent") {
    if (poppy.state === "guest") throw new Error("Sign in through your agent to order");
    await saveOrder(cart, { placedVia: poppy.act.sub });
    return;
  }
  const session = await auth0.getSession();
  if (!session) throw new Error("Log in to order");
  await saveOrder(cart, { customer: session.user.sub });
}
```

The context tells you who is driving, but it isn't enforcement on its own. A guest lives only in its cookie, in a browser the agent controls: an agent that deletes the cookie reads as `{ kind: "human" }` with no session. Treat a `human` without a session as an anonymous visitor, not as proof that no agent is there. A signed-in agent can't drop its agent state without losing its session.

**Middleware and the Pages Router**

```ts
const poppy = await auth0.poppy.getContext(req);
```

`getContext()` always returns `{ kind: "human" }` when the `poppy` option isn't set. A guest join ends any session in the browser: see [Guests and signed-in agents](#guests-and-signed-in-agents).

The SDK keeps no storage of its own for Poppy Sessions. Where you keep carts and how you link a guest to a customer is up to your app. Key them by the Poppy Session and the user together, which is what `poppy.key` is (from `act.poppy_sid` and `act.poppy_user_id`), never by `act.poppy_sid` alone. The agent (`act.sub`) and `act.poppy_agent_id` are data about the Session, not part of the key: for an agent linked to an Auth0 agent, `act.sub` is the Auth0 agent's ID and not the agent's URL. So two agents that send the same Session ID and User ID share a key. The protocol says an agent must choose its Session ID at random, but the SDK can't check that. Treat the key as a name for the Session, not as a secret and not as proof of which agent is calling: to know the agent, read `act.sub`. A later beta may add the agent to the key, which would change every key.

### Client-side usage

Prefer reading the context in a Server Component and passing what the page needs to client components as props. When only client code has what it needs, use `poppy.getContext()`, which calls the SDK's `/auth/poppy-context` route:

```tsx
"use client";
import { poppy } from "@auth0/nextjs-auth0";
import { PoppyErrorCode } from "@auth0/nextjs-auth0/errors";

try {
  const context = await poppy.getContext(); // the same value as auth0.poppy.getContext()
  if (context.kind === "agent") showAgentBanner(context.state);
} catch (error: any) {
  if (error?.code === PoppyErrorCode.NOT_ENABLED) {
    // the route answered 404: the poppy option isn't set
  }
}
```

The route answers `GET` only, is never cached, returns `404` when the `poppy` option isn't set, and `401` when the session can't be read and no guest is present. It returns no tokens, but the token's `sub` and `sub_profile` and every `act` claim, such as `poppy_sid`, `poppy_user_id`, `client_id` and `iss`, are readable by every script on your origin, including analytics and other third-party scripts. Not calling it doesn't hide them: while the `poppy` option is set, any script on your origin can fetch the route, as it can `/auth/profile`, so only load scripts you trust.

To change the path, set `NEXT_PUBLIC_POPPY_CONTEXT_ROUTE`, which both the server and `poppy.getContext()` read. If you set `routes.poppyContext` instead, set the variable to the same path.

There is no hook: `useUser()` stays `null` for a guest, because a guest is not a signed-in user.

### More on `auth0.poppy`

Each method that reads the request takes `req` in middleware and the Pages Router, like `getContext()`.

| Method | Gives |
| --- | --- |
| `getVisitor()` | Who is behind the request, for a site with anonymous sessions and Poppy: `{ kind: "none" }`, `{ kind: "anonymous", anonymous }`, `{ kind: "user", user, poppy? }` (with `poppy` when an agent joined the session) or `{ kind: "guest", poppy }`. A guest comes first. Needs the `poppy` option |
| `getGuestAccessToken()` | The guest's access token as a `TokenSet`, or `undefined` when there is no guest or its token has expired. It is never refreshed. Needs the `poppy` option |
| `verifyConfig()` | The problems agents would find between your config and Auth0's metadata, as a list of `{ code, message }` (`metadata_unavailable`, `protected_resource_missing`, `scopes_not_supported`, `protected_resource_override_mismatch`). An agent that finds one skips your site without saying so, so call it once at startup and log the result. Needs the `poppy` option |
| `getDiscoveryDocument(path)` | The `{ status, headers, body }` the SDK serves at `/.well-known/poppy.json` or `/.well-known/oauth-protected-resource`, or `undefined` for any other path. The middleware serves both already: use it to serve them yourself, for example behind a rewrite |
| `parseLoginInitiation(url, { appOrigin })` | Checks the `iss` and `target_link_uri` of a login request from Auth0's browser join, and gives `{ returnTo?, authorizationParams }`. An `iss` that isn't your issuer throws `InvalidRequestError`. The login route does this already: use it when you start the login yourself |

## Guests and signed-in agents

| | Agent guest (signed out) | Signed-in agent |
| --- | --- | --- |
| Stored in | Its own encrypted cookie, `__Host-a0_poppy.<n>` (`__a0_poppy.<n>` when `appBaseUrl` is `http`). `anonymousSession` doesn't need to be enabled | The normal session cookie |
| `getSession()` | **`null`**, so code that only checks "logged in" never treats a guest as a customer | The customer's session |
| `getAnonymousSession()` | `null`: a guest isn't an anonymous session. Read its token with `auth0.poppy.getGuestAccessToken()` | `null` |
| Lifetime | At most until the join's ID token expires (Auth0 caps it at 2 hours), or `poppy.agentSessionMaxAge`, whichever is first. Its access token can expire sooner: `getGuestAccessToken()` is then `undefined` until a silent login renews it | The same. Rolling can't extend it past that, and there is no refresh token |
| `onCallback`, `beforeSessionSaved` | **Not called** | **Not called**: the SDK saves the session itself |
| Agent state | Inside the guest cookie | In the `act` claim of `session.user` |

**A guest has its own cookie.** The browser-side `/auth/anonymous-session` route and `useAnonymousSession()` never return it, and `/auth/anonymous-session/logout` doesn't end it: `/auth/logout` does.

When the customer approves the agent and it joins again, the SDK replaces the guest with the customer's session and deletes the guest cookie.

**A guest join replaces any session it finds in the browser.** Auth0 refuses a guest join in a browser signed in to an account: it shows a `session_conflict` error page on its own domain, so the join never reaches your site. A guest join over an earlier guest replaces it. If a guest join still finds a session in your app, for example because your app's session outlived the Auth0 session, the SDK ends that session, a person's or a signed-in agent's, so the agent never acts with an account it wasn't approved for. It revokes the session's refresh token first, as logout does, and ends the session even if the revocation fails. Logins that complete at the same time can still leave both; `getContext()` then reports the agent. The Poppy spec says a join SHOULD keep the browser's own login; the SDK ends it for that reason.

**Only a signed-in agent join can replace a guest.** While a guest is in the browser, a login replaces it only if it's a signed-in agent join (a login whose ID token has a Poppy agent `act`), or a new guest join (another guest `sub` or Poppy Session). The SDK doesn't compare the agent join with the guest, since the agent's `act.sub`, `poppy_user_id` and `poppy_sid` can differ between the two joins. Any other login is refused with `poppy_sign_in_required`: a person's login, by the usual redirect, a popup, a passkey or passwordless, and the same guest coming back from an interactive login while its access token is valid. That last one matters: on Auth0 a guest's own login comes back as the same guest, so a page that sends a guest to log in would otherwise loop. The SDK refuses after one round trip. The same guest coming back from a silent login (`prompt=none`), or after its access token has expired, is a refresh: the guest cookie gets the new token, and the guest keeps its first deadline. The callback passes the error to `onCallback`, whose default answers `500` with the error message; logging out ends the guest, and the person can then sign in. The passkey and passwordless routes answer `403` JSON, and `auth0.passkey.*` and `auth0.passwordless.*` throw the `PoppyError`. A guest that has already ended doesn't block anything.

**A signed-in agent's session is its own.** An agent's popup login, and any popup login over a signed-in agent's session, replaces the session rather than merging into it, as a redirect login does. A signed-in agent that logs in again in the same Poppy Session, for example with a silent login, keeps its first deadline.

**An agent join ends the browser's anonymous session.** After an agent login, a guest's too, the SDK clears the regular anonymous session, unless `anonymousSession.clearAnonymousSessionOnLogin` is `false`. An agent's browser shouldn't have one: the agent joins only a browser it controls.

**Hooks and claims.** `onCallback` and `beforeSessionSaved` run for people only. Both receive a user session, and a hook written for people could treat the agent as a customer. For a signed-in agent the session holds the claims of the ID token as Auth0 sent them, `act` included, because the SDK reads the agent from there: no hook or `updateSession` call runs on it that could remove them. The browser goes to the login's `returnTo`, as the default `onCallback` sends it.

## Logging out

`/auth/logout` also ends a Poppy guest: the SDK deletes the guest cookie and sends the browser to Auth0's logout. A logout with no session always goes to `/v2/logout`, whatever `logoutStrategy` says: the SDK keeps no ID token or session ID for a guest to send to OIDC logout, and Auth0 may still hold a guest whose cookie has already ended. Every other logout, a person's or a signed-in agent's, uses `logoutStrategy` as usual. `returnTo` must be in your application's Allowed Logout URLs. A guest that has already expired is logged out the same way.

## Error handling

A login that looks like a guest (an `anon_poppy@` subject or Auth0's anonymous `sub_profile`) but isn't a valid Poppy guest is refused, and nothing is stored. The error is a `PoppyError`, so check `error.code`. `error.reason` names the failing check, and the SDK logs it on the server. It's kept out of the message, because the default `onCallback` returns the message to the browser. The reason lists claim names but no claim values, apart from the `sub_profile` label.

```ts
import { NextResponse } from "next/server";
import { type PoppyError, PoppyErrorCode } from "@auth0/nextjs-auth0/errors";

export const auth0 = new Auth0Client({
  poppy: { config: poppyConfig },
  onCallback: async (error, context) => {
    if (error?.code === PoppyErrorCode.INVALID_GUEST) {
      console.error("Poppy login refused:", (error as PoppyError).reason);
      return new NextResponse("Sign-in failed.", { status: 500 });
    }
    // ...
  }
});
```

| Where | Code | When |
| --- | --- | --- |
| `new Auth0Client()` | `invalid_configuration` (`InvalidConfigurationError`) | `poppy.config` is invalid |
| Callback, popup, passkey and passwordless routes | `invalid_poppy_guest` (`PoppyError`) | A guest-looking login that isn't a valid Poppy guest |
| Callback, popup, passkey and passwordless routes | `invalid_poppy_agent` (`PoppyError`) | A login with a Poppy agent `act` but no valid `sub` or `exp`. It is refused rather than taken as a person |
| Popup callback (`postMessage` error), passkey and passwordless routes (403 JSON) | `poppy_guest_not_supported` (`PoppyError`) | A guest login outside the browser join's redirect callback |
| Callback (`onCallback`), popup (`postMessage` error), passkey and passwordless routes (403 JSON) | `poppy_sign_in_required` (`PoppyError`) | A login over an active guest that isn't a signed-in agent join or a new guest join |
| Callback | `session_expired` (`AccessTokenError`) | The join's tokens were about to expire on arrival |
| `poppy.getContext()` (client) | `poppy_not_enabled` (`PoppyError`) | The context route answered 404: the `poppy` option isn't set |
| `poppy.getContext()` (client) | `poppy_context_unavailable` (`PoppyError`) | The context route failed or couldn't be reached |

## Testing locally

Agents only accept your site on a public HTTPS host, but you can check the files on `next dev`:

- Outside production, a loopback `domain` (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`) may include a port, for example `"domain": "localhost:3000"`. The protected resource then uses `http`, and the SDK logs a warning.
- In production a loopback `domain` throws, **including at `next build`**, so set `domain` to your public host before building.

```bash
curl http://localhost:3000/.well-known/poppy.json
curl http://localhost:3000/.well-known/oauth-protected-resource
```

To run a real agent join, you need a tenant with Poppy enabled, an agent registered on it, and your site on a public HTTPS host such as a tunnel or a reverse proxy.

## Limitations

- **No refresh token.** Auth0 issues no refresh token for a join, by design: the website's session must not outlive what the agent was allowed, at most 2 hours. For a signed-in agent, `getAccessToken()` can't refresh the token or get one for another audience; when the session ends, the agent joins again. A login for an API the customer didn't approve for the agent fails with an authorization error.
- **Silent login for a guest.** A silent login (`prompt=none`) that returns the same guest is a refresh: the SDK stores the new token and keeps the first join's deadline, since Auth0's guest session lasts 2 hours from the join and a renewal doesn't extend it. An interactive login that returns the same guest is refused while its token is valid, so a page can't loop. Auth0 returns the guest only while its session is live; after it, a silent login answers `login_required` and a normal one shows Auth0's login page. Don't start a silent login on every page without a session: run one for a guest only to refresh its token, when `poppy.getContext()` reports a guest and `getGuestAccessToken()` is `undefined`.
- **Disconnecting.** The website's session from a join has no refresh token, and the SDK doesn't check with Auth0 during the session, so it lasts until the join's ID token expires, at most 2 hours. Revoking the agent's refresh token, removing a grant or blocking the user doesn't end it sooner; logging the browser out does.
- **`protected_resources`.** Agents check that Auth0's metadata lists your domain there. Until Auth0 publishes it, agents may not trust your site.
- **Other apps on the tenant.** Auth0 doesn't limit a guest's session to the app that created it: another first-party app on the tenant with browser join enabled can sign in to it as the same `anon_poppy@…` user. An app without the `poppy` option would take that user for a customer.
- **Back-channel logout.** It doesn't reach guests, which live only in the browser's guest cookie.
- **DPoP.** `getGuestAccessToken()` returns a guest's access token without its token type. With DPoP turned on, that token is DPoP-bound, so send it with a DPoP proof, not as a Bearer token.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `/.well-known/*` returns 404 | The `poppy` option isn't set, or the middleware matcher excludes `/.well-known/*` |
| A startup warning about `basePath`, or agents can't find the files | Agents fetch `/.well-known/*` at the host root, which an app with a `basePath` never receives. Serve the files at the root another way, such as a rewrite or a proxy |
| 500 at startup with `Invalid poppy configuration: …` or `Invalid poppy option: …` | `poppy.config` (your `poppy.json`) or another `poppy` option is invalid. The message names the fix |
| Agents ignore the site | `issuer` doesn't match Auth0's character for character, or the site isn't on a public HTTPS host |
| `/auth/login` fails with "An error occurred while trying to initiate the login request." | The server can't reach your tenant. Check the server log for the underlying error |
| Log in, or a protected page, ends on "An agent guest is driving this browser…" | A guest is in the browser, and only a signed-in agent join can replace it. Log out (`/auth/logout`) to end the guest, then log in. On Auth0 the guest's own login comes back as the same guest, which the SDK stops instead of looping |
| A signed-in agent's login fails with `access_denied`: "The requested audience is not authorized for this session." | The login's `audience` doesn't match the API the customer approved for the agent. Set `authorizationParameters.audience` to that API's identifier, and fix or remove any `audience` the login link passes, which overrides it |
| The callback fails with `invalid_poppy_guest` or `invalid_poppy_agent` | Read the server log, or `error.reason` in your `onCallback`. It names the failing check |
| The agent lands on your home page after a join, not the page it asked for | Expected today: Auth0's join sends no `target_link_uri`. When a join sends one, it is used only with a matching `iss` |
| `/auth/login` answers `400` with "Invalid iss query param" | The join's `iss` isn't your `auth.issuer` or your tenant's issuer. Check `auth.issuer` in `poppy.json` |
| `poppy.getContext()` throws `poppy_not_enabled` | The `poppy` option isn't set, or `routes.poppyContext` is set to a path other than `NEXT_PUBLIC_POPPY_CONTEXT_ROUTE` |
| A signed-in agent's join fails at the callback | Auth0 needed to show a prompt, such as MFA, which an agent can't complete. Skip the prompt for these logins, for example in an Action |
| A guest isn't kept in the browser | The guest cookie is `Secure` (named `__Host-a0_poppy.<n>`) when your `appBaseUrl` is `https`, and a browser drops a `Secure` cookie on a plain `http` page. Serve the site over HTTPS, or set `appBaseUrl` to the `http` URL while developing |

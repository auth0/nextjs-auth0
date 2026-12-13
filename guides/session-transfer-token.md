# Session Transfer Token

Session Transfer Token (STT) is CTE Release 2. An authenticated agent (for example a support engineer) establishes a web session **as the customer** in a target app, without the customer's password, so they can see and reproduce the customer's exact experience. The agent app requests a one-shot STT, then redirects the agent's browser to the target app's login URL carrying the token. Auth0 redeems the STT and establishes an ephemeral, device-bound session **as the customer, with the agent recorded in the `act` claim**. The access and ID tokens for that session carry `act`, exactly as in the Release 1 delegation flow.

Almost all of the new SDK surface is on the **initiator** side (the app that requests the STT and builds the redirect): one method, `requestSessionTransferToken()`, plus a redirect helper, `buildSessionTransferRedirect()`. The **target** app barely changes: it does a standard OIDC Authorization Code login with `session_transfer_token` riding along in the `/authorize` query string.

> [!IMPORTANT]
> Session Transfer is a **two-client flow** and requires the `cte_session_transfer_token` feature flag on your tenant (contact Auth0 support to enable it). Both clients must be on the same Auth0 tenant. Configure:
> - **Issuing (initiator) client**: `token_exchange.allow_any_profile_of_type: ["custom_authentication"]` and `session_transfer.can_create_session_transfer_token: true`.
> - **Redeeming (target) client**: `session_transfer.delegation.allow_delegated_access: true`, `allowed_authentication_methods` must include `"query"` (the STT is redeemed as a query parameter), and `session_transfer.delegation.enforce_device_binding` (`"ip"` default or `"asn"`). Register a **non-localhost** callback: STT redemption rejects `localhost` redirect URIs.
>
> A CTE Action must validate the `subject_token`, call `setUserById(customer)`, and call `setActor(agent)`: an STT is only issued when an actor is set. These client settings are configured out of band via the Management API; they are not SDK code.

[← Back to EXAMPLES.md](../EXAMPLES.md)

- [Basic Usage](#basic-usage)
- [Actor Override](#actor-override)
- [With Organization](#with-organization)
- [Error Handling](#error-handling)
- [Reading the `act` claim on the established session](#reading-the-act-claim-on-the-established-session)
- [Limitations](#limitations)

## Basic Usage

```ts
// app/api/stt/route.ts - runs in the agent (initiator) app
export async function POST(req: NextRequest) {
  const { subjectToken, subjectTokenType, targetLoginUrl } = await req.json();

  // Your app runs its own authorization check here: is this agent allowed to
  // impersonate this customer, right now? That decision is the app's, not the SDK's.

  // Request a one-shot STT. `subjectToken` is always developer-supplied - it is
  // your own proof of which customer to impersonate, opaque to Auth0 and validated
  // only by your CTE Action. The SDK fills in audience, grant_type, and the actor
  // (from the agent's session ID token) automatically.
  const result = await auth0.requestSessionTransferToken({
    subjectToken,
    subjectTokenType,              // must match a registered CTE profile
    reason: "Support investigation #1234"
  });

  // Redirect the agent's browser to the target app's login URL. The STT is
  // one-shot (~60s) - hand it straight to the redirect, never store it.
  return auth0.buildSessionTransferRedirect(targetLoginUrl, result);
  // → 307 to https://target-app.example.com/auth/login?session_transfer_token=<stt>
}
```

The target app needs no SDK changes: `nextjs-auth0`'s login handler already forwards arbitrary authorization parameters to `/authorize`, so `session_transfer_token` (and `organization`, when present) pass through automatically on the existing login route.

> [!NOTE]
> The redeemed impersonation session cannot mint a refresh token and is short-lived (the platform hard-caps it). To continue after it expires, the agent re-runs the whole flow.

Pages Router: pass `req`/`res` so a silently-refreshed actor token set is persisted back to the session cookie:

```ts
// pages/api/stt.ts
import type { NextApiRequest, NextApiResponse } from "next";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { subjectToken, subjectTokenType, targetLoginUrl } = req.body;

  const result = await auth0.requestSessionTransferToken(req, res, {
    subjectToken,
    subjectTokenType,
    reason: "Support investigation #1234"
  });

  const redirect = auth0.buildSessionTransferRedirect(targetLoginUrl, result);
  res.redirect(307, redirect.headers.get("location")!);
}
```

## Actor Override

The actor (the party making the request on the customer's behalf) defaults to the agent session's ID token. Pass `actor` explicitly to override:

```ts
import { TOKEN_TYPES } from "@auth0/nextjs-auth0/server";

const result = await auth0.requestSessionTransferToken({
  subjectToken: customerIdToken,
  subjectTokenType: TOKEN_TYPES.ID_TOKEN,
  actor: { token: agentIdToken, type: TOKEN_TYPES.ID_TOKEN }
});
```

## With Organization

```ts
const result = await auth0.requestSessionTransferToken({
  subjectToken: customerIdToken,
  subjectTokenType: TOKEN_TYPES.ID_TOKEN,
  organization: "org_abc123"
});

return auth0.buildSessionTransferRedirect(
  "https://target-app.example.com/auth/login",
  result,
  { organization: "org_abc123" }
);
```

## Error Handling

```ts
import {
  CustomTokenExchangeError,
  CustomTokenExchangeErrorCode
} from "@auth0/nextjs-auth0/server";

try {
  const result = await auth0.requestSessionTransferToken({ ... });
} catch (error) {
  if (error instanceof CustomTokenExchangeError) {
    switch (error.code) {
      case CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE:
        // Raised client-side, before any network call: no explicit `actor` was
        // passed and the agent session has no usable (unexpired) ID token and no
        // refresh token to recover with.
        break;
      case CustomTokenExchangeErrorCode.SETACTOR_REQUIRED:
        // Tenant requires api.authentication.setActor() to be called in an Action
        break;
      case CustomTokenExchangeErrorCode.SESSION_TRANSFER_DISABLED:
        // cte_session_transfer_token feature flag not enabled on this tenant
        break;
      case CustomTokenExchangeErrorCode.EXCHANGE_FAILED:
        // Server-side failure. Today the server returns a generic `invalid_request`
        // for "setActor is required" and "feature disabled", so those surface here -
        // read error.cause for the server's exact `error` / `error_description`.
        console.error("STT exchange failed:", error.cause);
        break;
    }
  }
}
```

> [!NOTE]
> `SETACTOR_REQUIRED` (the Action didn't call `setActor()`) and `SESSION_TRANSFER_DISABLED` (the `cte_session_transfer_token` flag is off) are defined as named constants, but the SDK does not remap based on the server's message text. Auth0 currently returns these as a generic `invalid_request`, so they surface as `EXCHANGE_FAILED` with the raw server message on `error.cause`; the typed codes begin firing once the platform emits a machine-readable error code.

## Reading the `act` claim on the established session

Once the STT is redeemed and the code exchanged, the target app has a normal session whose tokens carry the `act` (actor) claim identifying the impersonating agent. Read it off the session user through the SDK's existing claims surface (no new method) to drive UI such as an impersonation banner:

```ts
// In the target app, after the session is established:
const session = await auth0.getSession();
const actor = session?.user.act; // { sub: "agent|support-007", ... } | undefined

if (actor) {
  // e.g. show an "Impersonating - acting as <customer>" banner,
  // and/or restrict destructive actions while impersonating.
}
```

`act` carries the acting party's `sub` and optionally a few small custom fields the Action added (for example the agent's email or a reason). The `act` claim is **not** present on the STT exchange response: it only appears on the redeemed session's tokens.

## Limitations

- **Server-side only**: `requestSessionTransferToken` requires `client_secret` and can only be called server-side (confidential-client RWAs; SPAs/native are out of scope). Supported in both the App Router (Server Components, Server Actions, Route Handlers) and the Pages Router (`requestSessionTransferToken(req, res, options)`).
- **One-shot, ~60 s**: The STT is opaque and must never be decoded, cached, or reused. Redeem it immediately.
- **Branch on `issued_token_type`, not `token_type`**: The response carries `token_type: "N_A"` (informational); the SDK returns it lowercased as `tokenType: "n_a"`. The SDK already validates that `issued_token_type === "urn:auth0:params:oauth:token-type:session_transfer_token"` before returning; if it doesn't match the exchange throws `EXCHANGE_FAILED`. Use `TOKEN_TYPES.SESSION_TRANSFER_TOKEN` in any downstream checks. Never branch on `token_type`.
- **Actor is mandatory and must be fresh**: The actor token (the agent's session ID token by default) must be an unexpired, asymmetrically-signed (RS256/PS256) JWT. If it is expired and a refresh token is present the SDK automatically refreshes it, and the refreshed token set is persisted back to the agent's session, since refresh token rotation invalidates the old refresh token; otherwise it fails with `ACTOR_UNAVAILABLE`. If the refresh itself requires MFA step-up, an `MfaRequiredError` is thrown instead. Pass an explicit `actor` to use a non-session token and skip the refresh path entirely.
- **Non-localhost callback**: STT redemption rejects `localhost` redirect URIs: use a real domain (or a tunnel) for the target callback.
- **Same tenant**: Both agent and target app must be on the same Auth0 tenant.
- **No refresh token / no `offline_access`**: Auth0 silently drops `offline_access` from the STT scope: the impersonation session has no refresh token and self-expires according to the tenant's session lifetime settings. Pass `scope: "openid profile"` on the target login URL (or via `options.scope`) to make the intent explicit and avoid unexpected scope-negotiation warnings.
- **STT itself is never written to the agent's session**: `session.tokenSet` never carries the STT. The agent's own session tokens are only touched when the actor's ID token had to be refreshed (see above); otherwise nothing about the agent's session changes.

# Proxy Handler for My Account and My Organization APIs

The SDK provides built-in proxy handler support for Auth0's My Account and My Organization Management APIs. This enables browser-initiated requests to these APIs while maintaining server-side DPoP authentication and token management.

[← Back to EXAMPLES.md](../EXAMPLES.md)

- [Overview](#overview)
- [How It Works](#how-it-works)
- [My Account API Proxy](#my-account-api-proxy)
- [My Organization API Proxy](#my-organization-api-proxy)
  - [Configuration](#configuration)
  - [Client-Side Usage](#client-side-usage)
- [Reading Organization Permissions](#reading-organization-permissions)
  - [Server Component](#server-component)
  - [Client Component](#client-component)
- [HTTP Methods](#http-methods)
- [CORS Handling](#cors-handling)
- [Error Handling](#error-handling)
- [Token Management](#token-management)
- [Security Considerations](#security-considerations)
- [Debugging](#debugging)

## Overview

The proxy handler implements a Backend-for-Frontend (BFF) pattern that transparently forwards client requests to Auth0 APIs through the Next.js server. This architecture ensures:

- DPoP private keys and tokens remain on the server, inaccessible to client-side JavaScript
- Automatic token retrieval and refresh based on requested audience and scope
- DPoP proof generation for each proxied request
- Session updates when tokens are refreshed
- Proper CORS handling for cross-origin requests

The proxy handler is automatically enabled when using the SDK's middleware and requires no additional configuration.

## How It Works

When a client makes a request to `/me/*` or `/my-org/*` on your Next.js application:

1. The SDK's middleware intercepts the request
2. Validates the user's session exists
3. Retrieves or refreshes the appropriate access token for the requested audience
4. Generates DPoP proof if DPoP is enabled
5. Forwards the request to the upstream Auth0 API with proper authentication headers
6. Returns the response to the client
7. Updates the session if tokens were refreshed

## My Account API Proxy

My Account API examples (configuration, client-side usage, the `scope` header, managing the user's profile, and integration with Auth0 UI Components) now live in a dedicated guide:

➡️ **[My Account API examples](my-account.md)**

## My Organization API Proxy

The My Organization API proxy handles all requests to Auth0's My Organization Management API at `/my-org/*`.

### Configuration

Enable My Organization API access by configuring the audience and scopes:

```ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client({
  useDPoP: true,
  authorizationParameters: {
    audience: "urn:your-api-identifier",
    scope: {
      [`https://${process.env.AUTH0_DOMAIN}/my-org/`]:
        "org:read org:write members:read"
    }
  }
});
```

### Client-Side Usage

Make requests to the My Organization API through the `/my-org/*` path:

```tsx
"use client";

import { useEffect, useState } from "react";

export default function MyOrganization() {
  const [organizations, setOrganizations] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchOrganizations();
  }, []);

  const fetchOrganizations = async () => {
    setLoading(true);
    try {
      const response = await fetch("/my-org/organizations", {
        method: "GET",
        headers: {
          scope: "org:read"
        }
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const data = await response.json();
      setOrganizations(data.organizations || []);
    } catch (error) {
      console.error("Failed to fetch organizations:", error);
    } finally {
      setLoading(false);
    }
  };

  const updateOrganization = async (orgId, updates) => {
    try {
      const response = await fetch(`/my-org/organizations/${orgId}`, {
        method: "PATCH",
        headers: {
          "content-type": "application/json",
          scope: "org:write"
        },
        body: JSON.stringify(updates)
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      return await response.json();
    } catch (error) {
      console.error("Failed to update organization:", error);
      throw error;
    }
  };

  if (loading) return <div>Loading organizations...</div>;

  return (
    <div>
      <h1>My Organizations</h1>
      <ul>
        {organizations.map((org) => (
          <li key={org.id}>{org.display_name}</li>
        ))}
      </ul>
    </div>
  );
}
```

Common scopes for My Organization API:

- `org:read` - Read organization information
- `org:write` - Update organization information
- `members:read` - Read organization members
- `members:manage` - Manage organization members
- `roles:read` - Read organization roles
- `roles:manage` - Manage organization roles

## Reading Organization Permissions

Auth0 includes a `urn:auth0:my_org_current_user_permissions` claim in the ID token containing all `my_org:*` permissions the authenticated user holds in their current organization. The SDK passes this claim through to `session.user` automatically, no additional scope or `beforeSessionSaved` configuration is required.

The permissions are cached in the encrypted session cookie, so there is no extra network call on each component mount. Auth0 only adds the claim to ID tokens issued for the My Organization audience, so the SDK keeps the value stored in the session when the session is later updated with an ID token for another audience (for example after a My Account call). If the new ID token carries the claim, that value is used; the stored one is only a fallback when the new token has none. Permission changes made in Auth0 therefore show up on the next login or on a refresh for the My Organization audience, but not on a refresh for another audience. It is not kept if the stored and the new user have a different `sub` or `org_id` (such as a popup login for another organization), or if the stored session was created for a different domain or issuer (multiple custom domains). A `beforeSessionSaved` hook can override this.

### Server Component

```tsx
import { auth0 } from "@/lib/auth0";

export default async function Page() {
  const session = await auth0.getSession();
  const permissions: string[] =
    session?.user["urn:auth0:my_org_current_user_permissions"] ?? [];

  const canInvite = permissions.includes("my_org:invite_members");

  return (
    <div>
      {canInvite && (
        <button type="button">Invite Member</button>
      )}
    </div>
  );
}
```

### Client Component

```tsx
"use client";

import { useUser } from "@auth0/nextjs-auth0";

export function OrgActions() {
  const { user } = useUser();
  const permissions: string[] =
    user?.["urn:auth0:my_org_current_user_permissions"] ?? [];

  const canInvite = permissions.includes("my_org:invite_members");
  const canManageRoles = permissions.includes("my_org:manage_member_roles");

  return (
    <div>
      <button disabled={!canInvite}>Invite Member</button>
      <button disabled={!canManageRoles}>Manage Roles</button>
    </div>
  );
}
```

> [!NOTE]
> This claim is for UI gating only. The My Organization API enforces authorization server-side on every request regardless of what the claim contains.

## HTTP Methods

The proxy handler supports all standard HTTP methods:

- `GET` - Retrieve resources
- `POST` - Create resources
- `PUT` - Replace resources
- `PATCH` - Update resources
- `DELETE` - Remove resources
- `OPTIONS` - CORS preflight requests (forwarded without an access token; a session is still required)
- `HEAD` - Retrieve headers only

## CORS Handling

The proxy handler correctly handles CORS preflight requests (OPTIONS with `access-control-request-method` header) by forwarding them to the upstream API without authentication headers, as required by RFC 7231 §4.3.1.

CORS headers from the upstream API are forwarded to the client transparently.

## Error Handling

The proxy handler returns appropriate HTTP status codes:

- `401 Unauthorized` - No active session, or the access token could not be obtained. For a missing, expired or revoked refresh token, the user must re-authenticate. When the token refresh fails with an OAuth error, the body is JSON (`{ "error": "<oauth error>", "error_description": "..." }`, for example `invalid_grant` or `unmet_authentication_requirements`) instead of plain text, so you can tell the failures apart. Other `401` responses, and refresh failures where Auth0 reported no OAuth error (for example a network failure), keep the plain-text body, so check the response `Content-Type` before parsing it as JSON. The same status is also returned when the token refresh fails temporarily (for example if the token endpoint is unreachable), in which case the session may still be valid and retrying the request later can succeed. A failure of Auth0 discovery is not turned into a status: the `DiscoveryError` is thrown from the middleware
- `4xx Client Error` - Forwarded from upstream API
- `5xx Server Error` - Forwarded from upstream API or proxy internal error

Error responses from the upstream API are forwarded to the client with their original status code, headers, and body.

## Token Management

The proxy handler automatically:

- Retrieves access tokens from the session for the requested audience
- Refreshes expired tokens using the refresh token
- Updates the session with new tokens after refresh
- Caches tokens per audience to minimize token endpoint calls
- Generates DPoP proofs for each request when DPoP is enabled

## Security Considerations

The proxy handler implements secure forwarding:

- HTTP-only session cookies are not forwarded to upstream APIs
- Authorization headers from the client are replaced with server-generated tokens
- Hop-by-hop headers are stripped per RFC 2616 §13.5.1
- Only allow-listed request headers are forwarded
- Response headers are filtered before returning to the client
- Host header is updated to match the upstream API

## Debugging

The SDK has no debug logging option. To see the requests the proxy sends upstream, pass a `customFetch` that logs them (it is also used for the SDK's requests to Auth0):

```ts
export const auth0 = new Auth0Client({
  // ... other config
  customFetch: async (input, init) => {
    console.log("Request:", init?.method ?? "GET", String(input));
    const response = await fetch(input, init);
    console.log("Response:", response.status);
    return response;
  }
});
```

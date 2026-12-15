# Routing Auth0 Requests Through an HTTP Proxy

If your server can only reach the internet through a corporate HTTP(S) proxy, the SDK's outbound requests to Auth0 (OIDC discovery, JWKS, token, revocation, My Account, and so on) must go through it. In v3 this was done with the `httpAgent` option (Node.js runtime only). The SDK is now built on `fetch`, so there is no `httpAgent` option and the SDK does not read `HTTPS_PROXY` / `HTTP_PROXY` on its own. Instead, supply a proxy-aware `fetch` using [`undici`](https://undici.nodejs.org/#/docs/api/EnvHttpProxyAgent).

[← Back to EXAMPLES.md](../EXAMPLES.md)

- [Option 1: `customFetch` (Node.js runtime)](#option-1-customfetch-nodejs-runtime)
- [Option 2: Global dispatcher in `instrumentation.ts` (Edge runtime middleware)](#option-2-global-dispatcher-in-instrumentationts-edge-runtime-middleware)
- [Proxy Limitations](#proxy-limitations)

Which approach to use depends on the runtime your Next.js middleware (or `proxy.ts`) runs in:

| Where the SDK runs | Approach |
| --- | --- |
| Node.js runtime: Next.js 16 `proxy.ts`, Next.js 15.5+ middleware with `runtime: "nodejs"`, route handlers, Server Components, Server Actions | [Option 1: `customFetch`](#option-1-customfetch-nodejs-runtime) |
| Edge runtime middleware on a self-hosted Node.js server | [Option 2: `instrumentation.ts`](#option-2-global-dispatcher-in-instrumentationts-edge-runtime-middleware) |
| Edge runtime on a hosted platform (Vercel Edge, Cloudflare Workers) | Not possible from application code — see [Proxy Limitations](#proxy-limitations) |

Both options use [`undici`](https://undici.nodejs.org/), which is not a dependency of the SDK. Install it in your application first:

```bash
npm install undici
```

`undici` 7 supports Node.js 20.18.1 and later; `undici` 8 requires Node.js 22.19 or later. Choose a version that matches your Node.js version. For [Option 2](#option-2-global-dispatcher-in-instrumentationts-edge-runtime-middleware), use `undici` 7.27.0 or later, or 8.0.1 or later (see the note in that section).

## Option 1: `customFetch` (Node.js runtime)

Pass a proxy-aware `fetch` through the `customFetch` option. It applies only to requests made by the SDK, so the rest of your application is unaffected.

```ts
// lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";
import { EnvHttpProxyAgent, fetch as undiciFetch } from "undici";

// Reads HTTPS_PROXY / HTTP_PROXY / NO_PROXY from the environment.
// To hard-code a proxy instead: new ProxyAgent("http://proxy.example.com:8080")
const dispatcher = new EnvHttpProxyAgent();

export const auth0 = new Auth0Client({
  customFetch: (url, init) =>
    undiciFetch(url as string, { ...init, dispatcher } as any) as unknown as Promise<Response>
});
```

`HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are standard variables read by `undici`'s `EnvHttpProxyAgent`; they are not SDK settings. Make sure they are set in the environment of the Next.js server process, for example:

```bash
export HTTPS_PROXY=http://proxy.example.com:8080
```

or in `.env.local`:

```bash
HTTPS_PROXY=http://proxy.example.com:8080
```

If you also use [mTLS](../EXAMPLES.md#mtls-mutual-tls-client-authentication), the proxy agent must present your client certificate too. Pass the same certificate and key to `EnvHttpProxyAgent` in both `connect` and `requestTls`. `connect` applies to direct connections (for example hosts matched by `NO_PROXY`) and `requestTls` applies to connections made through the proxy. Newer `undici` releases apply `connect` to both routes, but some releases (including 7.16.0, 8.0.0 and 8.0.1) do not, so set both:

```ts
import { readFileSync } from "fs";

const tls = {
  key: readFileSync("certs/client.key"),
  cert: readFileSync("certs/client.crt")
};

const dispatcher = new EnvHttpProxyAgent({
  connect: tls,
  requestTls: tls
});

export const auth0 = new Auth0Client({
  useMtls: true,
  customFetch: (url, init) =>
    undiciFetch(url as string, { ...init, dispatcher } as any) as unknown as Promise<Response>
});
```

The same `Auth0Client` instance can then be used from `proxy.ts` / `middleware.ts`, as long as that file runs on the Node.js runtime:

```ts
// proxy.ts (Next.js 16)
import type { NextRequest } from "next/server";
import { auth0 } from "./lib/auth0";

export async function proxy(request: NextRequest) {
  return auth0.middleware(request);
}
```

```ts
// middleware.ts (Next.js 15.5+) — opt in to the Node.js runtime
import type { NextRequest } from "next/server";
import { auth0 } from "./lib/auth0";

export async function middleware(request: NextRequest) {
  return auth0.middleware(request);
}

export const config = {
  runtime: "nodejs",
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)"
  ]
};
```

> [!NOTE]
> Importing `undici` from a file that is bundled for the Edge runtime fails the build with `UnhandledSchemeError: Reading from "node:console"`. If you see this, either move to the Node.js runtime as shown above, or use Option 2.

## Option 2: Global dispatcher in `instrumentation.ts` (Edge runtime middleware)

Next.js runs Edge middleware in a sandbox, but the sandbox's `fetch` is the `fetch` of the Node.js server process. A dispatcher registered globally in [`instrumentation.ts`](https://nextjs.org/docs/app/guides/instrumentation) — which runs in the Node.js context at server start-up — is therefore used by the SDK's requests from Edge middleware too. `Auth0Client` needs no extra options and no Node.js imports:

```ts
// instrumentation.ts
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { setGlobalDispatcher, EnvHttpProxyAgent } = await import("undici");
    setGlobalDispatcher(new EnvHttpProxyAgent()); // reads HTTPS_PROXY / HTTP_PROXY / NO_PROXY
  }
}
```

```ts
// lib/auth0.ts
import { Auth0Client } from "@auth0/nextjs-auth0/server";

export const auth0 = new Auth0Client(); // no customFetch needed
```

```ts
// middleware.ts — default (Edge) runtime
import type { NextRequest } from "next/server";
import { auth0 } from "./lib/auth0";

export async function middleware(request: NextRequest) {
  return auth0.middleware(request);
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)"
  ]
};
```

> [!NOTE]
> Option 2 does not support [mTLS](../EXAMPLES.md#mtls-mutual-tls-client-authentication). With `useMtls: true` or `AUTH0_MTLS=true` the SDK requires a `customFetch` option and throws `MTLS_REQUIRES_CUSTOM_FETCH` without one, and a global dispatcher does not satisfy that requirement. For mTLS, run the SDK on the Node.js runtime and use [Option 1](#option-1-customfetch-nodejs-runtime) with a `customFetch` that attaches the client certificate. Importing `undici` into an Edge bundle fails the build.

> [!NOTE]
> Edge middleware uses Node.js's built-in `fetch`, which reads the global dispatcher from a slot that depends on the Node.js version, and `undici` has changed which slots `setGlobalDispatcher()` writes. If the slots don't match, the call succeeds but requests silently bypass the proxy. Use `undici` 7.27.0 or later, or 8.0.1 or later, which write both slots. In particular:
> - `undici` 8.0.0 only writes the new slot on Node.js 24 and later, so requests bypass the proxy there (tested on Node.js 24).
> - `undici` 7 releases before 7.27.0 only write the legacy slot, which the built-in `fetch` in Node.js 26 does not read, so requests bypass the proxy there (the `undici` side was checked; Node.js 26 itself was not tested).

> [!NOTE]
> On Next.js 14, `instrumentation.ts` only runs if you enable the experimental hook in `next.config.js`: `experimental: { instrumentationHook: true }`. From Next.js 15 it is enabled by default.

> [!WARNING]
> A global dispatcher applies to **every** `fetch` made by the Node.js server process, not just the SDK's. If that is not what you want, use Option 1 and run the SDK on the Node.js runtime.

## Proxy Limitations

- **Hosted Edge platforms** (Vercel Edge Functions, Cloudflare Workers): there is no Node.js process you control, so neither option can attach a proxy. Outbound traffic from these platforms is not routed through your own proxy.
- **Next.js 15.4 and earlier** cannot run middleware on the Node.js runtime, so Option 1 is only available in route handlers, Server Components and Server Actions there. Use Option 2 for middleware.
- **mTLS and TLS-inspecting proxies:** a proxy that re-signs HTTPS traffic terminates your client's TLS connection and opens its own connection to Auth0, so the client certificate is not forwarded. Trusting the proxy's CA does not fix this, and Auth0 can reject token requests even with `connect` and `requestTls` set. mTLS needs the proxy to pass Auth0 traffic through as an opaque `CONNECT` tunnel without inspection, or the proxy to authenticate to Auth0 with the same client identity. [RFC 8705](https://datatracker.ietf.org/doc/html/rfc8705) requires the client's mutual-TLS connection to reach the authorization server.
- **Trusting the proxy's TLS:** if your proxy re-signs HTTPS traffic with a private CA, make that CA trusted by the server process, for example with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.

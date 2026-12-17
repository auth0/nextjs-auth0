import { NextRequest, NextResponse } from "next/server.js";

import { removeTrailingSlash } from "../../utils/pathUtils.js";
import {
  POPPY_DISCOVERY_PATH,
  PROTECTED_RESOURCE_METADATA_PATH
} from "../../utils/poppy-constants.js";
import { isNonNavigationalRequest } from "../../utils/request.js";
import type { EngineSetup } from "../engine/create-engine.js";
import type { EngineConfig } from "../engine/resolve-config.js";
import type { Routes } from "../types/routes.js";
import { handleAccessToken } from "./access-token.js";
import {
  handleAnonymousSession,
  handleAnonymousSessionLogout
} from "./anonymous-session.js";
import { handleBackChannelLogout } from "./backchannel-logout.js";
import { handleCallback } from "./callback.js";
import { handleConnectAccount } from "./connect-account.js";
import { handleFederatedDomain } from "./federated-domain.js";
import { handleLogin } from "./login.js";
import { handleLogout } from "./logout.js";
import {
  handleMfaAssociate,
  handleMfaAuthenticators,
  handleMfaChallenge,
  handleMfaVerify
} from "./mfa.js";
import {
  handlePasskeyChallenge,
  handlePasskeyEnrollmentChallenge,
  handlePasskeyEnrollmentVerify,
  handlePasskeyGetToken,
  handlePasskeyRegister
} from "./passkey.js";
import {
  handlePasswordlessDbGetToken,
  handlePasswordlessDbOtpChallenge,
  handlePasswordlessStart,
  handlePasswordlessVerify
} from "./passwordless.js";
import { handlePoppyContext, handlePoppyDiscovery } from "./poppy.js";
import { handleProfile } from "./profile.js";
import { handleMyAccount, handleMyOrg } from "./proxy.js";
import { rollSession } from "./roll-session.js";

type RouteHandler = (
  req: NextRequest,
  setup: EngineSetup
) => Promise<NextResponse>;

interface RouteEntry {
  /**
   * The HTTP method; absent for any method.
   */
  method?: "GET" | "POST";
  /**
   * A configured route (`routes[key]`), a fixed path prefix, or one fixed path.
   */
  route: { key: keyof Routes } | { prefix: string } | { path: string };
  /**
   * When set, the route counts only when it returns `true`; otherwise the request falls through.
   */
  enabled?: (config: EngineConfig) => boolean;
  handle: RouteHandler;
}

// Checked in this order: the first match wins.
const ROUTES: RouteEntry[] = [
  { method: "GET", route: { key: "login" }, handle: handleLogin },
  { method: "GET", route: { key: "logout" }, handle: handleLogout },
  { method: "GET", route: { key: "callback" }, handle: handleCallback },
  { method: "GET", route: { key: "profile" }, handle: handleProfile },
  {
    method: "GET",
    route: { key: "accessToken" },
    enabled: (config) => config.enableAccessTokenEndpoint,
    handle: handleAccessToken
  },
  {
    method: "POST",
    route: { key: "federatedDomain" },
    enabled: (config) => !!config.options.enterpriseConnect,
    handle: handleFederatedDomain
  },
  {
    method: "POST",
    route: { key: "backChannelLogout" },
    handle: handleBackChannelLogout
  },
  {
    method: "GET",
    route: { key: "connectAccount" },
    enabled: (config) => config.enableConnectAccountEndpoint,
    handle: handleConnectAccount
  },
  {
    method: "GET",
    route: { key: "mfaAuthenticators" },
    handle: handleMfaAuthenticators
  },
  {
    method: "POST",
    route: { key: "mfaChallenge" },
    handle: handleMfaChallenge
  },
  {
    method: "POST",
    route: { key: "mfaAssociate" },
    handle: handleMfaAssociate
  },
  { method: "POST", route: { key: "mfaVerify" }, handle: handleMfaVerify },
  {
    method: "POST",
    route: { key: "passwordlessStart" },
    handle: handlePasswordlessStart
  },
  {
    method: "POST",
    route: { key: "passwordlessVerify" },
    handle: handlePasswordlessVerify
  },
  {
    method: "POST",
    route: { key: "passwordlessDbOtpChallenge" },
    handle: handlePasswordlessDbOtpChallenge
  },
  {
    method: "POST",
    route: { key: "passwordlessDbGetToken" },
    handle: handlePasswordlessDbGetToken
  },
  {
    method: "POST",
    route: { key: "passkeyRegister" },
    handle: handlePasskeyRegister
  },
  {
    method: "POST",
    route: { key: "passkeyChallenge" },
    handle: handlePasskeyChallenge
  },
  {
    method: "POST",
    route: { key: "passkeyGetToken" },
    handle: handlePasskeyGetToken
  },
  {
    method: "POST",
    route: { key: "passkeyEnrollmentChallenge" },
    handle: handlePasskeyEnrollmentChallenge
  },
  {
    method: "POST",
    route: { key: "passkeyEnrollmentVerify" },
    handle: handlePasskeyEnrollmentVerify
  },
  // The anonymous routes have no gate: each answers 404 itself when the feature is off, instead
  // of falling through to the app.
  {
    method: "GET",
    route: { key: "anonymousSession" },
    handle: handleAnonymousSession
  },
  {
    method: "POST",
    route: { key: "anonymousSessionLogout" },
    handle: handleAnonymousSessionLogout
  },
  // Like the anonymous routes, the context route answers 404 itself when `poppy` is not set. The
  // two discovery files fall through to the app instead: the paths are not the SDK's unless
  // `poppy` is set.
  {
    method: "GET",
    route: { key: "poppyContext" },
    handle: handlePoppyContext
  },
  {
    method: "GET",
    route: { path: POPPY_DISCOVERY_PATH },
    enabled: (config) => !!config.options.poppy,
    handle: handlePoppyDiscovery(POPPY_DISCOVERY_PATH)
  },
  {
    method: "GET",
    route: { path: PROTECTED_RESOURCE_METADATA_PATH },
    enabled: (config) => !!config.options.poppy,
    handle: handlePoppyDiscovery(PROTECTED_RESOURCE_METADATA_PATH)
  },
  { route: { prefix: "/me/" }, handle: handleMyAccount },
  { route: { prefix: "/my-org/" }, handle: handleMyOrg }
];

/**
 * Entry point for every request through the middleware: an SDK route, or the session is rolled and
 * the request continues to the app.
 */
export async function dispatch(
  req: NextRequest,
  setup: EngineSetup
): Promise<NextResponse> {
  return (await matchRoute(req, setup)) ?? rollSession(req, setup);
}

/**
 * The response of the first route matching the request, or `undefined` when none does.
 */
async function matchRoute(
  req: NextRequest,
  setup: EngineSetup
): Promise<NextResponse | undefined> {
  const pathname = routePath(req);
  const { config } = setup;

  const entry = ROUTES.find(
    ({ method, route, enabled }) =>
      (!method || method === req.method) &&
      matchesPath(route, pathname, config.routes) &&
      (!enabled || enabled(config))
  );
  if (!entry) {
    return undefined;
  }

  if (
    "key" in entry.route &&
    entry.route.key === "login" &&
    isNonNavigationalRequest(req)
  ) {
    // A prefetch: 204 "intentionally did nothing". `no-store`, because a 204 is
    // heuristically cacheable (RFC 9111) and a cached one would break real logins.
    return new NextResponse(null, {
      status: 204,
      headers: { "Cache-Control": "no-store" }
    });
  }
  return entry.handle(req, setup);
}

/**
 * The path compared with the routes: Next.js keeps the base path in `pathname` in middleware, so it
 * is cut off, then the trailing slash.
 */
function routePath(req: NextRequest): string {
  let { pathname } = req.nextUrl;
  const { basePath } = req.nextUrl;
  if (basePath && pathname.startsWith(basePath)) {
    pathname = pathname.slice(basePath.length) || "/";
  }
  return removeTrailingSlash(pathname);
}

function matchesPath(
  route: RouteEntry["route"],
  pathname: string,
  routes: Routes
): boolean {
  if ("prefix" in route) {
    return pathname.startsWith(route.prefix);
  }
  if ("path" in route) {
    return pathname === route.path;
  }
  return pathname === routes[route.key];
}
